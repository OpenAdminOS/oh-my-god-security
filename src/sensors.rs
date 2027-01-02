mod registry;
pub use registry::{Installation, Scanner, SCANNERS};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SensorHit {
    pub tool: String,
    pub rule: String,
    /// Classified before removing the rules root. Absent on pre-normalization hits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semgrep_secret: Option<bool>,
    /// Narrower evidence for credential rotation, independent of source sharing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub semgrep_credential: bool,
    pub file: String,
    pub line: Option<u64>,
    pub vendored: bool,
    pub class: crate::paths::Class,
    pub fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<PackageIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory: Option<crate::dependencies::Advisory>,
    /// Position identity, or an opaque identity authenticated with an ephemeral key.
    /// Neither raw match data nor the key is retained. Absent on legacy artifacts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occurrence: Option<String>,
    /// Safe provenance only. Indices refer to the ordered normalized input
    /// hit stream before deduplication, never to secret-bearing match text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duplicate_sources: Option<DuplicateSources>,
}

impl SensorHit {
    pub(crate) fn opaque_semgrep(&self) -> bool {
        self.tool == "semgrep" && self.rule.starts_with("opaque:")
    }

    pub(crate) fn indicates_secret(&self) -> bool {
        matches!(self.tool.as_str(), "gitleaks" | "trufflehog")
            || (self.tool == "semgrep"
                && (self.semgrep_secret != Some(false)
                    || crate::orchestrator::secret_rule(&self.rule)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DuplicateSources {
    pub first_source_index: usize,
    pub count: u64,
    pub source_indexes: Vec<usize>,
    pub omitted: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PackageIdentity {
    pub name: String,
    pub version: String,
    pub ecosystem: String,
}

/// Live OSV inventory, keyed by source, ecosystem and package. An empty
/// version records an unscannable occurrence even if another copy is pinned.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OsvInventory {
    versions: BTreeMap<(String, String, String), BTreeSet<String>>,
}

impl OsvInventory {
    fn key(file: &str, ecosystem: &str, name: &str) -> (String, String, String) {
        (
            file.into(),
            ecosystem.into(),
            Self::canonical_name(ecosystem, name).into_owned(),
        )
    }

    pub(crate) fn canonical_name<'a>(ecosystem: &str, name: &'a str) -> std::borrow::Cow<'a, str> {
        if ecosystem == "PyPI" {
            // PEP 503 canonical project names.
            let mut canonical = String::new();
            for c in name.chars() {
                if matches!(c, '-' | '_' | '.') {
                    if !canonical.ends_with('-') {
                        canonical.push('-');
                    }
                } else {
                    canonical.push(c.to_ascii_lowercase());
                }
            }
            canonical.into()
        } else {
            name.into()
        }
    }

    pub fn record(&mut self, file: &str, ecosystem: &str, name: &str, version: &str) {
        self.versions
            .entry(Self::key(file, ecosystem, name))
            .or_default()
            .insert(if version.trim().is_empty() {
                String::new()
            } else {
                version.into()
            });
    }

    pub(crate) fn versions(
        &self,
        file: &str,
        package: &PackageIdentity,
    ) -> Option<&BTreeSet<String>> {
        self.versions
            .get(&Self::key(file, &package.ecosystem, &package.name))
    }

    pub(crate) fn same_package(a: &PackageIdentity, b: &PackageIdentity) -> bool {
        a.ecosystem == b.ecosystem
            && Self::canonical_name(&a.ecosystem, &a.name)
                == Self::canonical_name(&b.ecosystem, &b.name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SensorsReport {
    /// Positive package evidence from a live verification scan only.
    #[serde(skip)]
    pub osv_extracted: OsvInventory,
    pub tools_run: Vec<String>,
    pub tools_unavailable: Vec<String>,
    pub hits: Vec<SensorHit>,
    /// Older runs predate explicit failure reasons. New runs always write gaps.
    #[serde(default)]
    pub gaps: Vec<String>,
}

/// Collapse identity-equal hits across the normalized scanner stream. The
/// global source-index sample is bounded even when many fingerprints repeat.
pub fn deduplicate_hits(hits: &mut Vec<SensorHit>) {
    let mut unique: Vec<SensorHit> = Vec::new();
    let mut seen = std::collections::BTreeMap::new();
    let mut retained = 0usize;
    for (source_index, mut hit) in std::mem::take(hits).into_iter().enumerate() {
        hit.fingerprint = hit_fingerprint(&hit);
        // Legacy line-only identities cannot establish occurrence equality.
        if hit.package.is_none() && hit.occurrence.is_none() {
            unique.push(hit);
            continue;
        }
        if let Some(&(position, first_index)) = seen.get(&hit.fingerprint) {
            let first: &mut SensorHit = &mut unique[position];
            if hit.tool == "semgrep" {
                first.semgrep_secret = match (first.semgrep_secret, hit.semgrep_secret) {
                    (Some(true), _) | (_, Some(true)) => Some(true),
                    (Some(false), Some(false)) => Some(false),
                    _ => None,
                };
                first.semgrep_credential |= hit.semgrep_credential;
            }
            // The same version can appear in both runtime and dev groups.
            if let Some(a) = &mut first.advisory {
                a.development_only &= hit.advisory.as_ref().is_some_and(|b| b.development_only);
            }
            let sources = first
                .duplicate_sources
                .get_or_insert_with(|| DuplicateSources {
                    first_source_index: first_index,
                    count: 0,
                    source_indexes: Vec::new(),
                    omitted: 0,
                });
            sources.count = sources.count.saturating_add(1);
            let mut indices = vec![source_index];
            if let Some(prior) = hit.duplicate_sources {
                sources.count = sources.count.saturating_add(prior.count);
                sources.omitted = sources.omitted.saturating_add(prior.omitted);
                indices.extend(prior.source_indexes);
            }
            for index in indices {
                if retained < 128 {
                    sources.source_indexes.push(index);
                    retained += 1;
                } else {
                    sources.omitted = sources.omitted.saturating_add(1);
                }
            }
        } else {
            if let Some(sources) = &mut hit.duplicate_sources {
                let available = 128usize.saturating_sub(retained);
                sources.omitted = sources
                    .omitted
                    .saturating_add(sources.source_indexes.len().saturating_sub(available) as u64);
                sources.source_indexes.truncate(available);
                retained += sources.source_indexes.len();
            }
            seen.insert(hit.fingerprint.clone(), (unique.len(), source_index));
            unique.push(hit);
        }
    }
    *hits = unique;
}

/// Run deterministic sensor tools against source text. Sensors never execute
/// target code. Raw scanner output can contain matched secret values, so only
/// rule, file, line and opaque occurrence identities are retained; the raw report is deleted.
pub fn run_sensors(scope: &crate::policy::Scope, artifacts: &Path) -> SensorsReport {
    scan_with_inventory(scope, artifacts, false)
}

pub(crate) fn scan_with_inventory(
    scope: &crate::policy::Scope,
    artifacts: &Path,
    osv_inventory: bool,
) -> SensorsReport {
    let mut report = SensorsReport {
        osv_extracted: Default::default(),
        tools_run: Vec::new(),
        tools_unavailable: Vec::new(),
        hits: Vec::new(),
        gaps: Vec::new(),
    };
    let setup_failure = |mut report: SensorsReport, reason: String| {
        report.gaps.push(match resolve_for_scan(registry::SEMGREP) {
            ScanSetup::Missing(_) => reason,
            ScanSetup::Blocked(error) => unchecked_semgrep(&format!("{reason}; {error}")),
            ScanSetup::Ready(..) => unchecked_semgrep(&reason),
        });
        report
    };
    if let Err(e) = crate::scratch::recover() {
        return setup_failure(report, format!("scratch recovery unavailable: {e}"));
    }
    let Ok(mut identities) = OccurrenceCoordinator::new() else {
        return setup_failure(report, "sensor occurrence randomness unavailable".into());
    };
    let Ok(_signals) = crate::supervise::interruption::Guard::install() else {
        return setup_failure(report, "cannot install sensor interruption guard".into());
    };
    for scanner in SCANNERS {
        if crate::supervise::interruption::pending() {
            break;
        }
        run_offline(
            scanner,
            scope,
            artifacts,
            &mut report,
            &mut identities,
            osv_inventory,
        );
    }
    deduplicate_hits(&mut report.hits);
    report
}

// The per-batch allowance cannot predict the final inventory and other tools.
// Only tests can lower the combined limit, independently of the batch limit.
fn artifact_limit(limit: u64) -> usize {
    #[cfg(debug_assertions)]
    let limit = std::env::var("OMGS_TEST_SENSOR_ARTIFACT_BYTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .map_or(limit, |n| limit.min(n));
    limit as usize
}

impl SensorsReport {
    fn prepare(
        &self,
        mut inventory: Option<&mut crate::ledger::Ledger>,
    ) -> Result<std::borrow::Cow<'_, Self>, String> {
        use crate::run_artifact::{LEDGER_BYTES, SENSORS_BYTES, SENSOR_HITS_BYTES};
        let mut report = std::borrow::Cow::Borrowed(self);
        loop {
            let error = if projection_size(report.as_ref(), artifact_limit(SENSORS_BYTES)).is_err()
                || projection_size(&report.hits, artifact_limit(SENSOR_HITS_BYTES)).is_err()
            {
                "combined scanner results exceed the sensor artifact byte limit"
            } else if let Some(ledger) = inventory.as_deref_mut() {
                // Seeding only appends. Roll back the entire projection before
                // retrying so no discarded hit or exclusion group survives.
                let original = ledger.units.len();
                seed_units(&report, ledger);
                if projection_size(ledger, artifact_limit(LEDGER_BYTES)).is_ok() {
                    return Ok(report);
                }
                ledger.units.truncate(original);
                "combined inventory and scanner results exceed the coverage ledger byte limit"
            } else {
                return Ok(report);
            };
            if !report.hits.iter().any(|hit| hit.tool == "semgrep") {
                return Err(error.into());
            }
            let reduced = report.to_mut();
            reduced.hits.retain(|hit| hit.tool != "semgrep");
            reduced.gaps.push(unchecked_semgrep(RETAINED_LIMIT));
        }
    }

    fn serialize_artifacts(&self) -> Result<(String, String), String> {
        let summary = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        let hits = serde_json::to_string_pretty(&self.hits).map_err(|e| e.to_string())?;
        Ok((summary, hits))
    }

    pub fn artifact_json(&self) -> Result<(String, String), String> {
        self.prepare(None)?.serialize_artifacts()
    }

    pub fn audit_json(
        &self,
        ledger: &mut crate::ledger::Ledger,
    ) -> Result<(String, String), String> {
        self.prepare(Some(ledger))?.serialize_artifacts()
    }
}

/// Publish both sensor projections together and reopen any saved completion.
/// Scanning must finish before this function acquires family/run locks.
pub fn publish_report(dir: &Path, report: &SensorsReport) -> Result<(), String> {
    publish_retained(dir, report).map(drop)
}

/// Return the exact scan shown in the published files, including any
/// retention gap, so the CLI can present the same result.
pub fn publish_retained<'a>(
    dir: &Path,
    report: &'a SensorsReport,
) -> Result<std::borrow::Cow<'a, SensorsReport>, String> {
    let report = report.prepare(None)?;
    let publish = || {
        let mut writes = crate::runmeta::Transaction::default();
        let (summary, hits) = report.serialize_artifacts()?;
        writes.text(dir.join("sensor-hits.json"), hits);
        writes.text(dir.join("sensors.json"), summary);
        let mut saved = crate::runmeta::read_optional(dir)?.unwrap_or_default();
        saved.insert("run_status".into(), serde_json::json!("in_progress"));
        if crate::runmeta::read_optional(dir)?.is_some() {
            writes.metadata(dir, &saved)?;
        }
        let progress = crate::status::propose_locked(
            dir,
            &crate::status::Update {
                stage: "sensors",
                label: Some("Reconcile sensor export"),
                parent: None,
                state: "pending",
                detail: Some("New sensor artifacts require coverage reconciliation"),
                counters: &[],
                log: None,
            },
            &[],
        )?;
        let view = crate::review::View::for_sensors_locked(dir, &saved, &progress, &report)?;
        writes.text(
            dir.join(crate::status::FILE),
            serde_json::to_string_pretty(&view.progress).map_err(|e| e.to_string())?,
        );
        writes.commit()
    };
    if crate::runmeta::read_optional(dir)?.is_some() {
        crate::budget::with_family_lock(dir, publish)
    } else {
        crate::runmeta::with_lock(dir, publish)
    }?;
    Ok(report)
}

// Semgrep's rule_lang.convert_config_id_to_prefix uses parent components
// relative to cwd when possible. MXC runs in disjoint private scratch, so
// the canonical config passed to --config always contributes its full path.
fn semgrep_prefix(root: &str, windows: bool) -> String {
    let path = if windows {
        root.replace('\\', "/")
    } else {
        root.to_owned()
    };
    let dotted = if windows && path.starts_with("//") {
        // pathlib treats the entire UNC share as one anchor.
        let mut parts = path[2..].splitn(3, '/');
        format!(
            "{}{}.{}",
            parts.next().unwrap_or_default(),
            parts.next().unwrap_or_default(),
            parts.next().unwrap_or_default().replace('/', ".")
        )
    } else {
        path.replace('/', ".")
    };
    let mut prefix = dotted.trim_start_matches('.').to_owned();
    if !prefix.is_empty() && !path.ends_with('/') {
        prefix.push('.');
    }
    prefix.retain(rule_char);
    prefix
}

fn rule_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')
}

// A provider must not see potentially sensitive source. Advising rotation
// requires stronger evidence than words like "token" or "pass" alone.
pub(crate) fn credential_rule(raw: &str) -> bool {
    let rule = raw.to_ascii_lowercase().replace('_', "-");
    rule.rsplit('.').next().unwrap().starts_with("detected-")
        || (rule.contains("detected-") && (rule.contains("-token") || rule.contains("-key")))
        || ((rule.contains("hardcoded") || rule.contains("hard-coded"))
            && ["key", "token", "jwt"].iter().any(|k| rule.contains(k)))
        || "access-key secret credential password api-key access-token private-key"
            .split_whitespace()
            .any(|key| rule.contains(key))
}

fn identify_semgrep(
    hit: &mut SensorHit,
    item: &serde_json::Value,
    prefix: Option<&str>,
    identities: &OccurrenceCoordinator,
) {
    let raw = item["check_id"].as_str().unwrap_or("unknown");
    hit.semgrep_secret = Some(crate::orchestrator::secret_rule(raw));
    hit.semgrep_credential = credential_rule(raw);
    // A colon cannot occur in a valid rule ID. This keeps mismatched or
    // untrusted IDs disjoint from every stripped name, even across batches.
    hit.rule = prefix
        .and_then(|p| raw.strip_prefix(p))
        .filter(|id| !id.is_empty() && id.chars().all(rule_char))
        .map_or_else(
            || format!("opaque:{}", crate::sha256::digest(raw.as_bytes())),
            str::to_owned,
        );
    let mut normalized = item.clone();
    normalized["check_id"] = serde_json::Value::String(hit.rule.clone());
    identities.identify(hit, &normalized);
}

/// Extract rule/file/line metadata from a semgrep JSON report. Split out so the
/// parser is unit-testable without a semgrep install.
pub fn parse_semgrep(
    text: &str,
    target: &Path,
    report: &mut SensorsReport,
    identities: &mut OccurrenceCoordinator,
) {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        return;
    };
    let Some(results) = value.get("results").and_then(|r| r.as_array()) else {
        return;
    };
    for item in results {
        if !item.is_object() {
            continue;
        }
        let file = item
            .get("path")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if let Ok(mut hit) = metadata_hit(
            "semgrep",
            item.get("check_id")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown"),
            &file,
            item.get("start")
                .and_then(|s| s.get("line"))
                .and_then(|v| v.as_u64()),
            target,
        ) {
            identify_semgrep(&mut hit, item, None, identities);
            report.hits.push(hit);
        }
    }
}

/// Run-scoped occurrence identities. Keep this coordinator in the parent that
/// parses every scanner process and batch. Its ephemeral key is never serialized.
/// Authenticate every record, including positioned records, so conflicting input
/// order cannot choose which record receives an unkeyed position identity.
pub struct OccurrenceCoordinator {
    key: String,
}

impl OccurrenceCoordinator {
    pub fn new() -> std::io::Result<Self> {
        Ok(Self {
            key: crate::platform::random_nonce()?,
        })
    }

    fn identify(&self, hit: &mut SensorHit, item: &serde_json::Value) {
        let record = serde_json::to_vec(item).unwrap();
        // HMAC-SHA-256, RFC 2104. random_nonce supplies a 64-byte ASCII key.
        let mut inner_pad = [0x36u8; 64];
        let mut outer_pad = [0x5cu8; 64];
        for (i, byte) in self.key.bytes().enumerate() {
            inner_pad[i] ^= byte;
            outer_pad[i] ^= byte;
        }
        let mut inner = crate::sha256::Sha256::new();
        inner.update(&inner_pad);
        inner.update(b"omgs-occurrence-v2\0");
        inner.update(&record);
        let mut outer = crate::sha256::Sha256::new();
        outer.update(&outer_pad);
        outer.update(&inner.finish());
        hit.occurrence = Some(crate::sha256::hex(&outer.finish()));
        hit.fingerprint = hit_fingerprint(hit);
    }
}

/// Identity uses retained metadata and an opaque occurrence, never match text.
pub fn hit_fingerprint(hit: &SensorHit) -> String {
    let identity = if let Some(package) = &hit.package {
        serde_json::to_vec(&(&hit.tool, &hit.rule, &hit.file, hit.line, package)).unwrap()
    } else if let Some(occurrence) = &hit.occurrence {
        serde_json::to_vec(&(
            "occurrence-v1",
            &hit.tool,
            &hit.rule,
            &hit.file,
            hit.line,
            occurrence,
        ))
        .unwrap()
    } else {
        serde_json::to_vec(&(&hit.tool, &hit.rule, &hit.file, hit.line)).unwrap()
    };
    crate::sha256::digest(&identity)
}

fn field<'a>(value: &'a serde_json::Value, key: &str) -> Result<&'a serde_json::Value, ()> {
    value.as_object().and_then(|v| v.get(key)).ok_or(())
}

fn text(value: &serde_json::Value) -> Result<&str, ()> {
    value.as_str().filter(|s| !s.trim().is_empty()).ok_or(())
}

fn array(value: &serde_json::Value) -> Result<&Vec<serde_json::Value>, ()> {
    value.as_array().ok_or(())
}

// Parser-only callers need no filesystem access. Live scanners supply
// the pinned scope for size and executable classification.
trait HitTarget {
    fn root_path(&self) -> &Path;
    fn classify_hit(&self, p: &Path) -> Result<crate::paths::Class, ()> {
        Ok(crate::paths::classify(&crate::paths::display(p)))
    }
}
impl HitTarget for Path {
    fn root_path(&self) -> &Path {
        self
    }
}
#[cfg(test)]
impl HitTarget for std::path::PathBuf {
    fn root_path(&self) -> &Path {
        self
    }
}
impl HitTarget for crate::policy::Scope {
    fn root_path(&self) -> &Path {
        self.root()
    }
    fn classify_hit(&self, p: &Path) -> Result<crate::paths::Class, ()> {
        if !self.permits(p) {
            return Err(());
        }
        Ok(self.classify(p))
    }
}
fn metadata_hit(
    tool: &str,
    rule: &str,
    file: &str,
    line: Option<u64>,
    target: &(impl HitTarget + ?Sized),
) -> Result<SensorHit, ()> {
    let source = target;
    let target = target.root_path();
    #[cfg(windows)]
    let target_display = crate::platform::mxc_path(target);
    #[cfg(windows)]
    let target = Path::new(&target_display);
    #[cfg(windows)]
    let file_display = crate::platform::mxc_path(Path::new(file));
    #[cfg(windows)]
    let file = file_display.as_str();
    let path = Path::new(file);
    let relative = if path.is_absolute() {
        path.strip_prefix(target).map_err(|_| ())?
    } else {
        path
    };
    if !crate::paths::safe_relative(relative) || line == Some(0) {
        return Err(());
    }
    let class = source.classify_hit(relative)?;
    let mut hit = SensorHit {
        tool: tool.into(),
        rule: crate::platform::escape_controls(rule),
        semgrep_secret: None,
        semgrep_credential: false,
        file: crate::platform::escape_controls(&crate::paths::display(relative)),
        line,
        vendored: class == crate::paths::Class::Vendored,
        class,
        fingerprint: String::new(),
        package: None,
        advisory: None,
        occurrence: None,
        duplicate_sources: None,
    };
    hit.fingerprint = hit_fingerprint(&hit);
    Ok(hit)
}

/// TruffleHog emits JSON objects separated by newlines. An empty stream is a
/// valid zero-hit scan, but any non-JSON line or missing identity aborts it.
fn trufflehog_hits_with_identity(
    output: &str,
    target: &(impl HitTarget + ?Sized),
    identities: &mut OccurrenceCoordinator,
) -> Result<Vec<SensorHit>, ()> {
    let mut hits = Vec::new();
    for line in output.lines().filter(|l| !l.trim().is_empty()) {
        let v = crate::shape::strict_json(line).map_err(|_| ())?;
        let rule = text(field(&v, "DetectorName")?)?;
        let raw = field(&v, "Raw")?.as_str().ok_or(())?;
        let fs = field(field(field(&v, "SourceMetadata")?, "Data")?, "Filesystem")?;
        let file = text(field(fs, "file")?)?;
        let line = field(fs, "line")?.as_u64().filter(|n| *n > 0).ok_or(())?;
        // Even a scanner echoing any raw representation in metadata must
        // not persist it. ExtraData can contain nested detector secret fields.
        fn echoes(value: &serde_json::Value, rule: &str, file: &str) -> bool {
            match value {
                serde_json::Value::String(s) => {
                    !s.is_empty() && (rule.contains(s) || file.contains(s))
                }
                serde_json::Value::Array(a) => a.iter().any(|v| echoes(v, rule, file)),
                serde_json::Value::Object(o) => o.values().any(|v| echoes(v, rule, file)),
                _ => false,
            }
        }
        if (!raw.is_empty() && (rule.contains(raw) || file.contains(raw)))
            || ["RawV2", "ExtraData"]
                .iter()
                .any(|key| v.get(key).is_some_and(|v| echoes(v, rule, file)))
        {
            return Err(());
        }
        let mut hit = metadata_hit("trufflehog", rule, file, Some(line), target)?;
        identities.identify(&mut hit, &v);
        hits.push(hit);
    }
    Ok(hits)
}

#[cfg(test)]
fn osv_hits(output: &str, target: &(impl HitTarget + ?Sized)) -> Result<Vec<SensorHit>, ()> {
    parse_osv(output, target, None, &mut 0)
}

fn parse_osv(
    output: &str,
    target: &(impl HitTarget + ?Sized),
    mut extracted: Option<&mut OsvInventory>,
    dropped: &mut usize,
) -> Result<Vec<SensorHit>, ()> {
    let v = crate::shape::strict_json(output).map_err(|_| ())?;
    let mut hits = Vec::new();
    for source in array(field(&v, "results")?)? {
        let file = text(field(field(source, "source")?, "path")?)?;
        if file.contains(char::REPLACEMENT_CHARACTER) {
            *dropped += 1;
            continue;
        }
        for package in array(field(source, "packages")?)? {
            let info = field(package, "package")?;
            let fields =
                ["name", "version", "ecosystem"].map(|k| info[k].as_str().unwrap_or_default());
            if fields
                .iter()
                .any(|v| v.contains(char::REPLACEMENT_CHARACTER))
            {
                *dropped += 1;
                continue;
            }
            // --all-packages also emits local/unscannable records without a
            // version. They cannot establish successful extraction.
            let inventory_only = extracted.is_some() && package.get("vulnerabilities").is_none();
            let [name, version, ecosystem] = fields.map(crate::platform::escape_controls);
            if let Some(inventory) = extracted.as_deref_mut() {
                let path = Path::new(file);
                if crate::paths::safe_relative(path) {
                    inventory.record(
                        &crate::platform::escape_controls(&crate::paths::display(path)),
                        &ecosystem,
                        &name,
                        &version,
                    );
                }
            }
            if inventory_only {
                continue;
            }
            if fields.iter().any(|v| v.trim().is_empty()) {
                return Err(());
            }
            let identity = PackageIdentity {
                name,
                version,
                ecosystem,
            };
            for vulnerability in array(field(package, "vulnerabilities")?)? {
                let rule = text(field(vulnerability, "id")?)?;
                if rule.contains(char::REPLACEMENT_CHARACTER) {
                    *dropped += 1;
                    continue;
                }
                let mut hit = metadata_hit("osv-scanner", rule, file, None, target)?;
                hit.advisory = Some(crate::dependencies::extract(
                    package,
                    &identity,
                    vulnerability,
                ));
                hit.package = Some(identity.clone());
                hit.fingerprint = hit_fingerprint(&hit);
                hits.push(hit);
            }
        }
    }
    Ok(hits)
}

fn absent(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

fn semgrep_config() -> Result<Option<std::path::PathBuf>, &'static str> {
    let Some(config) = std::env::var_os("OMGS_SEMGREP_CONFIG") else {
        return Ok(None);
    };
    let resolved = std::fs::canonicalize(config).and_then(|path| {
        let meta = path.metadata()?;
        if meta.is_dir() {
            std::fs::read_dir(&path)?;
        } else if !meta.is_file() {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        Ok(path)
    });
    match resolved {
        Ok(path) => Ok(Some(path)),
        Err(e) if absent(&e) => Ok(None),
        Err(_) => Err("configured Semgrep rules are inaccessible or not a file or directory"),
    }
}

// Diagnostic only. Only the normal registry lookup can select an executable.
fn semgrep_path_obstructed() -> Option<String> {
    let path = std::env::var_os("PATH")?;
    let extensions = crate::platform::path_extensions("semgrep");
    for dir in std::env::split_paths(&path).filter(|dir| dir.is_absolute()) {
        for ext in &extensions {
            let candidate = dir.join(format!("semgrep{ext}"));
            let reason = match std::fs::metadata(&candidate) {
                Err(e) if absent(&e) => continue,
                Err(_) => "could not inspect",
                Ok(_) => "could not use",
            };
            let name = crate::platform::bounded_label(&candidate.to_string_lossy(), 512);
            return Some(format!("{reason} Semgrep PATH entry {name}"));
        }
    }
    None
}

fn osv_database() -> Option<std::path::PathBuf> {
    let root = std::env::var_os("OMGS_OSV_DB")
        .map(std::path::PathBuf::from)
        .or_else(|| crate::platform::data_dir().map(|d| d.join("osv-db")))?;
    let root = std::fs::canonicalize(root).ok()?;
    has_osv_archive(&root).then_some(root)
}

fn has_osv_archive(root: &Path) -> bool {
    // Require an existing nonempty ecosystem archive. The scanner validates its
    // contents and fails closed for missing ecosystems or a corrupt archive.
    ["osv-scalibr", "osv-scanner"]
        .into_iter()
        .filter_map(|name| std::fs::read_dir(root.join(name)).ok())
        .flatten()
        .any(|e| {
            e.ok().is_some_and(|e| {
                e.path()
                    .join("all.zip")
                    .metadata()
                    .is_ok_and(|m| m.is_file() && m.len() > 0)
            })
        })
}

fn sensor_limits() -> crate::supervise::Limits {
    crate::supervise::Limits {
        wall_ms: 120_000,
        cpu_secs: Some(120),
        file_size_bytes: Some(16 * 1024 * 1024),
        open_files: Some(256),
        memory_bytes: Some(2 << 30),
        tasks: Some(128),
        output_cap_bytes: 4 * 1024 * 1024,
    }
}

pub(crate) const SEMGREP_MAX_TARGET_BYTES: usize = 1_000_000;

const PARTIAL_OSV: &str = "osv-scanner: partial dependency coverage";
const PARTIAL_SEMGREP: &str = "semgrep: partial results";
const RETAINED_LIMIT: &str = "retained result limit";

impl SensorsReport {
    pub fn osv_partial(&self) -> bool {
        self.gaps.iter().any(|gap| gap.starts_with(PARTIAL_OSV))
    }
    pub(crate) fn semgrep_results_dropped(&self) -> bool {
        self.gaps
            .iter()
            .any(|gap| gap.starts_with(PARTIAL_SEMGREP) && gap.contains(RETAINED_LIMIT))
    }

    pub fn opaque_semgrep_note(&self) -> Option<String> {
        let count = self
            .hits
            .iter()
            .filter(|h| h.opaque_semgrep())
            .map(|h| &h.rule)
            .collect::<BTreeSet<_>>()
            .len();
        (count > 0).then(|| format!("{count} Semgrep rule name(s) could not be made relative. Check the Semgrep version (tested with 1.190.0)."))
    }

    pub fn semgrep_partial(&self) -> bool {
        self.gaps.iter().any(|gap| gap.starts_with(PARTIAL_SEMGREP))
    }
}

// Semgrep 1.190 core_output.py gives OtherParseError and AstBuilderError
// the generic fatal code. Never infer a parse warning from the code alone.
fn warning_files(
    v: &serde_json::Value,
    targets: &[std::path::PathBuf],
    incomplete: &mut BTreeSet<String>,
    exit: i32,
    dropped: &mut usize,
) -> Result<std::collections::BTreeSet<String>, ()> {
    let mut matched_exit = false;
    array(field(v, "results")?)?;
    for pointer in [
        "/skipped_rules",
        "/warnings",
        "/skipped",
        "/skipped_files",
        "/paths/skipped",
    ] {
        if let Some(value) = v.pointer(pointer) {
            if !array(value)?.is_empty() {
                return Err(());
            }
        }
    }
    let mut files = std::collections::BTreeSet::new();
    for error in array(field(v, "errors")?)? {
        let path = text(field(error, "path")?)?;
        let kind = field(error, "type")?;
        let matching = matches!(
            kind.as_str(),
            Some("Timeout" | "Out of memory" | "Stack overflow" | "Internal matching error")
        );
        let code = match kind.as_str() {
            _ if matching => 2,
            Some("Other syntax error" | "AST builder error") => 2,
            Some("Syntax error" | "Lexical error") | None => 3,
            _ => return Err(()),
        };
        matched_exit |= exit == code;
        if error["code"].as_i64() != Some(code.into())
            || error["level"] != "warn"
            || !crate::paths::safe_relative(Path::new(path))
            || (matching && path.contains(char::REPLACEMENT_CHARACTER))
            || (!error["rule_id"].is_null()
                && (!matching
                    || text(&error["rule_id"])?
                        .contains(|c: char| c.is_control() || c == char::REPLACEMENT_CHARACTER)))
        {
            return Err(());
        }
        text(field(error, "message")?)?;
        if !kind.is_string() {
            let [tag, locations] = array(kind)?.as_slice() else {
                return Err(());
            };
            let locations = array(locations)?;
            if tag != "PartialParsing" || locations.is_empty() {
                return Err(());
            }
            for location in locations {
                if location["path"] != path {
                    return Err(());
                }
                for pos in [&location["start"], &location["end"]] {
                    if pos["line"].as_u64().unwrap_or(0) == 0
                        || pos["col"].as_u64().unwrap_or(0) == 0
                        || pos["offset"].as_u64().is_none()
                    {
                        return Err(());
                    }
                }
            }
        }
        if matching {
            // Compare raw names before display escaping. A control-bearing
            // name must match exactly, even across path normalization.
            let exact = path.contains(char::is_control);
            if !targets.iter().any(|p| {
                if exact {
                    p.as_os_str() == path
                } else {
                    p == Path::new(path)
                }
            }) {
                return Err(());
            }
            incomplete.insert(crate::paths::display(Path::new(path)));
        } else if path.contains(char::REPLACEMENT_CHARACTER) {
            *dropped += 1;
        } else {
            files.insert(crate::paths::display(Path::new(path)));
        }
    }
    if !matched_exit {
        return Err(());
    }
    files.retain(|p| !incomplete.contains(p));
    Ok(files)
}

fn semgrep_gap(files: &BTreeSet<String>) -> String {
    coverage_gap(files, "parsed")
}
fn coverage_gap(files: &BTreeSet<String>, action: &str) -> String {
    // Keep complete JSON strings only. Include the full set in the identity
    // even when a path or the list is too long to display.
    let mut shown = Vec::new();
    let mut remaining = 4096;
    for path in files.iter().take(128) {
        let quoted = crate::platform::escape_controls(&serde_json::to_string(path).unwrap());
        if quoted.len() > remaining {
            break;
        }
        remaining -= quoted.len();
        shown.push(quoted);
    }
    let mut gap = format!(
        "{PARTIAL_SEMGREP}; {} file(s) could not be fully {action}: [{}]",
        files.len(),
        shown.join(", ")
    );
    if shown.len() < files.len() {
        gap.push_str(&format!(
            "; {} omitted; path set {}",
            files.len() - shown.len(),
            crate::sha256::digest(&serde_json::to_vec(files).unwrap())
        ));
    }
    gap
}

// Reserve half of each artifact for inventory, other scanners, gap metadata
// and duplicate provenance. Tests may lower the budget, never increase it.
fn retained_limit() -> usize {
    use crate::run_artifact::{LEDGER_BYTES, SENSORS_BYTES, SENSOR_HITS_BYTES};
    let limit = LEDGER_BYTES.min(SENSORS_BYTES).min(SENSOR_HITS_BYTES) as usize / 2;
    #[cfg(debug_assertions)]
    if let Some(bytes) = std::env::var("OMGS_TEST_SEMGREP_RETAINED_BYTES")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        return limit.min(bytes);
    }
    limit
}

// Count the actual pretty-printed bytes without allocating a second copy
// of a potentially oversized scanner response.
struct RemainingBytes(usize);

impl std::io::Write for RemainingBytes {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(buf.len())
            .ok_or(std::io::ErrorKind::WriteZero)?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn projection_size(value: &impl serde::Serialize, remaining: usize) -> Result<usize, String> {
    let mut budget = RemainingBytes(remaining);
    serde_json::to_writer_pretty(&mut budget, value).map_err(|_| RETAINED_LIMIT.to_owned())?;
    Ok(remaining - budget.0)
}

// Measure each batch before committing it. The nested hit array also bounds
// the standalone hit file (less indentation). Charge the larger projection
// before deduplication so each running total is conservative.
fn retained_batch(
    hits: Vec<SensorHit>,
    remaining: usize,
) -> Result<(Vec<SensorHit>, usize), String> {
    if hits.is_empty() {
        return Ok((hits, 0));
    }
    let batch = SensorsReport {
        osv_extracted: Default::default(),
        tools_run: vec![],
        tools_unavailable: vec![],
        hits,
        gaps: vec![],
    };
    let hit_bytes = projection_size(&batch, remaining)?;
    let mut ledger = crate::ledger::Ledger::default();
    seed_units(&batch, &mut ledger);
    let bytes = hit_bytes.max(projection_size(&ledger, remaining)?);
    Ok((batch.hits, bytes))
}

#[derive(Default)]
struct SemgrepResults {
    prefix: Option<String>,
    retained_bytes: usize,
    parsed: BTreeSet<String>,
    incomplete: BTreeSet<String>,
    diagnostics: BTreeSet<String>,
    dropped: usize,
    hits: Vec<SensorHit>,
    ran: bool,
    failures: BTreeSet<String>,
    size_reports: BTreeSet<String>,
}

impl SemgrepResults {
    fn accept(
        &mut self,
        paths: &[std::path::PathBuf],
        oversized: &BTreeSet<std::path::PathBuf>,
        output: &str,
        code: i32,
        target: &impl HitTarget,
        identities: &mut OccurrenceCoordinator,
    ) -> Result<(), String> {
        if !(0..=3).contains(&code) {
            return Err(format!("scan failed (exit={code})"));
        }
        let malformed = || "malformed JSON output or missing required metadata".to_owned();
        let doc = crate::shape::strict_json(output).map_err(|_| malformed())?;
        let mut dropped = 0;
        let mut parsed = BTreeSet::new();
        let mut incomplete = BTreeSet::new();
        if matches!(code, 2 | 3) {
            parsed = warning_files(&doc, paths, &mut incomplete, code, &mut dropped)
                .map_err(|_| format!("scan failed (exit={code})"))?;
        }
        if doc.get("paths").is_some_and(|paths| !paths.is_object()) {
            return Err(malformed());
        }
        // Validate the entire document before publishing any reasons or hits.
        // On successful exits the scanner can still report incomplete coverage.
        let mut reasons = BTreeSet::new();
        let mut size_reports = BTreeSet::new();
        for key in [
            "/errors",
            "/warnings",
            "/skipped_rules",
            "/skipped",
            "/skipped_files",
            "/paths/skipped",
        ] {
            if key == "/errors" && matches!(code, 2 | 3) {
                continue;
            }
            if let Some(value) = doc.pointer(key) {
                let entries = value.as_array().ok_or_else(malformed)?;
                if entries
                    .iter()
                    .any(|entry| !entry.is_object() && text(entry).is_err())
                {
                    return Err(malformed());
                }
                // Only an independently confirmed target-size omission can
                // share the existing disclosure. Unknown or mixed skips block.
                if !entries.is_empty()
                    && matches!(key, "/skipped" | "/skipped_files" | "/paths/skipped")
                    && entries.iter().all(|e| {
                        matches!(
                            e["reason"].as_str(),
                            Some("too_big" | "exceeded_size_limit" | "size limit")
                        ) && e["path"]
                            .as_str()
                            .is_some_and(|p| oversized.contains(Path::new(p)))
                    })
                {
                    size_reports.insert(key[1..].replace('/', "."));
                    continue;
                }
                if !entries.is_empty() {
                    reasons.insert(format!(
                        "tool reported skipped input or diagnostics ({})",
                        key[1..].replace('/', ".")
                    ));
                    incomplete.extend(paths.iter().map(|p| crate::paths::display(p)));
                }
            }
        }
        let hits = simple_hits_from_value(
            "semgrep",
            &doc,
            target,
            identities,
            &mut dropped,
            self.prefix.as_deref(),
        )
        .map_err(|_| malformed())?;
        let (hits, bytes) =
            retained_batch(hits, retained_limit().saturating_sub(self.retained_bytes))?;
        self.retained_bytes += bytes;
        self.size_reports.extend(size_reports);
        self.diagnostics.extend(reasons);
        self.ran = true;
        self.dropped += dropped;
        self.parsed.extend(parsed);
        self.incomplete.extend(incomplete);
        self.hits.extend(hits);
        Ok(())
    }

    fn fail(&mut self, paths: &[std::path::PathBuf], reason: String) {
        self.failures.insert(reason);
        self.incomplete
            .extend(paths.iter().map(|p| crate::paths::display(p)));
    }

    fn finish(self, report: &mut SensorsReport) {
        if !self.size_reports.is_empty() {
            if let Some(summary) = report.gaps.iter_mut().find(|g| size_summary(g)) {
                summary.push_str(&format!(
                    " (reported in {})",
                    self.size_reports.into_iter().collect::<Vec<_>>().join(", ")
                ));
            }
        }
        if !self.failures.is_empty() && !self.ran && self.incomplete.is_empty() {
            report
                .gaps
                .push(format!("{PARTIAL_SEMGREP}; whole input was not checked"));
        }
        report.gaps.extend(
            self.failures
                .into_iter()
                .map(|reason| format!("{PARTIAL_SEMGREP}; {reason}")),
        );
        if self.ran {
            report.tools_run.push("semgrep".into());
        }
        report.hits.extend(self.hits);
        report.gaps.extend(
            self.diagnostics
                .into_iter()
                .map(|reason| format!("{PARTIAL_SEMGREP}; {reason}")),
        );
        if self.dropped > 0 {
            report.gaps.push(format!(
                "{PARTIAL_SEMGREP}; {} entry/entries omitted due to ambiguous identifiers",
                self.dropped
            ));
        }
        if !self.parsed.is_empty() {
            report.gaps.push(semgrep_gap(&self.parsed));
        }
        if !self.incomplete.is_empty() {
            report.gaps.push(coverage_gap(&self.incomplete, "scanned"));
        }
    }
}

pub fn windows_background_session() -> bool {
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn ProcessIdToSessionId(process: u32, session: *mut u32) -> i32;
        }
        static BACKGROUND: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *BACKGROUND.get_or_init(|| {
            let mut session = 0;
            // SAFETY: session is writable for the duration of this synchronous call.
            unsafe { ProcessIdToSessionId(std::process::id(), &mut session) != 0 && session == 0 }
        })
    }
    #[cfg(not(windows))]
    false
}

fn scanner_failure(mut reason: String, background: bool) -> String {
    if background {
        reason.push_str("; Windows background session cannot run this scanner. Run omgs from a signed-in desktop session.");
    }
    reason
}

fn scanner_has_results(
    tool: &str,
    code: i32,
    report: &mut SensorsReport,
    version_hint: &str,
) -> bool {
    // OSV-Scanner's documented ErrNoPackagesFound has no results to parse.
    if tool == "osv-scanner" && code == 128 {
        report.tools_run.push(tool.into());
        report.gaps.push(
            "osv-scanner: no packages extracted; dependency files may be absent, empty, unsupported or unreadable; no dependencies checked".into(),
        );
        return false;
    }
    if code != 0 && !(matches!(tool, "osv-scanner" | "semgrep" | "gitleaks") && code == 1) {
        report.gaps.push(scanner_failure(
            format!(
                "{tool}: scan failed, timed out, or output incomplete (exit={code}){version_hint}"
            ),
            windows_background_session(),
        ));
        return false;
    }
    true
}

enum ScanSetup {
    Ready(Installation, Option<std::path::PathBuf>),
    Missing(&'static str),
    Blocked(String),
}

// Only a confirmed absence is optional for a configured Semgrep scan.
// An unsafe installation must never enable PATH fallback or imply absence.
fn resolve_for_scan(scanner: Scanner) -> ScanSetup {
    let rules = if scanner.name() == "semgrep" {
        match semgrep_config() {
            Ok(Some(config)) => Some(config),
            Ok(None) => {
                return ScanSetup::Missing(
                    "local rules required; registry fetching is disabled inside MXC",
                )
            }
            Err(reason) => return ScanSetup::Blocked(reason.into()),
        }
    } else {
        None
    };
    match scanner.resolve() {
        Ok(Some(installation)) => ScanSetup::Ready(installation, rules),
        Ok(None) if rules.is_some() => semgrep_path_obstructed().map_or(
            ScanSetup::Missing("not present on PATH"),
            ScanSetup::Blocked,
        ),
        Ok(None) => ScanSetup::Missing("not present on PATH"),
        Err(reason) if rules.is_some() => ScanSetup::Blocked(reason.into()),
        Err(reason) => ScanSetup::Missing(reason),
    }
}

fn unchecked_semgrep(reason: &str) -> String {
    format!("{PARTIAL_SEMGREP}; whole input was not checked; {reason}")
}

fn run_offline(
    scanner: Scanner,
    target: &crate::policy::Scope,
    artifacts: &Path,
    report: &mut SensorsReport,
    identities: &mut OccurrenceCoordinator,
    osv_inventory: bool,
) {
    let tool = scanner.name();
    let (executable, rules) = match resolve_for_scan(scanner) {
        ScanSetup::Ready(installation, rules) => (installation.path, rules),
        ScanSetup::Blocked(reason) => {
            report.gaps.push(unchecked_semgrep(&reason));
            return;
        }
        ScanSetup::Missing(reason) => {
            report.tools_unavailable.push(tool.into());
            report.gaps.push(format!("{tool}: {reason}"));
            return;
        }
    };
    let prefix = rules.as_ref().and_then(|path| {
        let root = if path.is_dir() {
            path
        } else if path.is_file() {
            path.parent()?
        } else {
            return None;
        };
        root.to_str()?;
        Some(semgrep_prefix(
            &crate::platform::mxc_path(root),
            cfg!(windows),
        ))
    });
    let mut readonly = Vec::new();
    let mut env = Vec::new();
    let mut args: Vec<String> = match (tool, rules) {
        ("osv-scanner", _) => {
            let Some(db) = osv_database() else {
                report
                    .gaps
                    .push("osv-scanner: osv database not present; no download attempted".into());
                return;
            };
            env.push(format!(
                "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY={}",
                crate::platform::mxc_path(&db)
            ));
            readonly.push(db);
            [
                "scan",
                "source",
                "--offline",
                "--offline-vulnerabilities",
                "--format=json",
                "--recursive",
                "--no-call-analysis",
                "--no-resolve",
                "--no-ignore",
                "--config",
                "{config}",
                "{target}",
            ]
            .map(str::to_string)
            .to_vec()
        }
        (_, Some(config)) => {
            let mut args = [
                "scan",
                "--json",
                "--strict",
                "--quiet",
                "--metrics=off",
                "--disable-version-check",
                "--disable-nosem",
                "--no-git-ignore",
                "--max-memory=512",
                "--jobs=1",
                "--config",
            ]
            .map(str::to_string)
            .to_vec();
            args.insert(1, format!("--max-target-bytes={SEMGREP_MAX_TARGET_BYTES}"));
            args.push(crate::platform::mxc_path(&config));
            args.push("{target}".into());
            readonly.push(config);
            args
        }
        ("gitleaks", _) => [
            "detect",
            "--source",
            "{target}",
            "--no-git",
            "--ignore-gitleaks-allow",
            "--report-format",
            "json",
            "--report-path",
            "-",
            "--config",
            "{config}",
        ]
        .map(str::to_string)
        .to_vec(),
        _ => [
            "filesystem",
            "--no-verification",
            "--no-update",
            "--json",
            "--no-ignore-tag",
            "{target}",
        ]
        .map(str::to_string)
        .to_vec(),
    };
    // Avoid expanding normal audit output against the bounded capture.
    if tool == "osv-scanner" && osv_inventory {
        args.insert(2, "--all-packages".into());
    }
    let request = crate::sandbox::SensorRequest {
        executable: &executable,
        args,
        target: target.target(),
        artifacts,
        readonly,
        env,
        limits: sensor_limits(),
        semgrep: tool == "semgrep",
        config: if tool == "gitleaks" {
            GITLEAKS_CONFIG
        } else {
            ""
        },
        ignore_files: match tool {
            "semgrep" => &[".semgrepignore"],
            "gitleaks" => &[".gitleaksignore"],
            _ => &[],
        },
    };
    if tool == "semgrep" {
        let mut merged = SemgrepResults {
            prefix,
            ..Default::default()
        };
        let mut gaps = Vec::new();
        let result = crate::sandbox::scan_batches(
            target,
            request,
            &mut gaps,
            &mut |paths, oversized, result| {
                if let Err(reason) = result.and_then(|(output, code)| {
                    merged.accept(paths, oversized, &output, code, target, identities)
                }) {
                    // Staging and batch limits can also reach this callback without a launch.
                    let failed =
                        reason.starts_with("scan failed") || reason.starts_with("malformed JSON");
                    merged.fail(
                        paths,
                        scanner_failure(reason, failed && windows_background_session()),
                    );
                }
            },
        );
        report
            .gaps
            .extend(gaps.into_iter().map(|g| format!("semgrep: {g}")));
        if let Err(reason) = result {
            if crate::supervise::interruption::pending() {
                report.gaps.push(format!("semgrep: {reason}"));
                return;
            }
            if merged.ran {
                merged.failures.insert("supervision incomplete".into());
            }
            merged.fail(&[], reason);
        }
        merged.finish(report);
        let mut seen = BTreeSet::new();
        report
            .gaps
            .retain(|gap| !gap.starts_with(PARTIAL_SEMGREP) || seen.insert(gap.clone()));
        return;
    }
    let result = crate::sandbox::run_scoped_sensor(target, request);
    let (output, code, gaps) = match result {
        Ok(result) => result,
        Err(reason) => {
            let failed = reason.starts_with("scan failed,");
            report.gaps.push(scanner_failure(
                format!("{tool}: {reason}"),
                failed && windows_background_session(),
            ));
            return;
        }
    };
    report
        .gaps
        .extend(gaps.into_iter().map(|g| format!("{tool}: {g}")));
    let version_hint = if tool == "gitleaks" {
        "; check the installed version (OMGS requires gitleaks 8.23.0 or newer)"
    } else {
        ""
    };
    let mut dropped = 0;
    if !scanner_has_results(tool, code, report, version_hint) {
        return;
    }
    let hits = if tool != "osv-scanner" && output.contains('\u{fffd}') {
        Err(())
    } else {
        match tool {
            "trufflehog" => trufflehog_hits_with_identity(&output, target, identities),
            "osv-scanner" => parse_osv(
                &output,
                target,
                osv_inventory.then_some(&mut report.osv_extracted),
                &mut dropped,
            ),
            "gitleaks" => {
                simple_hits_with_identity(tool, &output, target, identities, &mut dropped)
            }
            _ => unreachable!(),
        }
    };
    // Preserve only the existence of diagnostics or skipped inputs, never
    // their raw text or file contents. Tool-reported omissions are accountable.
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&output) {
        for key in [
            "errors",
            "skipped",
            "skipped_files",
            "warnings",
            "paths.skipped",
        ] {
            let value = if key == "paths.skipped" {
                v.pointer("/paths/skipped")
            } else {
                v.get(key)
            };
            if value.is_some_and(|v| !v.is_null() && v.as_array().is_none_or(|a| !a.is_empty())) {
                report.gaps.push(format!(
                    "{tool}: tool reported skipped input or diagnostics ({key})"
                ));
            }
        }
    }
    match hits {
        Ok(hits) => {
            report.tools_run.push(tool.into());
            if dropped > 0 {
                report.gaps.push(format!(
                    "{PARTIAL_OSV}; {dropped} entry/entries omitted due to ambiguous identifiers"
                ));
            }

            report.hits.extend(hits);
        }
        Err(()) => report.gaps.push(format!(
            "{tool}: malformed JSON output or missing required metadata{version_hint}"
        )),
    }
}

fn simple_hits_with_identity(
    tool: &str,
    output: &str,
    target: &(impl HitTarget + ?Sized),
    identities: &mut OccurrenceCoordinator,
    dropped: &mut usize,
) -> Result<Vec<SensorHit>, ()> {
    let v = crate::shape::strict_json(output).map_err(|_| ())?;
    simple_hits_from_value(tool, &v, target, identities, dropped, None)
}

fn simple_hits_from_value(
    tool: &str,
    v: &serde_json::Value,
    target: &(impl HitTarget + ?Sized),
    identities: &mut OccurrenceCoordinator,
    dropped: &mut usize,
    prefix: Option<&str>,
) -> Result<Vec<SensorHit>, ()> {
    let items = if tool == "semgrep" {
        array(field(v, "results")?)?
    } else {
        array(v)?
    };
    let mut hits = Vec::new();
    for item in items {
        let (rule, file, line) = if tool == "semgrep" {
            let rule = text(field(item, "check_id")?)?;
            let file = text(field(item, "path")?)?;
            if [rule, file]
                .iter()
                .any(|v| v.contains(char::REPLACEMENT_CHARACTER))
            {
                *dropped += 1;
                continue;
            }
            (
                rule,
                file,
                field(field(item, "start")?, "line")?.as_u64().ok_or(())?,
            )
        } else {
            (
                text(field(item, "RuleID")?)?,
                text(field(item, "File")?)?,
                field(item, "StartLine")?.as_u64().ok_or(())?,
            )
        };
        // Semgrep paths in the disposable copy are returned relative to the
        // scan root by requesting a relative target from that copy's parent.
        let mut hit = metadata_hit(tool, rule, file, Some(line), target)?;
        if tool == "semgrep" {
            identify_semgrep(&mut hit, item, prefix, identities);
        } else {
            identities.identify(&mut hit, item);
        }
        hits.push(hit);
    }
    Ok(hits)
}

#[cfg(test)]
fn simple_hits(tool: &str, output: &str, target: &Path) -> Result<Vec<SensorHit>, ()> {
    simple_hits_with_identity(
        tool,
        output,
        target,
        &mut OccurrenceCoordinator::new().map_err(|_| ())?,
        &mut 0,
    )
}

#[cfg(test)]
fn trufflehog_hits(output: &str, target: &Path) -> Result<Vec<SensorHit>, ()> {
    trufflehog_hits_with_identity(
        output,
        target,
        &mut OccurrenceCoordinator::new().map_err(|_| ())?,
    )
}

fn size_summary(gap: &str) -> bool {
    gap.strip_prefix("semgrep: ")
        .and_then(|s| s.split_once(' '))
        .is_some_and(|(count, rest)| {
            count.parse::<usize>().is_ok()
                && rest.starts_with("input files exceed Semgrep's 1000000 byte target limit")
        })
}

pub(crate) fn ledger_gap(gap: &str) -> bool {
    gap.contains("input entries/subtrees skipped")
        || gap.starts_with(PARTIAL_SEMGREP)
        || gap.starts_with(PARTIAL_OSV)
}

/// Only consecutive manifest rows for the same scanner belong to a seeded
/// omission. Unmatched rows must remain visible as standalone limits.
pub(crate) fn gap_rows(report: &SensorsReport) -> impl Iterator<Item = (&str, bool)> {
    let mut manifest_tool = None;
    report.gaps.iter().map(move |gap| {
        let (tool, detail) = gap.split_once(": ").unwrap_or(("", gap));
        let manifest = manifest_tool == Some(tool) && detail.starts_with("input skip: ");
        if !manifest {
            manifest_tool = gap
                .contains("input entries/subtrees skipped")
                .then_some(tool);
        }
        (gap.as_str(), manifest)
    })
}

pub(crate) fn scanner_limits(report: &SensorsReport) -> Vec<String> {
    let mut limits = Vec::new();
    let mut unavailable: std::collections::BTreeSet<_> = report
        .tools_unavailable
        .iter()
        .map(String::as_str)
        .collect();
    for (gap, manifest) in gap_rows(report) {
        if manifest {
            continue;
        }
        let tool = gap.split_once(": ").map_or("", |(tool, _)| tool);
        if ledger_gap(gap) {
            continue;
        }
        if unavailable.remove(tool) {
            limits.push(format!("Scanner unavailable: {gap}"));
        } else {
            limits.push(format!("Scanner limit: {gap}"));
        }
    }
    for tool in &report.tools_unavailable {
        if unavailable.remove(tool.as_str()) {
            limits.push(format!("Scanner unavailable: {tool}"));
        }
    }
    limits
}

/// Every code hit has its own candidate unit so one resolution cannot hide
/// another hit from the same tool. Excluded classes retain their group review.
pub fn seed_units(report: &SensorsReport, ledger: &mut crate::ledger::Ledger) {
    for (i, gap) in report
        .gaps
        .iter()
        .enumerate()
        .filter(|(_, gap)| ledger_gap(gap))
    {
        let id = if gap.starts_with(PARTIAL_SEMGREP) || gap.starts_with(PARTIAL_OSV) {
            let tool = if gap.starts_with(PARTIAL_OSV) {
                "osv-scanner"
            } else {
                "semgrep"
            };
            format!(
                "inventory:sensor-partial:{tool}:{}",
                crate::sha256::digest(gap.as_bytes())
            )
        } else {
            format!("inventory:sensor-input:{i}")
        };
        if !ledger.units.iter().any(|u| u.id == id) {
            let mut unit = crate::ledger::Unit::new(&id, "bounded sensor input", &[], "blocked");
            unit.note = Some(gap.clone());
            unit.extra.insert(
                "inventory_gap_reason".into(),
                if gap.starts_with(PARTIAL_OSV) {
                    serde_json::json!("OSV dependency coverage incomplete; review dependency inputs")
                } else if gap.starts_with(PARTIAL_SEMGREP) {
                    serde_json::json!("Semgrep coverage incomplete; review affected input")
                } else {
                    serde_json::json!("sensor input skipped; reconcile retained path/reason manifest in sensors.json")
                },
            );
            ledger.units.push(unit);
        }
    }
    let mut ids: BTreeSet<_> = ledger.units.iter().map(|u| u.id.clone()).collect();
    for hit in report
        .hits
        .iter()
        .filter(|h| h.class == crate::paths::Class::Code)
    {
        let id = format!("sensor:{}:{}", hit.tool, hit.fingerprint);
        if ids.insert(id.clone()) {
            let mut unit = crate::ledger::Unit::new(&id, &hit.file, &["sensor_hit"], "candidate");
            if let Some(p) = &hit.package {
                use crate::platform::bounded_label as bounded;
                unit.description = Some(format!(
                    "OSV match · {} {} ({}) · {} · {}",
                    bounded(&p.name, 192),
                    bounded(&p.version, 96),
                    bounded(&p.ecosystem, 64),
                    bounded(&hit.rule, 128),
                    bounded(&hit.file, 512)
                ));
            }
            ledger.units.push(unit);
        }
    }
    // A scanner may see a file omitted by inventory limits or link handling.
    // It still needs an exclusion group even when inventory never seeded one.
    let classes: std::collections::BTreeSet<_> = report.hits.iter().map(|h| h.class).collect();
    for class in classes {
        let Some((id, _)) = crate::paths::exclusion_group(class) else {
            continue;
        };
        let paths: std::collections::BTreeSet<_> = report
            .hits
            .iter()
            .filter(|h| h.class == class)
            .map(|h| h.file.clone())
            .collect();
        if !paths.is_empty() && !ledger.units.iter().any(|u| u.id == id) {
            let mut unit =
                crate::ledger::Unit::new(id, "sensor hit exclusion group", &[], "planned");
            unit.extra
                .insert("excluded_count".into(), serde_json::json!(paths.len()));
            unit.extra.insert(
                "excluded_paths".into(),
                serde_json::json!(paths.into_iter().take(20).collect::<Vec<_>>()),
            );
            ledger.units.push(unit);
        }
    }
}

pub fn reconcile(report: &SensorsReport, ledger: &crate::ledger::Ledger) -> Vec<String> {
    let mut expected = crate::ledger::Ledger::default();
    seed_units(report, &mut expected);
    expected
        .units
        .iter()
        .filter_map(
            |expected| match ledger.units.iter().find(|u| u.id == expected.id) {
                Some(u)
                    if crate::ledger::is_exclusion(expected) || u.surface == expected.surface =>
                {
                    None
                }
                _ => Some(format!(
                    "sensor hit '{}' has no matching ledger unit",
                    expected.id
                )),
            },
        )
        .collect()
}

/// The summary and the standalone hit list must agree. Neither malformed
/// artifact can be silently ignored during reporting or reconciliation.
pub fn read_report(dir: &Path) -> Result<Option<SensorsReport>, String> {
    let report = match crate::run_artifact::optional_text(
        dir,
        Path::new("sensors.json"),
        crate::run_artifact::SENSORS_BYTES,
    )? {
        Some(text) => Some(crate::shape::sensors(&text).map_err(|e| format!("sensors.json: {e}"))?),
        None => None,
    };
    if let Some(text) = crate::run_artifact::optional_text(
        dir,
        Path::new("sensor-hits.json"),
        crate::run_artifact::SENSOR_HITS_BYTES,
    )? {
        let value = crate::shape::strict_json(&text)?;
        if !value
            .as_array()
            .is_some_and(|hits| hits.iter().all(|h| h.is_object()))
        {
            return Err("sensor-hits.json must be an array of hit objects".into());
        }
        let hits: Vec<SensorHit> =
            serde_json::from_value(value).map_err(|_| "invalid sensor-hits.json")?;
        if report.as_ref().map(|r| &r.hits) != Some(&hits) {
            return Err("sensor-hits.json disagrees with sensors.json".into());
        }
    }
    Ok(report)
}

/// Azure Functions keys need not carry the signatures recognized by default rules.
/// Keep this URL-specific to avoid treating arbitrary base64 values as credentials.
pub const GITLEAKS_CONFIG: &str = r#"[extend]
useDefault = true

[[rules]]
id = "omgs-azure-functions-url-key"
description = "Azure Functions URL code parameter"
regex = '''(?i)https://[a-z0-9.-]+\.azurewebsites\.net/[^\s"'<>]*[?&]code=([a-z0-9_+/%=-]{32,})'''
secretGroup = 1
keywords = ["azurewebsites.net"]
"#;

#[cfg(test)]
mod offline_tests {
    use super::*;
    use serde_json::json;

    fn parse_warning_files(
        output: &str,
        exit: i32,
        dropped: &mut usize,
    ) -> Result<BTreeSet<String>, ()> {
        warning_files(
            &crate::shape::strict_json(output).map_err(|_| ())?,
            &[],
            &mut BTreeSet::new(),
            exit,
            dropped,
        )
    }

    #[test]
    fn semgrep_root_does_not_enter_occurrence_or_fingerprint() {
        let mut ids = OccurrenceCoordinator::new().unwrap();
        let mut expected = None;
        for (root, windows, prefix) in [
            ("/.hidden/a.b c/rules", false, "hidden.a.bc.rules."),
            ("/opt/one/.hidden/é !", false, "opt.one..hidden.."),
            (r"C:\Users\A B\.rules", true, "C.Users.AB..rules."),
            (r"\\host\share\rules", true, "hostshare.rules."),
        ] {
            assert_eq!(semgrep_prefix(root, windows), prefix);
            let mut merged = SemgrepResults {
                prefix: Some(semgrep_prefix(root, windows)),
                ..Default::default()
            };
            let doc = json!({"results":[{"check_id":format!("{prefix}js.lang.sink"),"path":"a.rs","start":{"line":1}}]});
            merged
                .accept(
                    &[],
                    &BTreeSet::new(),
                    &doc.to_string(),
                    0,
                    &Path::new("target").to_owned(),
                    &mut ids,
                )
                .unwrap();
            let hit = merged.hits.pop().unwrap();
            assert_eq!(hit.rule, "js.lang.sink");
            assert_eq!(expected.get_or_insert_with(|| hit.clone()), &hit);
        }
    }

    #[test]
    fn rejected_documents_leave_no_diagnostics_or_hits() {
        let mut merged = SemgrepResults::default();
        let mut ids = OccurrenceCoordinator::new().unwrap();
        let target = std::path::PathBuf::from("fixture");
        let files = ["a%.rs".into()];
        let hit = json!({"check_id":"rule","path":"a%.rs","start":{"line":1}});
        for bad in [
            json!({"warnings":["private"],"skipped_files":false,"results":[hit]}),
            json!({"warnings":[false],"results":[hit]}),
            json!({"errors":[{}],"results":[hit,{}]}),
        ] {
            assert!(merged
                .accept(
                    &files,
                    &BTreeSet::new(),
                    &bad.to_string(),
                    0,
                    &target,
                    &mut ids
                )
                .is_err());
            assert!(
                merged.diagnostics.is_empty()
                    && merged.hits.is_empty()
                    && merged.incomplete.is_empty()
                    && !merged.ran
            );
        }
        let doc = json!({"results":[hit],"errors":[{"type":"Timeout","code":2,"level":"warn","message":"discard","path":"a%.rs"}]});
        merged
            .accept(
                &files,
                &BTreeSet::new(),
                &doc.to_string(),
                2,
                &target,
                &mut ids,
            )
            .unwrap();
        merged.fail(&files, "failure".into());
        assert_eq!(merged.incomplete, BTreeSet::from(["a%25.rs".into()]));
        assert_eq!(
            merged.hits,
            simple_hits_with_identity("semgrep", &doc.to_string(), &target, &mut ids, &mut 0)
                .unwrap()
        );
    }

    #[test]
    fn matching_warnings_require_staged_paths_and_valid_metadata() {
        for kind in [
            "Timeout",
            "Out of memory",
            "Stack overflow",
            "Internal matching error",
        ] {
            let warning = json!({"code":2,"level":"warn","message":"discard","path":"a.rs","type":kind,"rule_id":"fixture"});
            let accepted = |error| {
                let v = json!({"results":[],"errors":[error]});
                let mut failed = BTreeSet::new();
                warning_files(&v, &["a.rs".into()], &mut failed, 2, &mut 0).is_ok()
                    && failed.contains("a.rs")
            };
            assert!(accepted(warning.clone()));
            let mut absent = warning.clone();
            absent.as_object_mut().unwrap().remove("rule_id");
            assert!(accepted(absent));
            for (key, bad) in [
                ("level", json!("error")),
                ("path", json!("../a.rs")),
                ("path", json!("unknown.rs")),
                ("rule_id", json!(false)),
                ("rule_id", json!(" ")),
                ("rule_id", json!("�")),
                ("code", json!(3)),
                ("type", json!("Unknown")),
            ] {
                let mut error = warning.clone();
                error[key] = bad;
                assert!(!accepted(error));
            }
        }
    }

    #[test]
    fn only_structured_target_parse_warnings_can_salvage_exit_three() {
        let pos = json!({"line":1, "col":1, "offset":0});
        let loc = json!({"path":"broken.swift","start":pos,"end":pos});
        let warning = json!({"code":3,"level":"warn","message":"omitted","path":"broken.swift","type":["PartialParsing",[loc]]});
        let mut v = json!({"results":[],"errors":[warning,warning]});
        let count = |v: &serde_json::Value| {
            parse_warning_files(&v.to_string(), 3, &mut 0).map(|files| files.len())
        };
        v["errors"][0]["message"] = json!("�\n".repeat(100_000));
        assert_eq!(count(&v), Ok(1));
        v["errors"][0] = warning.clone();
        v["errors"][0]["type"][1][0]["path"] = json!("broken�.swift");
        assert!(count(&v).is_err());
        v["errors"][0] = warning.clone();
        for kind in ["Lexical error", "Syntax error"] {
            v["errors"][1]["type"] = json!(kind);
            v["errors"][1]["path"] = json!("other.swift");
            assert_eq!(count(&v), Ok(2));
        }
        for kind in ["Other syntax error", "AST builder error"] {
            let yaml =
                json!({"code":2,"level":"warn","message":"omitted","path":"helm.yaml","type":kind});
            let single = json!({"results":[],"errors":[yaml]});
            assert!(parse_warning_files(&single.to_string(), 2, &mut 0).is_ok());
            assert!(count(&single).is_err());
            v["errors"][1] = yaml;
            assert_eq!(count(&v), Ok(2));
            assert!(parse_warning_files(&v.to_string(), 2, &mut 0).is_ok());
        }
        for kind in [
            "Rule parse error",
            "SemgrepWarning",
            "SemgrepError",
            "InvalidRuleSchemaError",
            "UnknownLanguageError",
            "Invalid YAML",
            "Semgrep match found",
            "Too many matches",
            "Fatal error",
            "Fixpoint timeout",
            "Timeout during interfile analysis",
            "OOM during interfile analysis",
            "Missing plugin",
            "Pattern parse error",
            "Incompatible rule",
            "PatternParseError",
            "IncompatibleRule",
            "DependencyResolutionError",
        ] {
            for tag in [json!(kind), json!([kind, [loc]])] {
                v["errors"][1]["type"] = tag;
                assert!(
                    parse_warning_files(&v.to_string(), 2, &mut 0).is_err(),
                    "{kind}"
                );
                assert!(count(&v).is_err());
            }
        }
        v["errors"][1]["code"] = json!(3);
        for kind in [
            json!("Timeout"),
            json!("Out of memory"),
            json!("Fatal error"),
            json!("Pattern parse error"),
            json!("Invalid YAML"),
            json!("Unknown"),
            json!("PartialParsing"),
            json!(["PartialParsing", []]),
            json!(["PartialParsing", [{}]]),
            json!(["PartialParsing", [loc]]),
        ] {
            v["errors"][1]["type"] = kind;
            assert!(count(&v).is_err());
        }
        for (key, bad) in [
            ("level", json!("error")),
            ("code", json!(2)),
            ("rule_id", json!("rule")),
            ("path", json!("../escape")),
            ("path", json!("broken�.swift")),
            ("message", json!("")),
        ] {
            v["errors"][1] = warning.clone();
            v["errors"][1][key] = bad;
            assert!(count(&v).is_err());
        }
        for key in ["level", "type", "path", "code", "message"] {
            v["errors"][1] = warning.clone();
            v["errors"][1].as_object_mut().unwrap().remove(key);
            assert!(count(&v).is_err());
        }
        for invalid in [
            json!({"errors":[warning]}),
            json!({"results":[]}),
            json!({"results":[],"errors":[]}),
            json!({"results":[],"errors":[warning],"skipped_rules":[{}]}),
            json!({"results":[],"errors":[warning],"paths":{"skipped":[{}]}}),
        ] {
            assert!(count(&invalid).is_err());
        }
        assert!(parse_warning_files("{", 3, &mut 0).is_err());
    }

    #[test]
    fn semgrep_only_rejects_replacement_in_identifiers() {
        let target = Path::new(".");
        let mut doc = json!({"results":[{"check_id":"rule","path":"good.py","start":{"line":1},"extra":{"lines":"�"}}]});
        assert!(simple_hits("semgrep", &doc.to_string(), target).is_ok());
        for key in ["path", "check_id"] {
            let old = doc["results"][0][key].take();
            doc["results"][0][key] = json!("bad�");
            assert!(simple_hits("semgrep", &doc.to_string(), target)
                .unwrap()
                .is_empty());
            doc["results"][0][key] = old;
        }
    }

    #[test]
    fn only_manifest_rows_bound_to_a_seeded_gap_are_reconciled_together() {
        let report = SensorsReport {
            osv_extracted: Default::default(),
            tools_run: vec!["semgrep".into()],
            tools_unavailable: vec!["other".into()],
            hits: vec![],
            gaps: vec![
                "semgrep: 2 input entries/subtrees skipped".into(),
                "semgrep: input skip: first".into(),
                "semgrep: input skip: second".into(),
                "other: input skip: unmatched".into(),
                "semgrep: scan failed".into(),
            ],
        };
        let mut ledger = crate::ledger::Ledger::default();
        seed_units(&report, &mut ledger);
        assert_eq!(ledger.units.len(), 1);
        assert_eq!(ledger.units[0].status, "blocked");
        assert_eq!(
            scanner_limits(&report),
            [
                "Scanner unavailable: other: input skip: unmatched",
                "Scanner limit: semgrep: scan failed",
            ]
        );
    }

    #[test]
    fn partial_unit_tracks_paths_even_beyond_the_display_limit() {
        let mut files =
            std::collections::BTreeSet::from(["a\\\"\n.js".to_string(), "z".repeat(5000)]);
        let gap = semgrep_gap(&files);
        assert!(gap.contains("1 omitted") && !gap.contains('\n') && gap.len() < 500);
        let mut report = SensorsReport {
            osv_extracted: Default::default(),
            tools_run: vec![],
            tools_unavailable: vec![],
            hits: vec![],
            gaps: vec![gap],
        };
        let mut ledger = crate::ledger::Ledger::default();
        seed_units(&report, &mut ledger);
        ledger.units[0].status = "covered".into();
        report.gaps.insert(0, "other: unrelated".into());
        seed_units(&report, &mut ledger);
        assert_eq!(ledger.units.len(), 1);
        files.replace("y".repeat(5000));
        files.remove(&"z".repeat(5000));
        report.gaps[1] = semgrep_gap(&files);
        assert!(!reconcile(&report, &ledger).is_empty());
        seed_units(&report, &mut ledger);
        assert_eq!(ledger.units.len(), 2);
        assert_eq!(ledger.units[1].status, "blocked");
    }

    #[test]
    fn background_session_advice_preserves_gap_classification() {
        for gap in [
            "semgrep: partial results; scan failed (exit=-1073741502)",
            "trufflehog: scan failed, timed out, or output incomplete (exit=2)",
        ] {
            assert_eq!(scanner_failure(gap.into(), false), gap);
            let warned = scanner_failure(gap.into(), true);
            assert_eq!(warned, format!("{gap}; Windows background session cannot run this scanner. Run omgs from a signed-in desktop session."));
            assert_eq!(ledger_gap(&warned), ledger_gap(gap));
        }
    }

    #[test]
    fn only_osv_exit_128_records_a_run_without_dependency_coverage() {
        let mut report = SensorsReport {
            osv_extracted: Default::default(),
            tools_run: vec![],
            tools_unavailable: vec![],
            hits: vec![],
            gaps: vec![],
        };
        for code in [0, 1] {
            assert!(scanner_has_results("osv-scanner", code, &mut report, ""));
        }
        assert!(!scanner_has_results("osv-scanner", 128, &mut report, ""));
        assert_eq!(report.tools_run, ["osv-scanner"]);
        assert_eq!(
            report.gaps,
            ["osv-scanner: no packages extracted; dependency files may be absent, empty, unsupported or unreadable; no dependencies checked"]
        );
        for (tool, code) in [
            ("osv-scanner", 2),
            ("osv-scanner", 127),
            ("osv-scanner", 129),
            ("osv-scanner", 130),
            ("semgrep", 128),
        ] {
            assert!(!scanner_has_results(tool, code, &mut report, ""));
            assert!(report.gaps.last().unwrap().contains("scan failed"));
            assert_eq!(report.tools_run.len(), 1);
        }
    }

    #[test]
    fn osv_requires_a_nonempty_archive_in_either_layout() {
        let root = crate::platform::temp_root()
            .unwrap()
            .join(crate::platform::random_nonce().unwrap());
        for layout in ["osv-scanner", "osv-scalibr"] {
            let archive = root.join(layout).join("PyPI/all.zip");
            std::fs::create_dir_all(archive.parent().unwrap()).unwrap();
            std::fs::write(&archive, []).unwrap();
            assert!(!has_osv_archive(&root));
            std::fs::write(&archive, b"archive").unwrap();
            assert!(has_osv_archive(&root));
            std::fs::remove_file(archive).unwrap();
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    const OCCURRENCE_FIXTURE_ENV: &str = "OMGS_TEST_OCCURRENCE_FIXTURE";

    #[test]
    fn same_line_occurrences_remain_distinct_and_exact_repeats_merge() {
        let target = Path::new("/target");
        for tool in ["gitleaks", "semgrep", "trufflehog"] {
            let first = match tool {
                "gitleaks" => json!({"RuleID":"fixture", "File":"src/app.rs", "StartLine":2,
                    "StartColumn":1, "EndColumn":8, "Secret":"first-synthetic-match"}),
                "semgrep" => json!({"check_id":"fixture", "path":"src/app.rs",
                    "start":{"line":2,"col":1}, "end":{"line":2,"col":8},
                    "extra":{"lines":"first-synthetic-match"}}),
                _ => truffle(),
            };
            let mut second = first.clone();
            let mut third = first.clone();
            match tool {
                "gitleaks" => {
                    second["Secret"] = json!("second-synthetic-match");
                    third["StartColumn"] = json!(20);
                }
                "semgrep" => {
                    second["extra"]["lines"] = json!("second-synthetic-match");
                    third["start"]["col"] = json!(20);
                }
                _ => {
                    second["Raw"] = json!("second-synthetic-match");
                    third["SourceMetadata"]["Data"]["Filesystem"]["column"] = json!(20);
                }
            }
            let items = vec![first.clone(), second, third, first];
            let mut hits = if tool == "trufflehog" {
                trufflehog_hits(
                    &items
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join("\n"),
                    target,
                )
                .unwrap()
            } else {
                let value = if tool == "semgrep" {
                    json!({"results":items})
                } else {
                    json!(items)
                };
                simple_hits(tool, &value.to_string(), target).unwrap()
            };
            deduplicate_hits(&mut hits);
            assert_eq!(hits.len(), 3, "{tool}");
            assert_eq!(hits[0].duplicate_sources.as_ref().unwrap().count, 1);
            let serialized = serde_json::to_string(&hits).unwrap();
            for secret in [
                "first-synthetic-match",
                "second-synthetic-match",
                "secret-value",
            ] {
                assert!(!serialized.contains(secret));
            }
            let mut ledger = crate::ledger::Ledger::default();
            seed_units(
                &SensorsReport {
                    osv_extracted: Default::default(),
                    tools_run: vec![],
                    tools_unavailable: vec![],
                    hits,
                    gaps: vec![],
                },
                &mut ledger,
            );
            assert_eq!(ledger.units.len(), 3);
        }
    }

    #[test]
    fn occurrence_process_fixture() {
        if let Ok(record) = std::env::var(OCCURRENCE_FIXTURE_ENV) {
            // Serial libtest output can leave its test label on the current line.
            crate::out::line("");
            crate::out::line(&format!("OCCURRENCE_RECORD:{record}"));
        }
    }

    #[test]
    fn identities_span_parser_calls_and_processes_without_order_dependence() {
        let dir = crate::platform::temp_root().unwrap().join(format!(
            "omgs-occurrence-{}",
            crate::platform::random_nonce().unwrap()
        ));
        crate::platform::create_private_tree(&dir).unwrap();
        let home = dir.join("home");
        crate::platform::private_dir(&home).unwrap();
        let target = &dir;
        let mut identities = OccurrenceCoordinator::new().unwrap();
        for tool in ["semgrep", "gitleaks", "trufflehog"] {
            for positioned in [true, false] {
                let first = match tool {
                    "semgrep" => {
                        json!({"check_id":"fixture", "path":"src/app.rs", "start":{"line":1}, "extra":{"lines":"first-private-match"}})
                    }
                    "gitleaks" => {
                        json!({"RuleID":"fixture", "File":"src/app.rs", "StartLine":1, "Secret":"first-private-match"})
                    }
                    _ => truffle(),
                };
                let mut first = first;
                if positioned {
                    match tool {
                        "semgrep" => first["start"]["col"] = json!(1),
                        "gitleaks" => first["StartColumn"] = json!(1),
                        _ => first["SourceMetadata"]["Data"]["Filesystem"]["column"] = json!(1),
                    }
                }
                let mut second = first.clone();
                match tool {
                    "semgrep" => second["extra"]["lines"] = json!("second-private-match"),
                    "gitleaks" => second["Secret"] = json!("second-private-match"),
                    _ => second["Raw"] = json!("second-private-match"),
                }
                // A fresh coordinator with the same run key must assign the
                // same identities even when its first conflicting record changes.
                let reverse = OccurrenceCoordinator {
                    key: identities.key.clone(),
                };
                let mut forward_hits = Vec::new();
                let mut reverse_hits = Vec::new();
                for item in [&first, &second] {
                    let mut hit =
                        metadata_hit(tool, "fixture", "src/app.rs", Some(1), target).unwrap();
                    identities.identify(&mut hit, item);
                    forward_hits.push(hit.occurrence);
                }
                for item in [&second, &first] {
                    let mut hit =
                        metadata_hit(tool, "fixture", "src/app.rs", Some(1), target).unwrap();
                    reverse.identify(&mut hit, item);
                    reverse_hits.push(hit.occurrence);
                }
                reverse_hits.reverse();
                assert_eq!(forward_hits, reverse_hits);
                let mut hits = Vec::new();
                for item in [&first, &second, &second, &first] {
                    // Independent scanner processes emit their batches; only the
                    // parent owns the run key and assigns occurrence identities.
                    let output = std::process::Command::new(std::env::current_exe().unwrap())
                        .args([
                            "--exact",
                            "sensors::offline_tests::occurrence_process_fixture",
                            "--nocapture",
                        ])
                        .env("OMGS_HOME", &home)
                        .env("RUSTUP_AUTO_INSTALL", "0")
                        .env("RUST_TEST_THREADS", "1")
                        .env(OCCURRENCE_FIXTURE_ENV, item.to_string())
                        .output()
                        .unwrap();
                    assert!(output.status.success());
                    let stdout = String::from_utf8(output.stdout).unwrap();
                    let record = stdout
                        .lines()
                        .find_map(|line| line.strip_prefix("OCCURRENCE_RECORD:"))
                        .unwrap();
                    if tool == "trufflehog" {
                        hits.extend(
                            trufflehog_hits_with_identity(record, target, &mut identities).unwrap(),
                        );
                    } else {
                        let item: serde_json::Value = serde_json::from_str(record).unwrap();
                        let batch = if tool == "semgrep" {
                            json!({"results":[item]})
                        } else {
                            json!([item])
                        };
                        hits.extend(
                            simple_hits_with_identity(
                                tool,
                                &batch.to_string(),
                                target,
                                &mut identities,
                                &mut 0,
                            )
                            .unwrap(),
                        );
                        if tool == "semgrep" {
                            let mut report = SensorsReport {
                                osv_extracted: Default::default(),
                                tools_run: vec![],
                                tools_unavailable: vec![],
                                hits: vec![],
                                gaps: vec![],
                            };
                            parse_semgrep(&batch.to_string(), target, &mut report, &mut identities);
                            assert_eq!(
                                report.hits.last().unwrap().occurrence,
                                hits.last().unwrap().occurrence
                            );
                        }
                    }
                }
                assert_eq!(hits[0].occurrence, hits[3].occurrence);
                assert_eq!(hits[1].occurrence, hits[2].occurrence);
                assert_ne!(hits[0].occurrence, hits[1].occurrence);
                deduplicate_hits(&mut hits);
                assert_eq!(hits.len(), 2);
                assert!(hits
                    .iter()
                    .all(|hit| hit.duplicate_sources.as_ref().unwrap().count == 1));
                let serialized = serde_json::to_string(&hits).unwrap();
                assert!(!serialized.contains("private-match"));
                assert!(!serialized.contains(&identities.key));
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn positioned_identity_is_keyed_even_for_short_secret_guesses() {
        for tool in ["gitleaks", "semgrep", "trufflehog"] {
            let mut expected = None;
            for guess in ["0000", "0427", "9999"] {
                let item = match tool {
                    "gitleaks" => json!({"StartColumn":1,"EndColumn":8,"Secret":guess}),
                    "semgrep" => json!({"start":{"col":1},"end":{"col":8},"extra":{"lines":guess}}),
                    _ => json!({"SourceMetadata":{"Data":{"Filesystem":{"column":1}}},"Raw":guess}),
                };
                let mut hit =
                    metadata_hit(tool, "fixture", "src/app.rs", Some(2), Path::new("/target"))
                        .unwrap();
                OccurrenceCoordinator::new()
                    .unwrap()
                    .identify(&mut hit, &item);
                if let Some(expected) = &expected {
                    assert_ne!(&hit, expected);
                } else {
                    expected = Some(hit);
                }
            }
        }
    }

    #[test]
    fn semgrep_duplicate_classes_fail_closed_in_either_order() {
        let mut hit = metadata_hit("semgrep", "sink", "a.rs", Some(1), Path::new(".")).unwrap();
        hit.occurrence = Some("a".repeat(64));
        for (a, b, expected) in [
            (Some(false), Some(true), Some(true)),
            (None, Some(true), Some(true)),
            (None, Some(false), None),
        ] {
            for (first, second) in [(a, b), (b, a)] {
                let mut hits = vec![hit.clone(), hit.clone()];
                hits[0].semgrep_secret = first;
                hits[1].semgrep_secret = second;
                hits[1].semgrep_credential = true;
                deduplicate_hits(&mut hits);
                assert_eq!(hits.len(), 1);
                assert_eq!(hits[0].semgrep_secret, expected);
                assert!(hits[0].indicates_secret() && hits[0].semgrep_credential);
            }
        }
    }

    #[test]
    fn semgrep_sharing_and_rotation_are_separate_decisions() {
        for rule in [
            "csrf-token-missing",
            "passport-session",
            "jwt-none-alg",
            "bearer-log",
            "pass.token.sink",
        ] {
            assert!(crate::orchestrator::secret_rule(rule));
            assert!(!credential_rule(rule));
        }
        assert!(credential_rule("generic.secrets.sink"));
    }

    #[test]
    fn legacy_line_only_identity_requires_regeneration_without_merging() {
        let hit = metadata_hit(
            "gitleaks",
            "fixture",
            "src/app.rs",
            Some(1),
            Path::new("/target"),
        )
        .unwrap();
        let fingerprint = hit.fingerprint.clone();
        let mut hits = vec![hit.clone(), hit];
        deduplicate_hits(&mut hits);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].fingerprint, fingerprint);
        let report = SensorsReport {
            osv_extracted: Default::default(),
            tools_run: vec![],
            tools_unavailable: vec![],
            hits,
            gaps: vec![],
        };
        assert!(
            crate::shape::sensors(&serde_json::to_string(&report).unwrap())
                .unwrap_err()
                .contains("regenerate")
        );
    }

    fn truffle() -> serde_json::Value {
        json!({"DetectorName":"fixture","Raw":"secret-value","SourceMetadata":{"Data":{"Filesystem":{"file":"src/app.rs","line":2}}}})
    }
    #[test]
    fn trufflehog_required_fields_and_shapes_fail_closed() {
        let target = Path::new("/target");
        let valid = truffle();
        assert_eq!(
            trufflehog_hits(&valid.to_string(), target).unwrap().len(),
            1
        );
        assert!(trufflehog_hits("", target).unwrap().is_empty());
        for pointer in [
            "/DetectorName",
            "/Raw",
            "/SourceMetadata",
            "/SourceMetadata/Data",
            "/SourceMetadata/Data/Filesystem",
            "/SourceMetadata/Data/Filesystem/file",
            "/SourceMetadata/Data/Filesystem/line",
        ] {
            for replacement in [serde_json::Value::Null, json!([]), json!({})] {
                let mut value = valid.clone();
                *value.pointer_mut(pointer).unwrap() = replacement;
                assert!(
                    trufflehog_hits(&value.to_string(), target).is_err(),
                    "{pointer}"
                );
            }
            let mut value = valid.clone();
            let (parent, key) = pointer.rsplit_once('/').unwrap();
            value
                .pointer_mut(parent)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .remove(key);
            assert!(
                trufflehog_hits(&value.to_string(), target).is_err(),
                "{pointer}"
            );
        }
        for file in ["../outside.rs", "/outside.rs", "src/secret-value.rs", ""] {
            let mut value = valid.clone();
            value["SourceMetadata"]["Data"]["Filesystem"]["file"] = json!(file);
            assert!(trufflehog_hits(&value.to_string(), target).is_err());
        }
        let mut value = valid.clone();
        value["SourceMetadata"]["Data"]["Filesystem"]["line"] = json!(0);
        assert!(trufflehog_hits(&value.to_string(), target).is_err());
        assert!(trufflehog_hits(&format!("{valid}\n{{broken"), target).is_err());
        assert!(trufflehog_hits(r#"{"DetectorName":"x","DetectorName":"y"}"#, target).is_err());
    }
    #[test]
    fn osv_ambiguous_metadata_only_drops_affected_entries() {
        let valid = json!({"source":{"path":"Cargo.lock"},"packages":[{"package":{"name":"a","version":"1","ecosystem":"crates.io"},"vulnerabilities":[{"id":"OSV-1","details":"�"}]}]});
        for pointer in [
            "/source/path",
            "/packages/0/package/name",
            "/packages/0/package/version",
            "/packages/0/package/ecosystem",
            "/packages/0/vulnerabilities/0/id",
        ] {
            let mut bad = valid.clone();
            *bad.pointer_mut(pointer).unwrap() = json!("bad�");
            let mut dropped = 0;
            let hits = parse_osv(
                &json!({"results":[bad,valid]}).to_string(),
                Path::new("."),
                None,
                &mut dropped,
            )
            .unwrap();
            assert_eq!(hits.len(), 1);
            assert_eq!(dropped, 1);
        }
    }

    #[test]
    fn osv_inventory_keeps_unversioned_entries() {
        let mut extracted = OsvInventory::default();
        let doc = json!({"results":[{"source":{"path":"yarn.lock"},"packages":[{"package":{"name":"local","ecosystem":"npm"}}]},{"source":{"path":"package-lock.json"},"packages":[{"package":{"name":"ok","version":"1","ecosystem":"npm"}}]}]});
        assert!(parse_osv(
            &doc.to_string(),
            Path::new("."),
            Some(&mut extracted),
            &mut 0
        )
        .unwrap()
        .is_empty());
        let mut expected = OsvInventory::default();
        expected.record("package-lock.json", "npm", "ok", "1");
        expected.record("yarn.lock", "npm", "local", "");
        assert_eq!(extracted, expected);
    }

    #[test]
    fn osv_required_fields_and_shapes_fail_closed() {
        let target = Path::new("/target");
        let valid = json!({"results":[{"source":{"path":"Cargo.lock"},"packages":[{"package":{"name":"a","version":"1","ecosystem":"crates.io"},"vulnerabilities":[{"id":"OSV-1"}]}]}]});
        assert_eq!(osv_hits(&valid.to_string(), target).unwrap().len(), 1);
        assert!(osv_hits(r#"{"results":[]}"#, target).unwrap().is_empty());
        for pointer in [
            "/results",
            "/results/0/source",
            "/results/0/source/path",
            "/results/0/packages",
            "/results/0/packages/0/package",
            "/results/0/packages/0/package/name",
            "/results/0/packages/0/package/version",
            "/results/0/packages/0/package/ecosystem",
            "/results/0/packages/0/vulnerabilities",
            "/results/0/packages/0/vulnerabilities/0/id",
        ] {
            let mut value = valid.clone();
            *value.pointer_mut(pointer).unwrap() = serde_json::Value::Null;
            assert!(osv_hits(&value.to_string(), target).is_err(), "{pointer}");
            let mut value = valid.clone();
            let (parent, key) = pointer.rsplit_once('/').unwrap();
            value
                .pointer_mut(parent)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .remove(key);
            assert!(osv_hits(&value.to_string(), target).is_err(), "{pointer}");
        }
        assert!(osv_hits(r#"{"results":[],"results":[]}"#, target).is_err());
        assert!(osv_hits("[]", target).is_err());
    }
    #[test]
    fn alternate_raw_representations_cannot_echo_into_metadata() {
        for key in ["RawV2", "ExtraData"] {
            let mut value = truffle();
            value[key] = json!({"nested": ["alternate-secret"]});
            value["DetectorName"] = json!("rule-alternate-secret");
            assert!(trufflehog_hits(&value.to_string(), Path::new("/target")).is_err());
        }
    }

    #[test]
    fn enumerated_releases_do_not_mask_or_contradict_range_fixes() {
        let p = PackageIdentity {
            name: "demo_pkg".into(),
            ecosystem: "PyPI".into(),
            version: "2.0.0".into(),
        };
        let mut v = json!({"affected":[{"package":{"name":"Demo-Pkg","ecosystem":"PyPI"},
            "versions":["1.0a1","2.0.0","2.1.0"],
            "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.0.0"},{"introduced":"2.0.0"},{"fixed":"2.2.0"}]}]}]});
        assert_eq!(
            crate::dependencies::extract(&json!({}), &p, &v).fixed_versions,
            ["2.2.0"]
        );
        let git = json!({"type":"GIT","events":[{"introduced":"0"}]});
        v["affected"][0]["ranges"]
            .as_array_mut()
            .unwrap()
            .push(git.clone());
        assert_eq!(
            crate::dependencies::extract(&json!({}), &p, &v).fixed_versions,
            ["2.2.0"]
        );
        let mut separate = v.clone();
        let mut git_only = v["affected"][0].clone();
        git_only["ranges"] = json!([git]);
        separate["affected"].as_array_mut().unwrap().push(git_only);
        assert!(crate::dependencies::extract(&json!({}), &p, &separate)
            .fixed_versions
            .is_empty());
        v["affected"][0]["versions"] = json!(["2.2.0"]);
        assert!(crate::dependencies::extract(&json!({}), &p, &v)
            .fixed_versions
            .is_empty());
    }

    #[test]
    fn package_severity_and_withdrawal_are_display_only() {
        let p = json!({"name":"demo_pkg","version":"1.0","ecosystem":"PyPI"});
        let mut v = json!({"id":"DEMO","affected":[
            {"package":{"name":"other","ecosystem":"PyPI"},"severity":[{"score":"CRITICAL"}]},
            {"package":{"name":"demo_pkg","ecosystem":"npm"},"severity":[{"score":"LOW"}]},
            {"package":{"name":"Demo-Pkg","ecosystem":"PyPI"},"severity":[{"score":"CVSS:3.1/AV:N"},{"score":"High "}]}
        ],"details":"\n# Heading\n  \nTitle\n===\n  ## More\n  Useful <text>\nignored"});
        let parse = |v: &serde_json::Value| {
            let input = json!({"results":[{"source":{"path":"requirements.txt"},"packages":[{"package":p,"vulnerabilities":[v]}]}]});
            osv_hits(&input.to_string(), Path::new("/target"))
                .unwrap()
                .pop()
                .unwrap()
        };
        let original = parse(&v);
        let a = original.advisory.as_ref().unwrap();
        assert_eq!(a.summary, "Useful <text>");
        assert_eq!(a.severity, "High");
        assert!(!a.withdrawn);
        v["withdrawn"] = json!("2026-01-01T00:00:00Z");
        v["affected"][2]["severity"][1]["score"] =
            json!("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
        let hit = parse(&v);
        assert_eq!(original.fingerprint, hit.fingerprint);
        assert_eq!(original.occurrence, hit.occurrence);
        let report = SensorsReport {
            hits: vec![hit],
            tools_run: vec!["osv-scanner".into()],
            tools_unavailable: vec![],
            gaps: vec![],
            osv_extracted: Default::default(),
        };
        let mut ledger = crate::ledger::Ledger::default();
        seed_units(&report, &mut ledger);
        assert_eq!(ledger.units.len(), 1);
        assert!(ledger.units[0].description.is_some() && ledger.units[0].note.is_none());
        for html in [true, false] {
            let table = crate::dependencies::table(&report, html);
            assert!(table.contains("CRITICAL 9.8") && table.contains("withdrawn · DEMO"));
        }
        v["database_specific"] = json!({"severity":" High "});
        assert_eq!(parse(&v).advisory.unwrap().severity, "High");
    }

    #[test]
    fn dependency_table_and_identity_contract() {
        let package = json!({"name":"demo","version":"1.0.0","ecosystem":"npm"});
        let advisory = |id: &str, severity: &str, fixed: &str| {
            json!({
                "id":id,"aliases":["CVE-1234"],"summary":"Example","database_specific":{"severity":severity},
                "affected":[{"package":package,"ranges":[{"type":"SEMVER","events":[
                    {"introduced":"0"},{"fixed":fixed},{"introduced":"2.0.0"},{"fixed":"2.1.0"}
                ]}]}]
            })
        };
        let mut input = json!({"results":[{"source":{"path":"package-lock.json"},"packages":[{
            "package":package,"dependency_groups":["dev"],"vulnerabilities":[advisory("A","LOW","1.2.0"),advisory("B","HIGH","1.10.0")]
        }]}]});
        let parse = |input: &serde_json::Value| SensorsReport {
            hits: osv_hits(&input.to_string(), Path::new("/target")).unwrap(),
            tools_run: vec!["osv-scanner".into()],
            tools_unavailable: vec![],
            gaps: vec![],
            osv_extracted: Default::default(),
        };
        let report = parse(&input);
        let md = crate::dependencies::table(&report, false);
        assert_eq!(md, include_str!("../tests/golden/dependencies.md"));
        let mut ledger = crate::ledger::Ledger::default();
        seed_units(&report, &mut ledger);
        let u = &ledger.units[0];
        let id = u.id.clone();
        assert!(u.note.is_none());
        let note = u.description.as_ref().unwrap();
        assert!(note.contains("demo 1.0.0 (npm) · A · package-lock.json"));
        let mut edited = ledger.clone();
        edited.units[0].status = "blocked".into();
        edited.units[0].note = Some(format!("  {note}"));
        assert!(crate::ledger::validate_ledger(&edited)
            .iter()
            .any(|e| e.contains("requires a note")));
        assert!(crate::ledger::set_status(&mut ledger, &id, "deferred", &[], None).is_err());
        crate::ledger::set_status(&mut ledger, &id, "deferred", &[], Some("needs review")).unwrap();
        assert_eq!(ledger.units[1].status, "candidate");

        let meta = crate::report::ReportMeta {
            persona: "builder".into(),
            coverage: ledger.units.clone(),
            ..Default::default()
        };
        let md =
            crate::report::render_markdown(&crate::model::FindingsFile { findings: vec![] }, &meta);
        assert!(md
            .contains("OSV match · demo 1.0.0 (npm) · A · package-lock.json), note: needs review"));

        let mut vectors = input.clone();
        let items = &mut vectors["results"][0]["packages"][0]["vulnerabilities"];
        let vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
        items[1] = json!({"id":"B","severity":[{"score":"CVSS:4.0/AV:N"},{"score":vector}],
            "details":format!("<tag> | {}\nignored second line", "x".repeat(400))});
        items
            .as_array_mut()
            .unwrap()
            .push(json!({"id":"C","severity":[{"score":"CVSS:4.0/AV:N"}]}));
        let updated = parse(&vectors);
        for (h, other) in report.hits.iter().zip(&updated.hits) {
            assert_eq!(h.fingerprint, other.fingerprint);
            assert_eq!(h.occurrence, other.occurrence);
        }
        let rows = crate::dependencies::rows(&updated);
        let details = &rows[0][4];
        assert!(
            details[0].starts_with("CRITICAL 9.8, from CVSS vector") && details[0].contains(vector)
        );
        assert!(details[1].starts_with("unrated"));
        assert!(details[2].starts_with("LOW"));
        for html in [true, false] {
            let text = crate::dependencies::table(&updated, html);
            assert!(text.contains(if html { "&lt;tag&gt;" } else { "&#60;tag&#62;" }));
            assert!(text.contains('…') && !text.contains("ignored second line"));
        }

        let mut old = serde_json::to_value(&report).unwrap();
        for hit in old["hits"].as_array_mut().unwrap() {
            hit.as_object_mut().unwrap().remove("advisory");
        }
        let old = crate::shape::sensors(&old.to_string()).unwrap();
        assert!(crate::dependencies::table(&old, false).contains("not stated"));
        for (h, o) in report.hits.iter().zip(old.hits) {
            assert_eq!(hit_fingerprint(h), hit_fingerprint(&o));
            assert_eq!(h.occurrence, o.occurrence);
        }

        let p = &mut input["results"][0]["packages"][0];
        p["dependency_groups"] = json!(["dev", "runtime"]);
        p["vulnerabilities"][1]["affected"][0]["ranges"][0]["events"] =
            json!([{"introduced":"0"},{"fixed":"2.0.1"}]);
        p["vulnerabilities"][0]["summary"] = json!(format!(
            "�\n## forged | [link](https://bad) <script>\u{1b}\u{202e}{}",
            "x".repeat(900)
        ));
        let mut other = p.clone();
        other["package"]["version"] = json!("2.0.0");
        input["results"][0]["packages"]
            .as_array_mut()
            .unwrap()
            .push(other);
        let hostile = parse(&input);
        assert_eq!(hostile.hits.len(), 4);
        let rows = crate::dependencies::rows(&hostile);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0][3], ["not stated"]);
        assert_eq!(rows[1][3], ["2.1.0"]);
        assert!(rows[0][1][0].ends_with("not stated"));
        let md = crate::dependencies::table(&hostile, false);
        assert!(!md.contains("https://") && !md.contains("[link]") && !md.contains("\n## forged"));
        assert!(md
            .lines()
            .filter(|l| l.starts_with('|'))
            .all(|l| l.matches('|').count() == 6));
        let html = crate::dependencies::table(&hostile, true);
        assert!(html.contains("&lt;script&gt;") && !html.contains("<script>"));
        assert!(!html.contains(['\u{1b}', '\u{202e}']) && html.contains('…'));
    }

    #[test]
    fn legacy_osv_artifacts_require_regeneration() {
        let hit = metadata_hit(
            "osv-scanner",
            "OSV-1",
            "Cargo.lock",
            None,
            Path::new("/target"),
        )
        .unwrap();
        let report = SensorsReport {
            osv_extracted: Default::default(),
            tools_run: vec![],
            tools_unavailable: vec![],
            hits: vec![hit],
            gaps: vec![],
        };
        assert!(
            crate::shape::sensors(&serde_json::to_string(&report).unwrap())
                .unwrap_err()
                .contains("regenerate")
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_metadata_preserves_literal_windows_looking_names() {
        let hit = metadata_hit(
            "trufflehog",
            "fixture",
            r"\\?\vendor/lib.rs",
            Some(1),
            Path::new("/target"),
        )
        .unwrap();
        assert_eq!(hit.class, crate::paths::Class::Code);
        assert_eq!(hit.file, "%5C%5C?%5Cvendor/lib.rs");
    }
    #[test]
    fn every_parser_escapes_control_paths_and_markdown_metadata_is_literal() {
        let file = "src/new\nline\r\u{1b}[31m`<img src=x>.rs";
        let target = Path::new("/target");
        let expected = crate::platform::escape_controls(&crate::paths::display(Path::new(file)));
        let mut truffle = truffle();
        truffle["SourceMetadata"]["Data"]["Filesystem"]["file"] = json!(file);
        let osv = json!({"results":[{"source":{"path":file},"packages":[{"package":{"name":"<b>p</b>\nsecond","version":"1`","ecosystem":"test"},"vulnerabilities":[{"id":"OSV-1"}]}]}]});
        let semgrep = json!({"results":[{"check_id":"<script>\r\n# heading","path":file,"start":{"line":1}}]});
        let gitleaks = json!([{"RuleID":"fixture","File":file,"StartLine":1}]);
        let mut report = SensorsReport {
            osv_extracted: Default::default(),
            tools_run: vec![],
            tools_unavailable: vec![],
            hits: vec![],
            gaps: vec![],
        };
        report
            .hits
            .extend(trufflehog_hits(&truffle.to_string(), target).unwrap());
        report
            .hits
            .extend(osv_hits(&osv.to_string(), target).unwrap());
        report
            .hits
            .extend(simple_hits("semgrep", &semgrep.to_string(), target).unwrap());
        report
            .hits
            .extend(simple_hits("gitleaks", &gitleaks.to_string(), target).unwrap());
        parse_semgrep(
            &semgrep.to_string(),
            target,
            &mut report,
            &mut OccurrenceCoordinator::new().unwrap(),
        );
        assert!(report.hits.iter().all(|h| h.file == expected));
        let markdown = crate::report::sensor_section(Some(&report), false);
        assert!(!markdown.contains(['\r', '\u{1b}']));
        // Backticks, HTML and Markdown are literal inside the longer span.
        assert!(markdown.contains("<img"));
        assert!(!markdown.contains("<script>"));
        assert_eq!(
            markdown
                .lines()
                .filter(|l| l.starts_with("- `` ") && l.ends_with(" ``"))
                .count(),
            4
        );
        assert!(markdown.contains("&#60;b&#62;p&#60;/b&#62;&#92;nsecond"));
        // Also protect report rendering of older, unescaped metadata.
        report.hits[0].file = file.into();
        let markdown = crate::report::sensor_section(Some(&report), false);
        assert!(!markdown.contains(['\r', '\u{1b}']));
        assert!(!markdown.contains("new\nline"));
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn launchd_result_transport_preserves_sensor_capture_caps() {
        use crate::supervise::{run, MacOwnership};
        use std::process::Command;
        let dir = crate::platform::temp_root().unwrap().join(format!(
            "omgs-result-output-{}",
            crate::platform::random_nonce().unwrap()
        ));
        crate::platform::create_private_dir_new(&dir).unwrap();
        let payload = dir.join("payload");
        let command = || {
            let mut cmd = Command::new("/bin/cat");
            cmd.arg(&payload).env_clear().current_dir(&dir);
            cmd
        };
        // Use the owning sensor policy, including its unchanged deadline.
        let limits = sensor_limits();
        let cap = limits.output_cap_bytes;
        for count in [1024 * 1024, cap - 1, cap, cap + 1] {
            // ASCII, JSON's worst-case control escaping, and lossy UTF-8.
            for byte in [b'A', 0, 255] {
                std::fs::write(&payload, vec![byte; count]).unwrap();
                let direct = run(command(), &limits, None);
                let owned = run(command(), &limits, Some(&MacOwnership::default()));
                assert!(
                    direct.success && owned.success,
                    "cap={cap}, count={count}, byte={byte}; direct exit={:?}, timeout={}, capture={}, cleanup={}, notes={:?}; launchd exit={:?}, timeout={}, capture={}, cleanup={}, notes={:?}",
                    direct.exit_code, direct.timed_out, direct.capture_complete, direct.cleanup_complete, direct.notes,
                    owned.exit_code, owned.timed_out, owned.capture_complete, owned.cleanup_complete, owned.notes
                );
                if cap == 4 * 1024 * 1024 && count == 1024 * 1024 && byte == b'A' {
                    assert!(serde_json::to_vec(&owned).unwrap().len() > 4 * 1024 * 1024);
                }
                assert_eq!(owned.output_bytes_total, count as u64);
                assert_eq!(owned.stdout_bytes, vec![byte; cap.min(count)]);
                let mut expected = serde_json::to_value(&direct).unwrap();
                let mut actual = serde_json::to_value(&owned).unwrap();
                for value in [&mut expected, &mut actual] {
                    let object = value.as_object_mut().unwrap();
                    object.remove("duration_ms");
                    object.remove("enforced");
                }
                assert!(
                    actual == expected,
                    "output or status changed: cap={cap}, count={count}, byte={byte}"
                );
                assert!(owned.cleanup_complete && owned.capture_complete);
                assert!(direct
                    .enforced
                    .iter()
                    .all(|control| owned.enforced.contains(control)));
                assert!(owned
                    .enforced
                    .contains(&"launchd_resource_coalition".into()));
                assert!(owned
                    .enforced
                    .contains(&"launchd_tcc_path_admission".into()));
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
