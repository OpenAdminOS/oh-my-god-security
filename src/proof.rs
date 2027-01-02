//! Proof records: what `omgs prove` ran, under which enforced controls, and
//! what happened, written by the runner beside the findings as
//! `proofs/<n>.json`. A finding that claims a proof tier must point at one.

use crate::model::{FindingsFile, ProofTier};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const SCHEMA: &str = "omgs-proof/3";
pub const DIR: &str = "proofs";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Survivor {
    pub pid: i32,
    pub command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExecutionInputs {
    pub version: u32,
    pub sha256: String,
    #[serde(default)]
    pub selection: Option<crate::proof_inputs::Selection>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HarnessFile {
    pub path: String,
    pub sha256: String,
    pub mode: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofRecord {
    pub schema: String,
    pub n: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding: Option<String>,
    /// Proof test path relative to the target, when the run executes one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test: Option<String>,
    /// SHA-256 of the proof test as it existed in the target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_sha256: Option<String>,
    /// Draft the test was staged from, when it was not already in the target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_from: Option<String>,
    /// The record this run replayed, when it was `omgs prove --replay`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replays: Option<u32>,
    /// `test` (tier 1) or `local_app` (tier 2).
    pub tier: String,
    pub command: String,
    pub command_sha256: String,
    pub wrapped_command_sha256: String,
    /// Toolchain grants at proof time, independent of the validating host.
    pub readable_roots: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Commit the target's checkout pointed at, read from `.git` as text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_head: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_inputs: Option<ExecutionInputs>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub harness: Vec<HarnessFile>,
    #[serde(default)]
    pub output_audit: Option<OutputAudit>,
    /// Original canonical proof directory, retained when a run is archived.
    pub proof_dir: String,
    pub marker_nonce: String,
    pub command_started: bool,
    pub command_finished: bool,
    /// The wrapper opened the named test inside the sandbox before execution.
    #[serde(default)]
    pub test_reachable: Option<bool>,
    pub timeout_ms: u64,
    pub started_at_ms: u64,
    pub duration_ms: u64,
    pub exit_code: Option<i32>,
    /// Required even when no recipe contract was declared.
    pub contract: Contract,
    pub timed_out: bool,
    pub capture_complete: bool,
    /// Every signal, reap and survivor scan succeeded.
    #[serde(default)]
    pub cleanup_complete: bool,
    /// The executor itself reported an error (bad policy, backend failure),
    /// so the command may never have started.
    #[serde(default)]
    pub executor_error: bool,
    #[serde(default)]
    pub killed: bool,
    #[serde(default)]
    pub interrupted: bool,
    pub survivors: Vec<Survivor>,
    pub mxc_version: String,
    pub containment: String,
    pub executor: String,
    pub executor_sha256: String,
    pub config_sha256: String,
    pub enforced: Vec<String>,
    pub gaps: Vec<String>,
    #[serde(default)]
    pub notes: Vec<String>,
    /// Present when the run requested proof screenshots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screenshots: Option<crate::screenshot::Screenshots>,
    pub output_sha256: String,
    pub output_bytes_total: u64,
    /// Capped and redacted; the digest covers exactly this saved text.
    pub output: String,
    pub omgs_version: String,
}

impl ProofRecord {
    /// A run whose result can be trusted at all: it finished on its own, the
    /// output was fully captured and nothing escaped.
    pub fn clean(&self) -> bool {
        self.command_started
            && self.command_finished
            && (self.test_reachable == Some(true)
                || (self.test.is_none() && self.test_reachable.is_none()))
            && self.exit_code.is_some()
            && self.marker_nonce.len() == 64
            && self.marker_nonce.bytes().all(|b| b.is_ascii_hexdigit())
            && !self.timed_out
            && self.capture_complete
            && self.cleanup_complete
            && !self.executor_error
            && !self.killed
            && !self.interrupted
            && self.survivors.is_empty()
    }

    /// Exit 2 is a usage or harness error, never assertion evidence.
    /// A declared recipe contract additionally requires both full-stream markers.
    pub fn assertion_failure(&self) -> bool {
        match &self.contract {
            Contract::Recipe {
                expect_marker,
                boundary_marker_seen,
                authorized_control_seen,
            } => {
                valid_expect_marker(expect_marker)
                    && self.exit_code == Some(1)
                    && *boundary_marker_seen
                    && *authorized_control_seen
            }
            Contract::None => matches!(self.exit_code, Some(1 | 3..=125)),
        }
    }

    pub fn supports_verdict(&self, rejected: bool) -> bool {
        self.assertion_failure()
            || (self.contract.expect_marker().is_none() && rejected && self.exit_code == Some(0))
    }
}

/// Required discriminator and evidence. Missing and null fields are errors.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Contract {
    None,
    Recipe {
        expect_marker: String,
        boundary_marker_seen: bool,
        authorized_control_seen: bool,
    },
}

impl Contract {
    pub fn expect_marker(&self) -> Option<&str> {
        match self {
            Self::None => None,
            Self::Recipe { expect_marker, .. } => Some(expect_marker),
        }
    }

    pub fn evidence(&self) -> (bool, bool) {
        match self {
            Self::None => (false, false),
            Self::Recipe {
                boundary_marker_seen,
                authorized_control_seen,
                ..
            } => (*boundary_marker_seen, *authorized_control_seen),
        }
    }
}

/// Exact full-stream lines, scoped to this run and declared boundary label.
pub fn boundary_marker(marker: &str, nonce: &str) -> String {
    format!("OMGS_BOUNDARY_{nonce}_{marker}")
}

pub fn control_marker(nonce: &str) -> String {
    format!("OMGS_CONTROL_{nonce}")
}

/// Contracts use one short ASCII line, distinct from runner and control markers.
pub fn valid_expect_marker(marker: &str) -> bool {
    !marker.is_empty()
        && marker.len() <= 128
        && marker
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && marker != "AUTHORIZED_CONTROL_OK"
        && !marker.starts_with("OMGS_")
}

/// Reserve the next proof number under `<run>/proofs/` by creating its
/// directory, which fails if another prove took the number first.
pub fn reserve(run: &Path) -> Result<(u32, PathBuf), String> {
    let dir = run.join(DIR);
    crate::platform::create_private_tree(&dir)
        .map_err(|e| format!("create {}: {e}", dir.display()))?;
    let mut n = std::fs::read_dir(&dir)
        .map_err(|e| e.to_string())?
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            name.strip_suffix(".json")
                .unwrap_or(&name)
                .parse::<u32>()
                .ok()
        })
        .max()
        .unwrap_or(0)
        .checked_add(1)
        .ok_or("proof numbers exhausted")?;
    loop {
        let d = dir.join(n.to_string());
        match crate::platform::create_private_dir_new(&d) {
            Ok(()) => return Ok((n, d)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < u32::MAX => n += 1,
            Err(e) => return Err(format!("create {}: {e}", d.display())),
        }
    }
}

pub fn record_path(run: &Path, n: u32) -> PathBuf {
    run.join(DIR).join(format!("{n}.json"))
}

/// The value a finding puts in `proof_ref` for record `n`.
pub fn reference(n: u32) -> String {
    format!("{DIR}/{n}.json")
}

pub fn write(run: &Path, record: &ProofRecord) -> Result<PathBuf, String> {
    let path = record_path(run, record.n);
    let mut record = record.clone();
    record.command = redact(&record.command);
    for survivor in &mut record.survivors {
        survivor.command = redact(&survivor.command);
    }
    let text = serde_json::to_string_pretty(&record).map_err(|e| e.to_string())?;
    crate::runmeta::write_atomic(&path, &format!("{text}\n"))?;
    Ok(path)
}

/// Load the record a `proof_ref` names, accepting only `proofs/<n>.json`
/// so a reference cannot point outside the run directory.
pub fn load(run: &Path, proof_ref: &str) -> Result<ProofRecord, String> {
    let n: u32 = proof_ref
        .strip_prefix("proofs/")
        .and_then(|r| r.strip_suffix(".json"))
        .and_then(|r| r.parse().ok())
        .ok_or_else(|| format!("proof_ref '{proof_ref}' must look like proofs/<n>.json"))?;
    if proof_ref != reference(n) || n == 0 {
        return Err(format!(
            "proof_ref '{proof_ref}' must use canonical proofs/<n>.json form"
        ));
    }
    let path = record_path(run, n);
    let text =
        crate::run_artifact::text(run, Path::new(proof_ref), crate::run_artifact::PROOF_BYTES)?;
    // Strict like every other run input: duplicate keys and unknown fields
    // are errors.
    let record: ProofRecord =
        crate::shape::proof(&text).map_err(|e| format!("parse {}: {e}", path.display()))?;
    if record.schema != SCHEMA || record.n != n || n == 0 {
        return Err(format!("{} is not proof record {n}", path.display()));
    }
    Ok(record)
}

/// Exact replay input stays beside the config; the record carries a redacted
/// display and digests. Config and command artifacts may contain credentials.
pub fn recorded_command(run: &Path, record: &ProofRecord) -> Result<String, String> {
    let relative = Path::new(DIR)
        .join(record.n.to_string())
        .join("command.txt");
    let command = crate::run_artifact::text(run, &relative, crate::run_artifact::COMMAND_BYTES)?;
    if crate::sha256::digest(command.as_bytes()) != record.command_sha256
        || redact(&command) != record.command
    {
        return Err("saved command does not match record.command or command_sha256".into());
    }
    Ok(command)
}

/// Every record that claims a proof tier must reference a clean proof record
/// for its own fingerprint and tier. `run` is the directory that holds the
/// findings file.
pub fn validate_proofs(file: &FindingsFile, run: &Path) -> Vec<String> {
    let mut errors = Vec::new();
    for (i, f) in file.findings.iter().enumerate() {
        let at = format!("findings[{i}] '{}'", f.title);
        let want = match f.proof_tier {
            ProofTier::Traced => {
                if f.proof_ref.is_some() {
                    errors.push(format!("{at}: traced findings must not carry proof_ref; retain the source trace in evidence"));
                }
                continue;
            }
            ProofTier::TestProven => "test",
            ProofTier::SandboxExploited => "local_app",
        };
        let Some(r) = f.proof_ref.as_deref().filter(|r| !r.trim().is_empty()) else {
            errors.push(format!(
                "{at}: proof_tier {} requires proof_ref to a record written by omgs prove --run --finding",
                f.proof_tier.label()
            ));
            continue;
        };
        let record = match load(run, r) {
            Ok(rec) => rec,
            Err(e) => {
                errors.push(format!("{at}: {e}"));
                continue;
            }
        };
        if record.replays.is_some() {
            errors.push(format!(
                "{at}: proof_ref must name the original proof, not a replay"
            ));
        }
        if record.finding.as_deref() != Some(f.fingerprint.as_str()) {
            errors.push(format!(
                "{at}: {r} was recorded for finding {}, not {}",
                record.finding.as_deref().unwrap_or("none"),
                f.fingerprint
            ));
        }
        if record.tier != want {
            errors.push(format!(
                "{at}: {r} ran at tier {}, which cannot support {}",
                record.tier,
                f.proof_tier.label()
            ));
        }
        if !record.clean() {
            errors.push(format!(
                "{at}: {r} did not finish cleanly (timeout, executor error, incomplete capture or cleanup, or surviving processes)"
            ));
        }
        if record.test.is_some() && record.test_reachable != Some(true) {
            errors.push(format!(
                "{at}: {r} proof test was not reachable inside the sandbox"
            ));
        }
        errors.extend(
            runner_evidence(run, &record)
                .into_iter()
                .map(|e| format!("{at}: {r} {e}")),
        );
        // Both tiers use one convention: the proof test or harness exits with a
        // failing assertion when the target permits the unauthorized effect.
        match (&record.test, &record.test_sha256) {
            (Some(t), Some(_)) => {
                if recorded_command(run, &record).is_ok_and(|command| !command_names(&command, t)) {
                    errors.push(format!(
                        "{at}: {r} ran a command that does not name its proof test {t}"
                    ));
                }
            }
            _ => errors.push(format!(
                "{at}: {r} names no proof test; run omgs prove with --test <path in the target>"
            )),
        }
        // Every non-rejected record needs the test failing on the target; a
        // rejected one may rest on a control test that passes.
        if !record.supports_verdict(f.verdict == crate::model::Verdict::Rejected) {
            errors.push(format!(
                "{at}: {r} exited {:?}; proof support requires assertion exit 1 or 3..=125 (exit 2 is a harness or usage error); a declared contract requires exit 1, its nonce-qualified boundary and control markers from full-stream capture",
                record.exit_code
            ));
        }
    }
    errors
}

/// Whether one quote-aware shell token of `command` is the
/// full test path or its file name. A sanity check that the
/// recorded command is the proof test, not evidence that it executed it:
/// replay and the independent evaluator must check that separately.
pub fn command_names(command: &str, test: &str) -> bool {
    let norm = |s: &str| s.replace('\\', "/");
    let test = norm(test);
    let name = test.rsplit('/').next().unwrap_or(&test).to_string();
    let mut tokens = Vec::new();
    let mut token = String::new();
    let mut quote = None;
    for c in command.chars() {
        if quote == Some(c) {
            quote = None;
        } else if quote.is_none() && (c == '\'' || c == '"') {
            quote = Some(c);
        } else if quote.is_none()
            && (matches!(c, ' ' | '\t' | '\r' | '\n') || ";&|()<>".contains(c))
        {
            tokens.push(std::mem::take(&mut token));
        } else {
            token.push(c);
        }
    }
    tokens.push(token);
    tokens.iter().map(|t| norm(t)).any(|tok| {
        let tok = tok.strip_prefix("./").unwrap_or(&tok);
        !tok.is_empty() && !name.is_empty() && (tok == test || tok == name)
    })
}

/// Cross-checks against what the runner wrote beside the record: the
/// executor digest is one OMGS pins, the containment matches it, the MXC
/// config saved for this run hashes to the recorded digest, and controls
/// were recorded. This catches hand-written or edited records; it is not a
/// defence against a process that runs as the user and forges every file.
pub fn runner_evidence(run: &Path, record: &ProofRecord) -> Vec<String> {
    // Standalone validation owns the preparation limits; prove and replay
    // already hold them, so this guard then shares their budget.
    let _preparation = crate::proof_inputs::StagingGuard::begin();
    let mut errors = Vec::new();
    if record
        .contract
        .expect_marker()
        .is_some_and(|m| !valid_expect_marker(m))
    {
        errors.push("invalid boundary marker contract".into());
    }
    if record.tier == "local_app" && record.containment != "bubblewrap" {
        errors.push("local_app records require bubblewrap containment on Linux".into());
    }
    match crate::sandbox::pinned_executors()
        .into_iter()
        .find(|e| e.sha256 == record.executor_sha256)
    {
        None => errors.push(format!(
            "names executor digest {}, which is not a pinned MXC {} executor",
            record.executor_sha256,
            crate::sandbox::MXC_VERSION
        )),
        Some(e) if e.containment != record.containment => errors.push(format!(
            "claims containment {} for an executor that provides {}",
            record.containment, e.containment
        )),
        Some(e) => {
            let os = match e.containment {
                "seatbelt" => "macos",
                "bubblewrap" => "linux",
                _ => "windows",
            };
            let tier = if record.tier == "local_app" {
                crate::sandbox::Tier::LocalApp
            } else {
                crate::sandbox::Tier::Test
            };
            let (declared, gaps) = crate::sandbox::declared_controls(os, tier);
            for gap in gaps {
                let present = if gap.starts_with("readable toolchain roots and caches") {
                    record.gaps.iter().any(|g| {
                        g.starts_with(
                            "readable toolchain roots and caches (may contain private content): ",
                        )
                    })
                } else {
                    record.gaps.contains(&gap)
                };
                if !present {
                    errors.push(format!("does not list the required gap '{gap}'"));
                }
            }
            if let Some(missing) = declared.iter().find(|c| !record.enforced.contains(c)) {
                errors.push(format!("does not list the required control '{missing}'"));
            }
        }
    }
    if record.mxc_version != crate::sandbox::MXC_VERSION {
        errors.push(format!(
            "ran MXC {}, not the pinned {}",
            record.mxc_version,
            crate::sandbox::MXC_VERSION
        ));
    }
    let scope = match crate::runmeta::read_optional(run).and_then(|meta| {
        crate::policy::Scope::evidence(
            &meta.unwrap_or_default(),
            record.target.as_deref().map(Path::new),
            &record.enforced,
        )
    }) {
        Ok(scope) => scope,
        Err(e) => {
            errors.push(format!(
                "target must be present and match this run's target: {e}"
            ));
            None
        }
    };
    if record.target.is_some() && record.target_sha256.as_ref().is_none_or(|d| !is_digest(d)) {
        errors.push("has no valid target snapshot digest".into());
    }
    match crate::proof_inputs::retained(run, record) {
        Ok(Some(manifest)) => {
            if let Some(scope) = &scope {
                match crate::proof_inputs::scoped_manifest(scope, manifest.selection.clone()) {
                    Ok(current) if current == manifest => {}
                    Ok(current) => errors.push(format!(
                        "target snapshot differs; {}",
                        manifest.differences(&current)
                    )),
                    Err(e) => errors.push(format!("cannot validate execution inputs: {e}")),
                }
            }
        }
        Ok(None) => {}
        Err(e) => errors.push(e),
    }
    if !record.harness.is_empty() {
        if let Err(e) = retained_harness(run, record) {
            errors.push(e);
        }
        if record
            .test
            .as_ref()
            .and_then(|t| record.harness.iter().find(|f| &f.path == t))
            .map(|f| &f.sha256)
            != record.test_sha256.as_ref()
        {
            errors.push("harness entry test does not match test_sha256".into());
        }
    }
    if record.test_from.is_some() {
        let draft = Path::new(DIR).join(record.n.to_string()).join("test-draft");
        let digest = crate::run_artifact::read(run, &draft, crate::run_artifact::DRAFT_BYTES)
            .map(|bytes| crate::sha256::digest(&bytes));
        if digest.as_ref().ok() != record.test_sha256.as_ref() || record.test_sha256.is_none() {
            errors.push(format!(
                "test-draft does not match test_sha256: {}",
                digest
                    .err()
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "digest mismatch".into())
            ));
        }
    }
    if record.test_from.is_none() && record.harness.is_empty() {
        if let (Some(_), Some(test)) = (&record.target, &record.test) {
            #[cfg(windows)]
            let test = test.replace('\\', "/");
            let rel = test.as_str();
            if Path::new(&rel).is_absolute()
                || rel.contains(':')
                || rel.split('/').any(|p| p == "..")
            {
                errors.push("test must be relative to the recorded target".into());
            } else if let Some(scope) = &scope {
                // Checkout content deliberately follows the target's symlinks.
                // Reads are admitted against the preparation byte budget and
                // deadline; run evidence must instead use run_artifact::read.
                match scope.hash(rel) {
                    Ok(digest) if Some(&digest) == record.test_sha256.as_ref() => {}
                    Ok(_) => errors.push(
                        "target test changed or is unreadable; does not match test_sha256".into(),
                    ),
                    Err(e) => errors.push(format!("target test changed or is unreadable: {e}")),
                }
            }
        }
    }
    errors.extend(audit_errors(record));
    if crate::sha256::digest(record.output.as_bytes()) != record.output_sha256 {
        errors.push("redacted output does not match output_sha256".into());
    }
    let config = Path::new(DIR)
        .join(record.n.to_string())
        .join("mxc-config.json");
    match crate::run_artifact::read(run, &config, crate::run_artifact::CONFIG_BYTES) {
        Ok(bytes) if crate::sha256::digest(&bytes) == record.config_sha256 => {
            match std::str::from_utf8(&bytes)
                .map_err(|e| e.to_string())
                .and_then(crate::shape::strict_json)
            {
                Ok(config) => match recorded_command(run, record) {
                    Ok(command) => errors.extend(config_evidence(record, &config, &command)),
                    Err(e) => errors.push(e),
                },
                Err(e) => errors.push(format!("invalid MXC config: {e}")),
            }
        }
        Ok(_) => errors.push(format!(
            "does not match the MXC config the runner saved at {}",
            config.display()
        )),
        Err(e) => errors.push(format!("has no runner config at {}: {e}", config.display())),
    }
    if let Some(shots) = &record.screenshots {
        errors.extend(screenshot_evidence(run, record.n, shots));
    }
    if record.enforced.is_empty() {
        errors.push("lists no enforced controls".into());
    }
    errors
}

/// Kept screenshots must be exactly the admissible files the record names.
fn screenshot_evidence(run: &Path, n: u32, shots: &crate::screenshot::Screenshots) -> Vec<String> {
    let mut errors = Vec::new();
    if shots.browser.is_some() == shots.blocker.is_some() {
        errors.push("screenshots must name either a browser or a blocker".into());
    }
    if shots.blocker.is_some() && !shots.files.is_empty() {
        errors.push("screenshots with a blocker cannot list files".into());
    }
    if shots.files.len() > crate::screenshot::MAX_FILES {
        errors.push(format!(
            "lists more than {} screenshots",
            crate::screenshot::MAX_FILES
        ));
    }
    let mut names = std::collections::HashSet::new();
    for shot in &shots.files {
        if !crate::screenshot::valid_name(&shot.name) || !names.insert(shot.name.as_str()) {
            errors.push("screenshot names must be unique plain names".into());
            continue;
        }
        let path = Path::new(DIR)
            .join(n.to_string())
            .join(crate::screenshot::relative(&shot.name));
        let ok = crate::run_artifact::read(run, &path, crate::screenshot::MAX_BYTES).is_ok_and(
            |bytes| {
                bytes.len() as u64 == shot.bytes
                    && crate::sha256::digest(&bytes) == shot.sha256
                    && crate::screenshot::admit(&bytes) == Ok((shot.width, shot.height))
            },
        );
        if !ok {
            errors.push(format!(
                "screenshot {} does not match its recorded size, digest and dimensions",
                shot.name
            ));
        }
    }
    errors
}

fn is_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn config_evidence(record: &ProofRecord, config: &serde_json::Value, command: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let os = match record.containment.as_str() {
        "seatbelt" => "macos",
        "bubblewrap" => "linux",
        _ => "windows",
    };
    for (pointer, expected) in [
        ("/version", "1.0.0"),
        ("/containment", record.containment.as_str()),
        ("/network/egress/default", "deny"),
        ("/network/ingress/default", "deny"),
        ("/network/ingress/hostLoopback", "deny"),
    ] {
        if config.pointer(pointer).and_then(|v| v.as_str()) != Some(expected) {
            errors.push(format!("MXC config {pointer} must be {expected}"));
        }
    }
    let wrapped = crate::sandbox::wrapped_command_at(
        os,
        command,
        &record.marker_nonce,
        record.test.as_deref(),
        record.system_root.as_deref().unwrap_or(r"C:\Windows"),
    );
    if config
        .pointer("/process/commandLine")
        .and_then(|v| v.as_str())
        != Some(&wrapped)
        || crate::sha256::digest(wrapped.as_bytes()) != record.wrapped_command_sha256
    {
        errors.push("MXC config commandLine is not the wrapped record.command".into());
    }
    if !(1..=u64::from(u32::MAX)).contains(&record.timeout_ms)
        || config.pointer("/process/timeout").and_then(|v| v.as_u64())
            != Some(crate::sandbox::executor_timeout_ms(os, record.timeout_ms))
    {
        errors.push(
            "MXC config timeout must match the platform timeout policy for finite record.timeout_ms"
                .into(),
        );
    }
    if os == "windows"
        && !record
            .enforced
            .contains(&format!("wall_clock={}ms", record.timeout_ms))
    {
        errors.push("Windows proof requires the recorded finite supervisor wall clock".into());
    }
    let norm = |p: &str| {
        let p = if os == "windows" {
            crate::platform::mxc_path(Path::new(p))
        } else {
            p.to_string()
        };
        let p = p.replace('\\', "/");
        if os == "windows" {
            p.to_ascii_lowercase()
        } else {
            p
        }
    };
    // Keep the original config intact when a run is moved. Every grant must
    // still be relative to the same canonical proofs/<n> anchor in its cwd.
    let cwd = config
        .pointer("/process/cwd")
        .and_then(|v| v.as_str())
        .map(norm)
        .unwrap_or_default();
    let recorded_dir = norm(&record.proof_dir);
    let suffix = format!("/proofs/{}/workspace", record.n);
    let absolute = if os == "windows" {
        cwd.starts_with("//")
            || (cwd.as_bytes().get(1) == Some(&b':') && cwd.as_bytes().get(2) == Some(&b'/'))
    } else {
        cwd.starts_with('/')
    };
    if !absolute
        || cwd != format!("{recorded_dir}/workspace")
        || !cwd.ends_with(&suffix)
        || cwd.split('/').any(|p| p == "." || p == "..")
    {
        errors.push("MXC config cwd must be this proof's proofs/<n>/workspace".into());
    }
    let dir = recorded_dir;
    let workspace = format!("{dir}/workspace");
    let scratch = format!("{dir}/scratch");
    let roots: Vec<String> = record.readable_roots.iter().map(|p| norm(p)).collect();
    let static_roots: Vec<String> = crate::sandbox::toolchain_roots(os, None)
        .iter()
        .map(|p| norm(&p.to_string_lossy()))
        .collect();
    let absolute = |p: &str| {
        if os == "windows" {
            p.starts_with("//")
                || (p.as_bytes().get(1) == Some(&b':') && p.as_bytes().get(2) == Some(&b'/'))
        } else {
            p.starts_with('/')
        }
    };
    let browser_root = record
        .screenshots
        .as_ref()
        .and_then(|s| s.browser.as_deref())
        .map(|b| norm(&crate::screenshot::browser_root(os, b)));
    if roots.iter().any(|p| {
        !absolute(p)
            || p.split('/').any(|c| c == "." || c == "..")
            || !(static_roots.contains(p)
                || browser_root.as_ref() == Some(p)
                || ["/.cargo/bin", "/.cargo/registry", "/.cargo/git", "/.rustup"]
                    .iter()
                    .any(|suffix| p.strip_suffix(suffix).is_some_and(|base| !base.is_empty())))
    }) || roots.iter().collect::<std::collections::HashSet<_>>().len() != roots.len()
    {
        errors.push(
            "recorded readable_roots must be static toolchains or absolute Rust cache roots".into(),
        );
    }
    let readonly = config
        .pointer("/filesystem/readonlyPaths")
        .and_then(|v| v.as_array());
    if readonly.is_none_or(|paths| {
        paths.iter().any(|p| {
            p.as_str().is_none_or(|p| {
                let p = norm(p);
                !roots.contains(&p)
            })
        })
    }) {
        errors.push("MXC config readonlyPaths must be limited to toolchain roots".into());
    }
    let denied_paths = config
        .pointer("/filesystem/deniedPaths")
        .and_then(|v| v.as_array());
    let expected_denied: Vec<String> = vec![];
    if denied_paths.is_none_or(|paths| {
        paths
            .iter()
            .map(|p| p.as_str().map(norm))
            .collect::<Option<Vec<_>>>()
            .as_ref()
            != Some(&expected_denied)
    }) {
        errors.push("MXC config deniedPaths must match the empty denied-path policy".into());
    }
    let path_at = |suffix: &str| {
        let separator = if os == "windows" { "\\" } else { "/" };
        PathBuf::from(format!(
            "{}{separator}{}",
            record.proof_dir,
            suffix.replace('/', separator)
        ))
    };
    let readonly: Vec<PathBuf> = record.readable_roots.iter().map(PathBuf::from).collect();
    let rust = crate::sandbox::select_rust_homes(os, &readonly, &path_at("scratch/cargo-home"));
    let expected = crate::sandbox::mxc_config_at(
        &crate::sandbox::ConfigInput {
            os,
            contract: record
                .contract
                .expect_marker()
                .map(|m| (m, record.marker_nonce.as_str())),
            containment: &record.containment,
            command: &wrapped,
            timeout_ms: record.timeout_ms,
            workspace: &path_at("workspace"),
            scratch: &path_at("scratch"),
            readonly,
            denied: vec![],
            rust,
            list_parents: config.pointer("/processContainer/filesystem").is_some(),
            screenshot: record
                .screenshots
                .as_ref()
                .filter(|s| s.browser.is_some())
                .map(|_| path_at(&format!("scratch/{}", crate::screenshot::helper_name(os)))),
        },
        record.system_root.as_deref().unwrap_or(r"C:\Windows"),
    );
    if let Some(gap) = crate::sandbox::listing_gap(config) {
        if !record.gaps.contains(&gap) {
            errors.push("does not name the parent folders the sandbox could list".into());
        }
    }
    if config.pointer("/process/env") != expected.pointer("/process/env") {
        errors.push("MXC config process.env must match full allowlisted KEY=value entries reconstructed from the record".into());
    }
    if config != &expected {
        errors
            .push("MXC config has unknown keys or values outside the closed runner schema".into());
    }
    let rw = config
        .pointer("/filesystem/readwritePaths")
        .and_then(|v| v.as_array());
    if rw.is_none_or(|paths| {
        paths.len() != 2
            || !paths.iter().all(|p| {
                p.as_str().is_some_and(|p| {
                    let p = norm(p);
                    p == workspace || p == scratch
                })
            })
            || ![&workspace, &scratch].iter().all(|want| {
                paths
                    .iter()
                    .any(|p| p.as_str().map(norm).as_ref() == Some(*want))
            })
    }) {
        errors.push(
            "MXC config readwritePaths must be limited to this proof's workspace and scratch"
                .into(),
        );
    }
    errors
}

/// The checkout's commit, read from `.git` as data. Git itself is never run
/// against the target, since repository config can execute programs.
pub fn git_head(target: &Path) -> Option<String> {
    checkout_head(target, false)
}
pub(crate) fn checkout_head(target: &Path, contracted: bool) -> Option<String> {
    // Repository metadata is source input, not private proof evidence. Git can
    // create normally shared read ACLs on Windows. Keep bounded no-follow reads
    // without requiring those source files to have the run store's private ACL.
    let source_text = |dir: &Path, relative: &Path, limit| {
        crate::platform::read_bounded_in(dir, relative, limit)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
    };
    let mut git = if contracted {
        crate::policy::standalone(target).ok()?
    } else {
        target.join(".git")
    };
    if !contracted && git.is_file() {
        let text = source_text(target, Path::new(".git"), 1 << 20)?;
        git = target.join(text.trim().strip_prefix("gitdir:")?.trim());
    }
    let head = source_text(&git, Path::new("HEAD"), 1 << 20)?;
    let head = head.trim();
    let Some(reference) = head.strip_prefix("ref:").map(str::trim) else {
        return is_hex40(head).then(|| head.to_string());
    };
    if !reference.starts_with("refs/")
        || reference.chars().any(char::is_control)
        || !crate::paths::safe_relative(Path::new(reference))
        || reference.contains([':', '\\'])
        || reference.contains("..")
    {
        return None;
    }
    // Linked worktrees keep branch refs in the common dir.
    let common = if contracted {
        None
    } else {
        source_text(&git, Path::new("commondir"), 1 << 20).map(|c| git.join(c.trim()))
    };
    for dir in std::iter::once(&git).chain(common.as_ref()) {
        if let Some(v) = source_text(dir, Path::new(reference), 1 << 20) {
            let v = v.trim();
            if is_hex40(v) {
                return Some(v.to_string());
            }
        }
        if let Some(packed) = source_text(dir, Path::new("packed-refs"), 16 << 20) {
            for line in packed.lines() {
                if let Some((sha, name)) = line.split_once(' ') {
                    if name == reference && is_hex40(sha) {
                        return Some(sha.to_string());
                    }
                }
            }
        }
    }
    None
}

fn is_hex40(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Mask values that look like credentials before output lands in a record:
/// credential flag values, assignments and PEM private key bodies.
/// Proof runs use dummy secrets, so this is a backstop.
pub fn redact(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_pem = false;
    let mut expected_end = None;
    for line in text.split_inclusive('\n') {
        let mut lower = line.to_owned();
        lower.make_ascii_lowercase();
        if in_pem {
            if expected_end.as_deref() == Some(lower.trim()) {
                in_pem = false;
                expected_end = None;
            }
            continue;
        }
        if lower.contains("-----begin") && lower.contains("private key") {
            in_pem = true;
            expected_end = pem_end_for_header(&lower);
            out.push_str("[omgs redacted private key]\n");
            continue;
        }
        out.push_str(&redact_line(line, &lower));
    }
    out
}

fn pem_end_for_header(lower: &str) -> Option<String> {
    let label = lower
        .trim()
        .strip_prefix("-----begin ")?
        .strip_suffix("-----")?;
    (label.ends_with("private key")
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b' '))
    .then(|| format!("-----end {label}-----"))
}

/// One line: credential URLs lose their user info, bearer tokens and the
/// value after a credential keyword (quoted or bare, `:` or `=`) are masked.
fn redact_line(line: &str, lower: &str) -> String {
    let line = redact_url_userinfo(line, lower);
    let mut lower = line.to_owned();
    lower.make_ascii_lowercase();
    let line_end = line.trim_end_matches(['\r', '\n']).len();
    // Split each name once, without allocating per keyword or component.
    let sensitive = |name: &str| {
        let mut previous: &[u8] = b"";
        for component in name.as_bytes().split(|b| matches!(b, b'-' | b'_')) {
            if matches!(
                component,
                b"pass"
                    | b"pwd"
                    | b"passcode"
                    | b"auth"
                    | b"credentials"
                    | b"credential"
                    | b"password"
                    | b"passwd"
                    | b"secret"
                    | b"token"
                    | b"apikey"
                    | b"authorization"
                    | b"cookie"
                    | b"passphrase"
                    | b"session"
            ) || component == b"key" && matches!(previous, b"api" | b"private" | b"access")
            {
                return true;
            }
            previous = component;
        }
        false
    };
    let mut masks = Vec::new();
    let mut quotes = QuoteCursor::default();
    let mut i = 0;
    while i < lower.len() {
        let name_byte = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
        if !name_byte(lower.as_bytes()[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < lower.len() && name_byte(lower.as_bytes()[i]) {
            i += 1;
        }
        let name = &lower[start..i];
        if !sensitive(name) {
            continue;
        }
        let flag = name.starts_with('-');
        let mut separator = i;
        if matches!(lower.as_bytes().get(separator), Some(b'\'' | b'"')) {
            separator += 1;
        }
        let spaced = lower
            .as_bytes()
            .get(separator)
            .is_some_and(|b| b.is_ascii_whitespace() || *b == 0x0b);
        while lower
            .as_bytes()
            .get(separator)
            .is_some_and(|b| b.is_ascii_whitespace() || *b == 0x0b)
        {
            separator += 1;
        }
        let assigned = lower.as_bytes().get(separator) == Some(&b'=')
            || lower.as_bytes().get(separator) == Some(&b':')
                && lower.as_bytes().get(separator + 1) != Some(&b':')
                && (flag || name != "pass");
        if !(assigned || flag && spaced && !name.starts_with("--no-")) {
            continue;
        }
        let value = separator + usize::from(assigned);
        if flag {
            let mut value = value;
            while !assigned
                && lower
                    .as_bytes()
                    .get(value)
                    .is_some_and(|b| b.is_ascii_whitespace() || *b == 0x0b)
            {
                value += 1;
            }
            if lower[value..].starts_with("[omgs redacted]") {
                i = value + "[omgs redacted]".len();
                continue;
            }
            if !assigned && lower[value..].starts_with("--") {
                continue;
            }
            let (end, replacement) = value_mask(&line, value, line_end, quotes.at(&line, value));
            if end > value {
                masks.push((value, end, replacement));
                i = end;
            }
        } else {
            // Headers and assignments may contain whitespace within the secret.
            masks.push((value, line_end, " [omgs redacted]"));
            break;
        }
    }
    let keyword_masks = masks;
    let mut masks = Vec::new();
    let mut quotes = QuoteCursor::default();
    let mut masked_until = 0;
    for (at, _) in lower.match_indices("bearer") {
        let mut start = at + "bearer".len();
        if !line
            .as_bytes()
            .get(start)
            .is_some_and(|b| b.is_ascii_whitespace() || *b == 0x0b)
        {
            continue;
        }
        while line
            .as_bytes()
            .get(start)
            .is_some_and(|b| b.is_ascii_whitespace() || *b == 0x0b)
        {
            start += 1;
        }
        if start < masked_until {
            continue;
        }
        if !lower[start..].starts_with("[omgs redacted]") {
            let (end, replacement) = value_mask(&line, start, line_end, quotes.at(&line, start));
            masked_until = end;
            masks.push((start, end, replacement));
        }
    }
    // Both scans produce ordered, nonoverlapping masks. Merge in linear time.
    let mut keywords = keyword_masks.into_iter().peekable();
    let mut bearers = masks.into_iter().peekable();
    let masks = std::iter::from_fn(|| {
        if bearers.peek().is_none()
            || keywords
                .peek()
                .is_some_and(|k| k.0 <= bearers.peek().unwrap().0)
        {
            keywords.next()
        } else {
            bearers.next()
        }
    });
    let mut out = String::with_capacity(line.len());
    let mut from = 0;
    for (start, end, replacement) in masks {
        if start < from || end <= start {
            continue;
        }
        out.push_str(&line[from..start]);
        out.push_str(replacement);
        from = end;
    }
    out.push_str(&line[from..]);
    out
}

/// Copy URL spans forward instead of shifting and lowercasing the entire line
/// for every credential URL. Authority scans stop at the next slash, so nested
/// scheme markers also consume only a bounded number of passes over each byte.
fn redact_url_userinfo(line: &str, lower: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut from = 0;
    let mut copied = 0;
    while let Some(i) = lower[from..].find("://").map(|i| i + from + 3) {
        let end = lower[i..]
            .find(|c: char| c == '/' || c.is_whitespace() || c == '"' || c == '\'')
            .map(|e| e + i)
            .unwrap_or(lower.len());
        if let Some(at) = lower[i..end].rfind('@').map(|a| a + i) {
            if lower[i..at].contains(':') {
                out.push_str(&line[copied..i]);
                out.push_str("[omgs redacted]");
                copied = at;
            }
        }
        from = i;
    }
    out.push_str(&line[copied..]);
    out
}

/// One shell token, preserving a quote opened before the value.
fn value_mask(
    line: &str,
    start: usize,
    line_end: usize,
    mut quote: Option<char>,
) -> (usize, &'static str) {
    let replacement = match quote {
        Some('\'') => "[omgs redacted]'",
        Some('"') => "[omgs redacted]\"",
        _ => "[omgs redacted]",
    };
    // The line ending is a hard limit even inside an unclosed quote, so a
    // masked value never swallows the next line.
    let end = line_end.max(start);
    let mut escaped = false;
    for (offset, c) in line[start..end].char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' && quote != Some('\'') {
            escaped = true;
        } else if quote == Some(c) {
            quote = None;
        } else if quote.is_none() {
            if c == '\'' || c == '"' {
                quote = Some(c);
            } else if c == ' ' || c == '\t' || ";&|()<>".contains(c) {
                // Only shell delimiters end an argument; other Unicode
                // whitespace stays inside it and inside the mask.
                return (start + offset, replacement);
            }
        }
    }
    (end, replacement)
}

/// Carry shell quote state forward; each prefix is consumed only once.
#[derive(Default)]
struct QuoteCursor {
    pos: usize,
    quote: Option<char>,
    escaped: bool,
}

impl QuoteCursor {
    fn at(&mut self, line: &str, at: usize) -> Option<char> {
        for c in line[self.pos..at].chars() {
            if self.escaped {
                self.escaped = false;
            } else if c == '\\' && self.quote != Some('\'') {
                self.escaped = true;
            } else if self.quote == Some(c) {
                self.quote = None;
            } else if self.quote.is_none() && matches!(c, '\'' | '"') {
                self.quote = Some(c);
            }
        }
        self.pos = at;
        self.quote
    }
}

/// Stable CLI contract: success 0, supported assertion 1, harness/execution error 2.
pub fn outer_exit(record: &ProofRecord) -> u8 {
    if !record.clean() {
        2
    } else if record.assertion_failure() {
        1
    } else if record.exit_code == Some(0) {
        0
    } else {
        2
    }
}
/// Replays cannot replace originals or cross finding, command, snapshot or tier.
pub fn reproduces(original: &ProofRecord, replay: &ProofRecord) -> bool {
    original.replays.is_none()
        && replay.replays == Some(original.n)
        && original.finding == replay.finding
        && original.finding.is_some()
        && original.command_sha256 == replay.command_sha256
        && original.command == replay.command
        && original.target == replay.target
        && original.test == replay.test
        && original.timeout_ms == replay.timeout_ms
        && original.target_head == replay.target_head
        && original.execution_inputs == replay.execution_inputs
        && original.harness == replay.harness
        && original.target_sha256 == replay.target_sha256
        && original.test_sha256 == replay.test_sha256
        && original.tier == replay.tier
        && original.exit_code == replay.exit_code
        && original.contract == replay.contract
        && original.clean()
        && replay.clean()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adjacent_bearer_values_are_redacted_idempotently() {
        for line in [
            "Bearer bearer TOP_SECRET",
            "Bearer bearer bearer TOP_SECRET",
        ] {
            let masked = redact(line);
            assert!(!masked.contains("TOP_SECRET"), "{masked}");
            assert_eq!(redact(&masked), masked);
        }
    }

    #[test]
    fn multiline_commands_name_their_tests() {
        for sep in ["\n", "\r", "\r\n"] {
            assert!(command_names(
                &format!("sh tests/check.sh{sep}exit 1"),
                "tests/check.sh"
            ));
            assert!(!command_names(
                &format!(r#"sh "tests/check.sh{sep}suffix""#),
                "tests/check.sh"
            ));
        }
    }

    #[test]
    fn long_credential_lines_preserve_exact_redaction() {
        let line = "tool \"--password=hidden value\" Bearer secret ".repeat(30_000);
        let masked = redact(&line);
        assert!(!masked.contains("hidden") && !masked.contains("secret"));
        assert_eq!(redact(&masked), masked);
        // Exact output also rejects over-redaction.
        let unit = redact("tool \"--password=hidden value\" Bearer secret ");
        assert!(
            unit.starts_with("tool \"--password=") && unit.contains("Bearer"),
            "{unit}"
        );
        assert_eq!(masked, unit.repeat(30_000));
    }

    #[test]
    fn generated_credentials_are_masked_idempotently() {
        for name in [
            "password",
            "api_key",
            "access-key",
            "client_secret",
            "token",
        ] {
            for separator in ["=", " ", "\t"] {
                for value in [
                    "SENSITIVE_VALUE",
                    "'SENSITIVE_VALUE more'",
                    "\"SENSITIVE_VALUE é\"",
                ] {
                    for prefix in ["", "é ", "visible; "] {
                        let input = format!("{prefix}--{name}{separator}{value} --verbose");
                        let masked = redact(&input);
                        assert!(!masked.contains("SENSITIVE_VALUE"), "{input}: {masked}");
                        assert!(masked.ends_with(" --verbose"), "{input}: {masked}");
                        assert_eq!(redact(&masked), masked, "{input}");
                    }
                }
            }
        }
        for count in 1..32 {
            for unit in [
                "https://user:SENSITIVE_VALUE@host/path ",
                "scheme://user:SENSITIVE_VALUE@host://next/path ",
                "Bearer\x0bSENSITIVE_VALUE ",
                "\"--token=SENSITIVE_VALUE more\" ",
            ] {
                let input = unit.repeat(count);
                let masked = redact(&input);
                assert!(!masked.contains("SENSITIVE_VALUE"), "{input}: {masked}");
                assert_eq!(redact(&masked), masked, "{input}");
            }
        }
    }

    #[test]
    fn long_url_and_line_ending_runs_preserve_exact_redaction() {
        for line in [
            "https://user:URL_VALUE@host/path ".repeat(10_000),
            format!(
                "{}{}",
                "Bearer BEARER_VALUE ".repeat(10_000),
                "\r".repeat(100_000)
            ),
            format!(
                "{}{}",
                "--token=FLAG_VALUE ".repeat(10_000),
                "\r".repeat(100_000)
            ),
        ] {
            let masked = redact(&line);
            assert!(!masked.contains("_VALUE"));
            assert_eq!(redact(&masked), masked);
        }
        // Exact outputs also reject over-redaction.
        let url = redact("https://user:URL_VALUE@host/path ");
        assert!(url.contains("@host/path "), "{url}");
        assert_eq!(
            redact(&"https://user:URL_VALUE@host/path ".repeat(10_000)),
            url.repeat(10_000)
        );
        for unit in ["Bearer BEARER_VALUE ", "--token=FLAG_VALUE "] {
            let one = redact(unit);
            assert!(one.starts_with(&unit[..6]), "{one}");
            let line = format!("{}{}", unit.repeat(10_000), "\r".repeat(100_000));
            assert_eq!(
                redact(&line),
                format!("{}{}", one.repeat(10_000), "\r".repeat(100_000))
            );
        }
    }

    #[test]
    #[ignore = "dedicated performance check; run without the parallel suite"]
    fn redaction_performance() {
        for input in [
            "tool \"--password=hidden value\" Bearer secret ".repeat(30_000),
            "https://user:URL_VALUE@host/path ".repeat(10_000),
            format!(
                "{}{}",
                "Bearer BEARER_VALUE ".repeat(10_000),
                "\r".repeat(100_000)
            ),
        ] {
            let started = std::time::Instant::now();
            let output = redact(&input);
            assert!(started.elapsed() < std::time::Duration::from_secs(2));
            assert!(!output.is_empty());
        }
    }

    #[test]
    fn unicode_whitespace_stays_in_unquoted_test_arguments() {
        for sep in ['\u{a0}', '\u{2003}'] {
            let test = format!("tests/a{sep}b.sh");
            assert!(command_names(&format!("sh {test}"), &test));
            assert!(!command_names(
                &format!("sh prefix{sep}tests/check.sh"),
                "tests/check.sh"
            ));
            assert!(!command_names(
                &format!("sh tests/check.sh{sep}suffix"),
                "tests/check.sh"
            ));
        }
    }

    #[test]
    fn credential_values_end_only_at_shell_delimiters_or_the_line_end() {
        for sep in ['\u{a0}', '\u{2003}', '\r'] {
            let line = format!("--password=public{sep}SECRET_SUFFIX --verbose\n");
            let r = redact(&line);
            assert!(!r.contains("SECRET_SUFFIX"), "{sep:?}: {r}");
            assert!(r.contains("--verbose"), "{sep:?}: {r}");
            assert_eq!(redact(&r), r);
        }
        let r = redact("it's --token abc\nnext line\n");
        assert!(!r.contains("abc"), "{r}");
        assert!(r.contains("\nnext line\n"), "{r}");
        let r = redact("--token \"abc def\nnext\n");
        assert!(!r.contains("abc"), "{r}");
        assert!(r.ends_with("\nnext\n"), "{r}");
    }

    #[test]
    fn quoted_credential_tokens_mask_the_entire_value() {
        for value in [
            "\"--password=public SECRET_SUFFIX\"",
            "'--password=public SECRET_SUFFIX'",
            "\"--password\" \"public SECRET_SUFFIX\"",
            "'--password' 'public SECRET_SUFFIX'",
            "\"--password public SECRET_SUFFIX\"",
            "'--password public SECRET_SUFFIX'",
            "\"--password=public SECRET_SUFFIX\"tail",
            "--password='public SECRET_SUFFIX'",
            "--password=\"public SECRET_SUFFIX\"",
        ] {
            let command = format!("sh proof.sh {value} --verbose following");
            let masked = redact(&command);
            assert!(
                !masked.contains("public") && !masked.contains("SECRET_SUFFIX"),
                "{masked}"
            );
            assert!(masked.ends_with(" --verbose following"), "{masked}");
            assert_eq!(redact(&masked), masked, "{command}");
        }
    }

    #[test]
    fn namespaces_and_go_pass_output_are_not_credentials() {
        for line in [
            "auth::tests token::x session::y",
            "--- PASS: TestX (0.00s)",
            "pass: TestX passed",
            "bypass: fine",
        ] {
            assert_eq!(redact(line), line);
        }
        for line in [
            "pass=hidden",
            "--pass hidden",
            "--pass:hidden",
            "token: hidden",
        ] {
            assert!(!redact(line).contains("hidden"), "{line}");
        }
    }

    #[test]
    fn quoted_bearer_values_keep_following_arguments_and_idempotence() {
        for line in [
            "tool \"Bearer hidden secret\" following",
            "tool 'Bearer hidden secret' following",
        ] {
            let masked = redact(line);
            assert!(
                !masked.contains("hidden") && !masked.contains("secret"),
                "{masked}"
            );
            assert!(masked.ends_with(" following"), "{masked}");
            assert_eq!(redact(&masked), masked);
        }
    }

    #[test]
    fn bearer_accepts_ascii_whitespace_and_skips_it_before_masking() {
        for separator in ["  ", "\t", " \t ", "\x0b", "\x0c"] {
            for line in [
                format!("curl Bearer{separator}secret following"),
                format!("tool 'bEaReR{separator}secret hidden' following"),
            ] {
                let masked = redact(&line);
                assert!(
                    !masked.contains("secret") && !masked.contains("hidden"),
                    "{masked}"
                );
                assert!(masked.ends_with(" following"), "{masked}");
                assert_eq!(redact(&masked), masked);
            }
        }
        assert_eq!(redact("Bearerish visible"), "Bearerish visible");
    }

    #[test]
    fn redaction_covers_cookie_sessions_and_credential_suffixes() {
        for line in [
            "aws_secret_access_key = very-secret",
            "Cookie: sessionid=private",
            "passphrase: private",
            "access_key=private",
            "session_id: private",
            "TOKEN_VALUE=private",
            "credentials: private",
            "tool --token private",
            "tool --password private",
        ] {
            let masked = redact(line);
            assert!(masked.contains("[omgs redacted]"), "{masked}");
            assert!(
                !masked.contains("private") && !masked.contains("very-secret"),
                "{masked}"
            );
        }
    }

    #[test]
    fn credential_flag_components_are_redacted() {
        for flag in [
            "-access-token",
            "-client_secret",
            "\"--access-token\"",
            "'--client_secret'",
            "--access-token",
            "--secret-key",
            "--client_secret",
            "--my-password-value",
            "--api-key",
            "--api_key",
            "--service-api-key",
        ] {
            for separator in [" ", "="] {
                let text = format!("tool {flag}{separator}hidden-credential");
                let masked = redact(&text);
                assert!(!masked.contains("hidden-credential"), "{text}: {masked}");
                assert!(masked.contains("[omgs redacted]"), "{masked}");
            }
        }
        assert_eq!(
            redact("tool --tokenizer value -p visible"),
            "tool --tokenizer value -p visible"
        );
    }

    #[test]
    fn redaction_preserves_flag_suffixes_and_is_idempotent() {
        for line in [
            "--pass=v",
            "--pwd=v",
            "PASS=v",
            "MY_PWD=v",
            "passcode: v",
            "--auth=v",
        ] {
            let masked = redact(line);
            assert!(!masked.contains('v'), "{line}: {masked}");
            assert!(masked.contains("[omgs redacted]"), "{masked}");
            assert_eq!(redact(&masked), masked);
        }
        for line in [
            "jest --no-session tests/x.test.ts",
            "tool --passage value --author writer --passwordless yes -pVALUE tests/x.ts",
            "PASSAGE=v AUTHOR=v PASSWORDLESS=v",
            "jest --auth= tests/x.ts",
        ] {
            assert_eq!(redact(line), line);
        }
        for line in [
            "jest --session-timeout 30 tests/x.ts",
            "jest --token hidden tests/x.ts",
            "jest --auth=hidden tests/x.ts",
            "jest --auth=--hidden tests/x.ts",
            "jest --no-session=hidden tests/x.ts",
            "jest --pass 'hidden credential' tests/x.ts",
            "jest \"--pwd\"=\"hidden credential\" tests/x.ts",
            "jest --token hidden --pwd hidden tests/x.ts\n",
            "jest --auth hidden; echo tests/x.ts",
        ] {
            let masked = redact(line);
            assert!(masked.contains("tests/x.ts"), "{line}: {masked}");
            assert!(!masked.contains("hidden"), "{line}: {masked}");
            assert_eq!(redact(&masked), masked, "{line}");
        }
    }

    #[test]
    fn shell_operators_bound_test_tokens_unless_quoted() {
        for command in [
            "sh tests/check.sh; exit 1",
            "sh tests/check.sh&&exit 1",
            "sh tests/check.sh||exit 1",
            "sh tests/check.sh|cat",
            "sh tests/check.sh&wait",
            "(tests/check.sh)",
            "cat<tests/check.sh",
            "cat>tests/check.sh",
        ] {
            assert!(command_names(command, "tests/check.sh"), "{command}");
        }
        assert!(command_names(
            "sh 'tests/a;b&c(d)<e>.sh'",
            "tests/a;b&c(d)<e>.sh"
        ));
        assert!(!command_names(
            "echo 'tests/check.sh; exit 1'",
            "tests/check.sh"
        ));
    }

    #[test]
    fn manifest_includes_dirty_changes_and_git_behavior() {
        let d = crate::platform::temp_root()
            .unwrap()
            .join(format!("omgs-digest-{}", crate::platform::fixture_suffix()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("nested/.git/hooks")).unwrap();
        for name in ["a", "nested/.git/config", "nested/.git/hooks/pre-commit"] {
            std::fs::write(d.join(name), b"one").unwrap();
        }
        let first = crate::proof_inputs::manifest(&d, None).unwrap();
        for name in ["a", "nested/.git/config", "nested/.git/hooks/pre-commit"] {
            std::fs::write(d.join(name), b"two").unwrap();
            assert_ne!(
                crate::proof_inputs::manifest(&d, None).unwrap(),
                first,
                "{name}"
            );
            std::fs::write(d.join(name), b"one").unwrap();
            assert_eq!(
                crate::proof_inputs::manifest(&d, None).unwrap(),
                first,
                "{name}"
            );
        }
        std::fs::create_dir(d.join("empty")).unwrap();
        assert_ne!(crate::proof_inputs::manifest(&d, None).unwrap(), first);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn redaction_masks_credentials_and_keeps_the_rest() {
        let text = "ok line\nAPI_KEY=abc123\nToken: xyz\nauthorization required\n-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----\ndone\n";
        let r = redact(text);
        assert!(r.contains("ok line\n"));
        assert!(r.contains("API_KEY= [omgs redacted]\n"));
        assert!(r.contains("Token: [omgs redacted]\n"));
        assert!(r.contains("authorization required\n"));
        assert!(!r.contains("abc123") && !r.contains("xyz") && !r.contains("MIIB"));
        assert!(r.ends_with("done\n"));
        let json = redact("{\"api_key\": \"k-123\", \"x\": 1}\n");
        assert!(!json.contains("k-123"), "{json}");
        let bearer = redact("Authorization header: Bearer eyJabc.def\ncurl -H x\n");
        assert!(!bearer.contains("eyJabc"), "{bearer}");
        let twice = redact("token x then token=abc\n");
        assert!(!twice.contains("abc"), "{twice}");
        assert!(command_names(
            "sh tests/security/x.test.sh",
            "tests/security/x.test.sh"
        ));
        assert!(command_names(
            "cmd.exe /d /c tests\\security\\x.cmd",
            "tests/security/x.cmd"
        ));
        assert!(command_names(
            "swiftc main.swift v/Verifier.swift",
            "main.swift"
        ));
        assert!(!command_names("exit 1 # x.test.shy", "tests/x.test.sh"));
        assert!(command_names(
            "sh 'tests/proof with spaces.sh'",
            "tests/proof with spaces.sh"
        ));
        assert!(!command_names("sh 'exit 1 # tests/x.sh'", "tests/x.sh"));
        assert!(!command_names("echo prefix/tests/x.sh", "tests/x.sh"));
        let url = redact("fetch https://bob:hunter2@example.test/x ok\n");
        assert!(
            !url.contains("hunter2") && url.contains("example.test/x ok"),
            "{url}"
        );
    }

    #[test]
    fn reserve_numbers_are_unique_and_refs_stay_inside_the_run() {
        let run = crate::platform::temp_root().unwrap().join(format!(
            "omgs-proof-test-{}",
            crate::platform::fixture_suffix()
        ));
        let _ = std::fs::remove_dir_all(&run);
        let (a, _) = reserve(&run).unwrap();
        let (b, _) = reserve(&run).unwrap();
        assert_eq!((a, b), (1, 2));
        assert!(load(&run, "../x.json").is_err());
        assert!(load(&run, "proofs/../../etc.json").is_err());
        let _ = std::fs::remove_dir_all(&run);
    }
}

pub struct PreparedHarness {
    pub files: Vec<HarnessFile>,
    pub contents: Vec<Vec<u8>>,
}

/// Directory drafts are read once, bounded and without following any link.
pub fn prepare_harness(dir: &Path, test: &str) -> Result<PreparedHarness, String> {
    crate::proof_inputs::safe_path(test)?;
    let prefix = Path::new(test).parent().unwrap_or(Path::new(""));
    let mut prepared = PreparedHarness {
        files: vec![],
        contents: vec![],
    };
    fn walk(
        root: &Path,
        dir: &Path,
        prefix: &Path,
        p: &mut PreparedHarness,
        total: &mut usize,
    ) -> Result<(), String> {
        if dir
            .strip_prefix(root)
            .map_err(|e| e.to_string())?
            .components()
            .count()
            > 32
        {
            return Err("harness directory exceeds entry or depth limit".into());
        }
        let mut entries = Vec::new();
        for entry in std::fs::read_dir(dir).map_err(|e| e.to_string())? {
            crate::supervise::check_interrupted().map_err(|e| e.to_string())?;
            let entry = entry.map_err(|e| e.to_string())?;
            if entries.len() == 256 {
                return Err("harness directory exceeds entry or depth limit".into());
            }
            entries.push(entry);
        }
        if entries.is_empty() {
            return Err("harness directories cannot be empty".into());
        }
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let path = e.path();
            let meta = std::fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
            if crate::platform::is_link(&meta) {
                return Err("harness directories cannot contain links".into());
            }
            if meta.is_dir() {
                walk(root, &path, prefix, p, total)?;
            } else if meta.is_file() {
                if p.files.len() >= 128 {
                    return Err("harness exceeds 128 files".into());
                }
                let rel = path.strip_prefix(root).map_err(|e| e.to_string())?;
                let bytes =
                    crate::platform::read_bounded_in(root, rel, crate::run_artifact::DRAFT_BYTES)
                        .map_err(|e| e.to_string())?;
                let permissions = meta.permissions();
                *total += bytes.len();
                if *total > crate::run_artifact::DRAFT_BYTES as usize {
                    return Err("harness exceeds 16 MiB".into());
                }
                let dest = prefix
                    .join(rel)
                    .to_str()
                    .ok_or("harness paths must be UTF-8")?
                    .replace(std::path::MAIN_SEPARATOR, "/");
                crate::proof_inputs::safe_path(&dest)?;
                #[cfg(unix)]
                let mode = {
                    use std::os::unix::fs::PermissionsExt;
                    permissions.mode() & 0o777
                };
                #[cfg(windows)]
                let mode = u32::from(permissions.readonly());
                p.files.push(HarnessFile {
                    path: dest,
                    sha256: crate::sha256::digest(&bytes),
                    mode,
                });
                p.contents.push(bytes);
            } else {
                return Err("harness contains a non-regular file".into());
            }
        }
        Ok(())
    }
    walk(dir, dir, prefix, &mut prepared, &mut 0)?;
    if !prepared.files.iter().any(|f| f.path == test) {
        return Err("harness directory must contain the --test basename".into());
    }
    Ok(prepared)
}

/// Recognize a retained harness argument, including one from the original run
/// passed to a separate fix run. Read bytes and modes from its admitted record.
pub fn harness_artifact(dir: &Path, test: &str) -> Result<Option<PreparedHarness>, String> {
    crate::proof_inputs::safe_path(test)?;
    let parent = Path::new(test).parent().unwrap_or(Path::new(""));
    let mut root = dir;
    for part in parent.components().rev() {
        if root.file_name() != Some(part.as_os_str()) {
            return Ok(None);
        }
        root = root.parent().ok_or("invalid retained harness directory")?;
    }
    let Some((run, relative)) = artifact_location(root, "harness") else {
        return Ok(None);
    };
    let number = relative
        .parent()
        .and_then(Path::file_name)
        .and_then(|n| n.to_str())
        .ok_or("invalid proof number")?;
    let record = load(run, &format!("proofs/{number}.json"))?;
    if record.test.as_deref() != Some(test) || record.harness.is_empty() {
        return Err("retained harness does not match proof test".into());
    }
    retained_harness(run, &record).map(Some)
}

/// Identify a proof artifact by its structural path, without resolving away
/// symlinks before the run-artifact admission boundary can reject them.
fn artifact_location<'a>(path: &'a Path, leaf: &str) -> Option<(&'a Path, std::path::PathBuf)> {
    if path.file_name()? != leaf {
        return None;
    }
    let proof = path.parent()?;
    let number = proof.file_name()?.to_str()?;
    if number.parse::<u32>().ok()? == 0 {
        return None;
    }
    let proofs = proof.parent()?;
    if proofs.file_name()? != DIR {
        return None;
    }
    let run = proofs.parent()?;
    Some((run, Path::new(DIR).join(number).join(leaf)))
}

pub fn retained_harness(run: &Path, record: &ProofRecord) -> Result<PreparedHarness, String> {
    let mut contents = Vec::new();
    let mut total = 0;
    if record.harness.len() > 128 {
        return Err("harness exceeds 128 files".into());
    }
    let mut paths = std::collections::HashSet::new();
    for f in &record.harness {
        crate::proof_inputs::safe_path(&f.path)?;
        if !paths.insert(&f.path) || f.mode > 0o777 {
            return Err("invalid harness path or mode".into());
        }
        let rel = Path::new(DIR)
            .join(record.n.to_string())
            .join("harness")
            .join(&f.path);
        let bytes = crate::run_artifact::read(run, &rel, crate::run_artifact::DRAFT_BYTES)
            .map_err(|e| e.to_string())?;
        total += bytes.len();
        if total > crate::run_artifact::DRAFT_BYTES as usize
            || crate::sha256::digest(&bytes) != f.sha256
        {
            return Err("retained harness identity mismatch".into());
        }
        contents.push(bytes);
    }
    Ok(PreparedHarness {
        files: record.harness.clone(),
        contents,
    })
}

pub fn keep_harness(dir: &Path, harness: &PreparedHarness) -> Result<(), String> {
    if harness.files.len() != harness.contents.len() || harness.files.len() > 128 {
        return Err("invalid prepared harness".into());
    }
    for (file, bytes) in harness.files.iter().zip(&harness.contents) {
        crate::proof_inputs::safe_path(&file.path)?;
        if crate::sha256::digest(bytes) != file.sha256 {
            return Err("prepared harness digest mismatch".into());
        }
        let path = dir.join("harness").join(&file.path);
        crate::platform::create_private_tree(path.parent().ok_or("missing harness parent")?)
            .map_err(|e| e.to_string())?;
        crate::runmeta::write_atomic_bytes(&path, bytes).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MarkerObservation {
    pub kind: String,
    /// 0 is stdout, 1 is stderr. Offsets address the raw full stream.
    pub stream: usize,
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OutputRange {
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputAudit {
    pub version: u32,
    pub marker_observations: Vec<MarkerObservation>,
    pub stream_bytes: [u64; 2],
    pub retained_stream_bytes: [u64; 2],
    /// Ranges address the UTF-8 capture before redaction, stdout then stderr.
    pub redactions: Vec<OutputRange>,
    /// Count before coalescing ranges. Older audits did not record this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redacted_lines: Option<u64>,
    pub captured_text_bytes: u64,
    pub decoded_capture_bytes: u64,
}

pub fn output_audit(run: &crate::supervise::Supervised) -> OutputAudit {
    let (redactions, count) = redaction_summary(&run.output);
    OutputAudit {
        version: 1,
        marker_observations: run.marker_observations.clone(),
        stream_bytes: run.stream_bytes,
        retained_stream_bytes: run.retained_stream_bytes,
        redactions,
        redacted_lines: Some(count),
        captured_text_bytes: run.output.len() as u64,
        decoded_capture_bytes: run.decoded_capture_bytes,
    }
}

fn redaction_summary(output: &str) -> (Vec<OutputRange>, u64) {
    let mut count = 0;
    let mut redactions: Vec<OutputRange> = Vec::new();
    let mut offset = 0u64;
    let mut in_pem = false;
    let mut expected_end = None;
    for line in output.split_inclusive('\n') {
        let lower = line.to_ascii_lowercase();
        let start_pem = lower.contains("-----begin") && lower.contains("private key");
        let hidden = in_pem || start_pem || redact_line(line, &lower) != line;
        if in_pem {
            if expected_end.as_deref() == Some(lower.trim()) {
                in_pem = false;
                expected_end = None;
            }
        } else if start_pem {
            in_pem = true;
            expected_end = pem_end_for_header(&lower);
        }
        let end = offset + line.len() as u64;
        if hidden {
            count += 1;
            let bounded = redactions.len() >= 1024;
            if let Some(range) = redactions.last_mut().filter(|r| r.end == offset || bounded) {
                range.end = end;
            } else {
                redactions.push(OutputRange { start: offset, end });
            }
        }
        offset = end;
    }
    (redactions, count)
}

fn audit_errors(record: &ProofRecord) -> Vec<String> {
    let Some(audit) = &record.output_audit else {
        return vec!["missing runner output audit; rerun proof".into()];
    };
    let mut errors = Vec::new();
    if audit.version != 1
        || audit.captured_text_bytes > audit.decoded_capture_bytes
        || audit.redactions.len() > 1024
        || audit.redacted_lines.is_some_and(|count| {
            (count == 0) != audit.redactions.is_empty()
                || count < audit.redactions.len() as u64
                || count > audit.captured_text_bytes
        })
        || audit.marker_observations.len() > 2
        || audit
            .stream_bytes
            .iter()
            .try_fold(0u64, |a, b| a.checked_add(*b))
            != Some(record.output_bytes_total)
        || (0..2).any(|i| audit.retained_stream_bytes[i] > audit.stream_bytes[i])
    {
        errors.push("invalid output audit bounds".into());
    }
    let mut kinds = std::collections::HashSet::new();
    for observation in &audit.marker_observations {
        let expected = match observation.kind.as_str() {
            "boundary" => record
                .contract
                .expect_marker()
                .map(|m| boundary_marker(m, &record.marker_nonce)),
            "control" => record
                .contract
                .expect_marker()
                .map(|_| control_marker(&record.marker_nonce)),
            _ => None,
        };
        if !kinds.insert(observation.kind.as_str())
            || observation.stream > 1
            || expected.is_none()
            || observation.end.checked_sub(observation.start)
                != expected.as_ref().map(|s| s.len() as u64)
            || audit
                .stream_bytes
                .get(observation.stream)
                .is_none_or(|n| observation.end > *n)
        {
            errors.push("invalid attested marker observation".into());
        }
    }
    let (boundary, control) = record.contract.evidence();
    if boundary != kinds.contains("boundary") || control != kinds.contains("control") {
        errors.push("contract flags disagree with attested marker observations".into());
    }
    let mut end = 0;
    for range in &audit.redactions {
        if range.start < end || range.start >= range.end || range.end > audit.captured_text_bytes {
            errors.push("invalid output redaction range".into());
            break;
        }
        end = range.end;
    }
    errors
}

#[cfg(test)]
mod input_regressions {
    use super::*;

    #[test]
    fn count_changed_lines_before_coalescing_ranges() {
        assert_eq!(redaction_summary("safe\n[omgs redacted]\n").1, 0);
        assert_eq!(
            redaction_summary("case caller-device-without-credential: status=200").1,
            1
        );
        assert_eq!(redaction_summary("password=x\ntoken=y\n-----BEGIN PRIVATE KEY-----\nbody\n-----END PRIVATE KEY-----\nvisible").1, 5);
        let (ranges, count) = redaction_summary(&"token=x\nvisible\n".repeat(1030));
        assert_eq!(ranges.len(), 1024);
        assert_eq!(count, 1030);
    }

    #[test]
    fn harness_rejects_child_257_before_inspecting_children() {
        let d = crate::platform::temp_root().unwrap().join(format!(
            "omgs-harness-width-{}",
            crate::platform::random_nonce().unwrap()
        ));
        std::fs::create_dir_all(&d).unwrap();
        // Empty children would fail traversal. At 257 entries the width
        // refusal must take precedence, before inspecting any child's content.
        for n in 0..256 {
            std::fs::create_dir(d.join(format!("child{n:03}"))).unwrap();
        }
        assert!(prepare_harness(&d, "main.sh")
            .err()
            .unwrap()
            .contains("empty"));
        std::fs::create_dir(d.join("child256")).unwrap();
        assert!(prepare_harness(&d, "main.sh")
            .err()
            .unwrap()
            .contains("entry or depth limit"));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn old_schema_is_refused_before_validation_or_replay() {
        let error = crate::shape::proof(r#"{"schema":"omgs-proof/2"}"#).unwrap_err();
        assert!(error.contains("rerun omgs prove") && error.contains(SCHEMA));
    }

    #[cfg(unix)]
    #[test]
    fn directory_harness_retains_modes_and_refuses_links_unsafe_names_and_bounds() {
        use std::os::unix::fs::PermissionsExt;
        let d = crate::platform::temp_root().unwrap().join(format!(
            "omgs-harness-{}",
            crate::platform::random_nonce().unwrap()
        ));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("main.sh"), b"synthetic").unwrap();
        std::fs::set_permissions(d.join("main.sh"), std::fs::Permissions::from_mode(0o751))
            .unwrap();
        let h = prepare_harness(&d, "checks/main.sh").unwrap();
        assert_eq!(h.files[0].mode, 0o751);
        assert_eq!(h.contents[0], b"synthetic");
        assert!(prepare_harness(&d, "../main.sh").is_err());
        std::os::unix::fs::symlink(d.join("main.sh"), d.join("link")).unwrap();
        assert!(prepare_harness(&d, "checks/main.sh")
            .err()
            .unwrap()
            .contains("links"));
        std::fs::remove_file(d.join("link")).unwrap();
        std::fs::create_dir(d.join("empty")).unwrap();
        assert!(prepare_harness(&d, "checks/main.sh").is_err());
        std::fs::remove_dir(d.join("empty")).unwrap();
        for n in 0..128 {
            std::fs::write(d.join(format!("extra{n}")), b"").unwrap();
        }
        assert!(prepare_harness(&d, "checks/main.sh").is_err());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn unterminated_pem_keeps_markers_hidden_without_inventing_an_end() {
        let raw = "before\n-----BEGIN PRIVATE KEY-----\nsynthetic-secret\nOMGS_CONTROL_nonce\nOMGS_BOUNDARY_nonce_BOUNDARY\n";
        let saved = redact(raw);
        assert_eq!(saved, "before\n[omgs redacted private key]\n");
        assert!(!saved.contains("synthetic-secret"));
        assert!(!saved.contains("OMGS_CONTROL"));
        for fake_end in [
            "-----end of output",
            "-----END CERTIFICATE-----",
            "prefix -----END PRIVATE KEY-----",
        ] {
            let raw = format!(
                "-----BEGIN PRIVATE KEY-----\n{fake_end}\nsynthetic-secret\nOMGS_CONTROL_nonce\n"
            );
            assert_eq!(redact(&raw), "[omgs redacted private key]\n");
        }
        let closed =
            "-----BEGIN RSA PRIVATE KEY-----\nsecret\n-----END RSA PRIVATE KEY-----\nafter\n";
        assert_eq!(redact(closed), "[omgs redacted private key]\nafter\n");
    }
}
