use crate::{
    budget, platform, proof, run_artifact, runmeta,
    sandbox::{self, ProveOutcome, ProveRequest, Tier},
    scratch::Scratch,
    sensors::{SensorHit, SensorsReport},
    sha256, supervise,
};
use std::path::Path;

#[derive(Clone, Copy)]
pub enum Check<'a> {
    Regression(&'a proof::ProofRecord),
    Sensor(&'a [&'a SensorHit]),
    Build(&'a str, u64),
}
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Pass,
    Fail(String),
    Unavailable(String),
    Interrupted,
}
use Outcome::*;

pub trait Verifier {
    /// Pass at baseline requires reproduction. Afterwards it requires a clean fix.
    fn check(&mut self, run: &Path, workspace: &Path, check: Check<'_>, baseline: bool) -> Outcome;
    fn check_workspace(
        &mut self,
        run: &Path,
        workspace: &super::Workspace,
        check: Check<'_>,
        baseline: bool,
    ) -> Outcome {
        self.check(run, workspace.path(), check, baseline)
    }
}
pub type SandboxVerifier =
    ReportVerifier<fn(&Path, &[&SensorHit]) -> Result<SensorsReport, String>>;

impl Default for SandboxVerifier {
    fn default() -> Self {
        Self::new(|workspace, hits| {
            let scope = crate::policy::Scope::whole(workspace)?;
            scan(workspace, |_, artifacts| {
                crate::sensors::scan_with_inventory(
                    &scope,
                    artifacts,
                    hits.iter().any(|h| h.tool == "osv-scanner"),
                )
            })
        })
    }
}

fn scan(
    workspace: &Path,
    run: impl FnOnce(&Path, &Path) -> SensorsReport,
) -> Result<SensorsReport, String> {
    let mut scratch = Scratch::create("sensor")?;
    let report = run(workspace, &scratch.path());
    scratch.cleanup()?;
    Ok(report)
}

/// Supply fresh reports for the exact checkout through a trusted host.
/// Only retained identities are considered. Project commands still use MXC.
pub struct ReportVerifier<F> {
    source: F,
    baseline: Option<SensorsReport>,
}
impl<F> ReportVerifier<F> {
    pub fn new(source: F) -> Self {
        Self {
            source,
            baseline: None,
        }
    }
}
impl<F> Verifier for ReportVerifier<F>
where
    F: FnMut(&Path, &[&SensorHit]) -> Result<SensorsReport, String>,
{
    fn check_workspace(
        &mut self,
        run: &Path,
        workspace: &super::Workspace,
        check: Check<'_>,
        baseline: bool,
    ) -> Outcome {
        match check {
            Check::Sensor(_) => self.check(run, workspace.path(), check, baseline),
            other => execute(
                run,
                workspace.path(),
                Some(&workspace.target),
                other,
                baseline,
            )
            .unwrap_or_else(Unavailable),
        }
    }
    fn check(&mut self, run: &Path, workspace: &Path, check: Check<'_>, baseline: bool) -> Outcome {
        match check {
            Check::Sensor(hits) => {
                if baseline {
                    self.baseline = None;
                }
                if let Some(reason) = semgrep_refusal(hits) {
                    return reason;
                }
                for hit in hits {
                    let name = hit.file.replace('\\', "/");
                    if !super::relative(&name)
                        || !workspace
                            .join(name)
                            .symlink_metadata()
                            .is_ok_and(|m| m.is_file() && !platform::is_link(&m))
                    {
                        if hit.tool == "osv-scanner" {
                            return Unavailable(
                                "original dependency input is missing or replaced, manual review required".into(),
                            );
                        }
                        return Fail("original sensor input is missing or replaced".into());
                    }
                }
                // Keep the signal visible after nested scanner guards drop.
                let Ok(_signals) = supervise::interruption::Guard::install() else {
                    return Unavailable("cannot install sensor interruption guard".into());
                };
                let fresh = (self.source)(workspace, hits);
                if supervise::check_interrupted().is_err() {
                    return Interrupted;
                }
                let report = match fresh {
                    Ok(r) => r,
                    Err(e) => return Unavailable(e),
                };
                let outcome = check_report(hits, &report, baseline);
                if outcome != Pass {
                    return outcome;
                }
                if baseline {
                    self.baseline = Some(report);
                    return Pass;
                }
                let Some(before) = &self.baseline else {
                    return Unavailable("missing baseline report".into());
                };
                // A previously safe copy must not stand in for a dropped
                // vulnerable one. Consolidation also needs manual review.
                for hit in hits.iter().filter(|h| h.tool == "osv-scanner") {
                    if let Some(pkg) = &hit.package {
                        let count = |r: &SensorsReport| {
                            r.osv_extracted
                                .versions(&hit.file, pkg)
                                .map_or(0, |v| v.len())
                        };
                        if count(&report) < count(before) {
                            return Unavailable(
                                "package versions removed or consolidated, manual review required"
                                    .into(),
                            );
                        }
                    }
                }
                // Reports already collapse exact duplicates across batches.
                // Compare counts, not line numbers or run-specific occurrences.
                // An additional opaque match could also be a relocated issue.
                let semgrep = hits.iter().any(|h| h.tool == "semgrep");
                let relevant = |h: &&SensorHit| {
                    (semgrep && h.opaque_semgrep()) || hits.iter().any(|old| same_issue(old, h))
                };
                let mut remaining = std::collections::BTreeMap::new();
                for hit in before.hits.iter().filter(relevant) {
                    *remaining.entry(issue_location(hit)).or_insert(0usize) += 1;
                }
                for hit in report.hits.iter().filter(relevant) {
                    let count = remaining.entry(issue_location(hit)).or_default();
                    if *count == 0 {
                        return if hit.opaque_semgrep() {
                            opaque_refusal()
                        } else {
                            Fail(
                                "retained sensor rule has additional matches in another file"
                                    .into(),
                            )
                        };
                    }
                    *count -= 1;
                }
                Pass
            }
            other => execute(run, workspace, None, other, baseline).unwrap_or_else(Unavailable),
        }
    }
}

// OSV versions are separate retained hits for the same advisory and
// package. A different package must never supply credit for a relocated hit.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct IssueLocation<'a> {
    tool: &'a str,
    rule: &'a str,
    file: String,
    package: Option<(&'a str, std::borrow::Cow<'a, str>)>,
}

fn issue_location(hit: &SensorHit) -> IssueLocation<'_> {
    IssueLocation {
        tool: &hit.tool,
        rule: &hit.rule,
        file: hit.file.replace('\\', "/"),
        package: hit.package.as_ref().map(|p| {
            (
                p.ecosystem.as_str(),
                crate::sensors::OsvInventory::canonical_name(&p.ecosystem, &p.name),
            )
        }),
    }
}

fn same_issue(a: &SensorHit, b: &SensorHit) -> bool {
    a.tool == b.tool
        && a.rule == b.rule
        && match (&a.package, &b.package) {
            (Some(a), Some(b)) => crate::sensors::OsvInventory::same_package(a, b),
            _ => true,
        }
}
fn same_file(a: &SensorHit, b: &SensorHit) -> bool {
    a.file.replace('\\', "/") == b.file.replace('\\', "/")
}

fn semgrep_refusal(hits: &[&SensorHit]) -> Option<Outcome> {
    if hits
        .iter()
        .any(|h| h.tool == "semgrep" && h.semgrep_secret.is_none())
    {
        return Some(Unavailable(
            "legacy or incomplete Semgrep results; rerun the audit before verifying this fix"
                .into(),
        ));
    }
    hits.iter().any(|h| h.opaque_semgrep()).then(opaque_refusal)
}

fn opaque_refusal() -> Outcome {
    Unavailable("opaque Semgrep rule identity; check the Semgrep version (tested with 1.190.0) and rerun the audit".into())
}

/// Compare a fresh trusted report for this exact checkout with retained hits.
/// One shifted occurrence is enough to keep the fix blocked.
pub fn check_report(original: &[&SensorHit], fresh: &SensorsReport, baseline: bool) -> Outcome {
    if let Some(reason) = semgrep_refusal(original) {
        return reason;
    }
    if fresh
        .hits
        .iter()
        .any(|h| h.tool == "semgrep" && h.semgrep_secret.is_none())
    {
        return Unavailable(
            "fresh Semgrep results lack a stored classification; rerun the audit".into(),
        );
    }
    let relevant = |gap: &String| match gap.split_once(": ") {
        Some((tool @ ("gitleaks" | "trufflehog" | "semgrep" | "osv-scanner"), _)) => {
            original.iter().any(|h| h.tool == tool)
        }
        _ => true,
    };
    if original.is_empty() || fresh.gaps.iter().any(relevant) {
        return Unavailable("sensor unavailable or coverage incomplete".into());
    }
    let mut baseline_hits = std::collections::BTreeMap::new();
    if baseline {
        for hit in &fresh.hits {
            *baseline_hits.entry(issue_location(hit)).or_insert(0usize) += 1;
        }
    }
    for old in original {
        if old.tool == "semgrep"
            && fresh
                .hits
                .iter()
                .any(|h| h.opaque_semgrep() && same_file(old, h))
        {
            return opaque_refusal();
        }
        if !fresh.tools_run.contains(&old.tool) || fresh.tools_unavailable.contains(&old.tool) {
            return Unavailable("required sensor unavailable or did not complete".into());
        }
        if baseline {
            let count = baseline_hits.entry(issue_location(old)).or_default();
            if *count == 0 {
                return Fail("known hit missing at baseline".into());
            }
            *count -= 1;
            continue;
        }
        let found = fresh
            .hits
            .iter()
            .any(|h| same_issue(old, h) && same_file(old, h));
        if old.tool == "osv-scanner" {
            let Some(pkg) = &old.package else {
                return Unavailable("missing original package identity".into());
            };
            let Some(versions) = fresh.osv_extracted.versions(&old.file, pkg) else {
                return Unavailable(
                    "original package missing or renamed, removal requires manual review".into(),
                );
            };
            if versions.contains("") || (!found && versions.contains(&pkg.version)) {
                return Unavailable(
                    "unversioned package or original version still present, manual review required"
                        .into(),
                );
            }
        }
        if found {
            return Fail("known hit remains".into());
        }
    }
    Pass
}

fn execute(
    run: &Path,
    workspace: &Path,
    original: Option<&Path>,
    check: Check<'_>,
    baseline: bool,
) -> Result<Outcome, String> {
    let mut scratch = Scratch::create("fix")?;
    let dir = scratch.path().join("proofs/1");
    platform::private_dir(&dir).map_err(|e| e.to_string())?;
    let mut req = ProveRequest {
        command: String::new(),
        expect_marker: None,
        test: None,
        timeout_ms: 0,
        target: Some(workspace.canonicalize().map_err(|e| e.to_string())?),
        run_dir: dir.clone(),
        tier: Tier::Test,
        stage: None,
        expected_tree_sha256: None,
        inputs: None,
        expected_inputs: None,
        harness: Vec::new(),
        screenshots: false,
    };
    match check {
        Check::Sensor(_) => return Err("sensor checks require report comparison".into()),
        Check::Build(command, timeout) => {
            req.command = command.into();
            req.timeout_ms = timeout;
        }
        Check::Regression(r) => {
            let test = r.test.as_deref().ok_or("missing retained test")?;
            crate::proof_inputs::safe_path(test)?;
            req.test = r.test.clone();
            req.command = proof::recorded_command(run, r)?;
            req.tier = match r.tier.as_str() {
                "test" => Tier::Test,
                "local_app" => Tier::LocalApp,
                _ => return Err("invalid tier".into()),
            };
            req.timeout_ms = r.timeout_ms;
            req.expect_marker = r.contract.expect_marker().map(String::from);
            req.inputs = r
                .execution_inputs
                .as_ref()
                .and_then(|i| i.selection.clone());
            let digest = if !r.harness.is_empty() {
                let h = proof::retained_harness(run, r)?;
                proof::keep_harness(&dir, &h)?;
                req.harness = h.files;
                req.harness
                    .iter()
                    .find(|f| f.path == test)
                    .ok_or("test absent from harness")?
                    .sha256
                    .clone()
            } else if r.test_from.is_some() {
                let bytes = run_artifact::read(
                    run,
                    &Path::new("proofs").join(r.n.to_string()).join("test-draft"),
                    run_artifact::DRAFT_BYTES,
                )
                .map_err(|e| e.to_string())?;
                let dest = dir.join("test-draft");
                platform::write_private_new(&dest, &bytes).map_err(|e| e.to_string())?;
                req.stage = Some((dest, test.into()));
                sha256::digest(&bytes)
            } else {
                sha256::digest(
                    &platform::read_bounded_in(
                        workspace,
                        Path::new(test),
                        run_artifact::DRAFT_BYTES,
                    )
                    .map_err(|e| e.to_string())?,
                )
            };
            if Some(&digest) != r.test_sha256.as_ref() {
                return Err("test digest changed".into());
            }
        }
    }
    let guard = runmeta::read_optional(run)?
        .map(|_| {
            if let Some(target) = original {
                return budget::ProofAdmission::admit_isolated_copy(run, target, workspace);
            }
            budget::ProofAdmission::admit(
                run,
                Some(workspace),
                proof::git_head(workspace).as_deref(),
            )
        })
        .transpose()?;
    let result = match &guard {
        Some(g) => sandbox::prove_admitted(&req, Some(g)),
        None => sandbox::prove(&req),
    };
    let outcome = match result {
        ProveOutcome::Blocked { reason } => {
            if let Some(g) = guard {
                g.finish()?;
                budget::release_proof(run)?;
            }
            Unavailable(reason)
        }
        ProveOutcome::Ran(r) => {
            let s = &r.run;
            if s.cleanup_complete {
                if let Some(g) = guard {
                    g.finish()?
                }
            }
            if s.interrupted || supervise::check_interrupted().is_err() {
                Interrupted
            } else if s.timed_out && s.cleanup_complete && s.survivors.is_empty() {
                timeout(baseline, req.timeout_ms, &s.output)
            } else if !s.command_started
                || !s.command_finished
                || !s.capture_complete
                || !s.cleanup_complete
                || s.executor_error
                || s.timed_out
                || s.killed
                || !s.survivors.is_empty()
                || (req.test.is_some() && s.test_reachable != Some(true))
            {
                Unavailable(format!("incomplete sandbox execution: {}", s.output))
            } else {
                let ok = if baseline {
                    if req.expect_marker.is_some() {
                        s.exit_code == Some(1)
                            && s.authorized_control_seen
                            && s.boundary_marker_seen
                    } else {
                        matches!(s.exit_code, Some(1 | 3..=125))
                    }
                } else {
                    s.exit_code == Some(0)
                        && (req.expect_marker.is_none()
                            || (s.authorized_control_seen && !s.boundary_marker_seen))
                };
                if ok {
                    Pass
                } else {
                    Fail(format!(
                        "unexpected exit or marker contract ({:?}): {}",
                        s.exit_code, s.output
                    ))
                }
            }
        }
    };
    scratch.cleanup()?;
    Ok(outcome)
}

fn timeout(baseline: bool, ms: u64, output: &str) -> Outcome {
    let message = format!("sandbox command timed out after {ms} ms: {output}");
    if baseline {
        Unavailable(message)
    } else {
        Fail(message)
    }
}

#[test]
fn timeout_only_retries_after_dispatch() {
    assert!(matches!(timeout(true, 10, "waiting"), Unavailable(_)));
    assert!(
        matches!(timeout(false,10,"waiting"),Fail(e) if e.contains("10 ms") && e.contains("waiting"))
    );
}

#[test]
fn scan_uses_private_disposable_artifacts() {
    let workspace = Path::new("checkout");
    let mut dir = None;
    let report = scan(workspace, |target, artifacts| {
        assert_eq!(target, workspace);
        platform::check_private_dir(artifacts).unwrap();
        std::fs::write(artifacts.join("output"), "fixture").unwrap();
        dir = Some(artifacts.to_owned());
        SensorsReport {
            osv_extracted: Default::default(),
            tools_run: vec!["fixture".into()],
            tools_unavailable: vec![],
            hits: vec![],
            gaps: vec![],
        }
    })
    .unwrap();
    assert_eq!(report.tools_run, ["fixture"]);
    assert!(!dir.unwrap().exists());
}

#[test]
fn osv_requires_versioned_evidence_for_the_original_package() {
    use crate::sensors::PackageIdentity;
    for (file, eco, name, upgraded) in [
        ("package-lock.json", "npm", "lodash", "lodash"),
        ("yarn.lock", "npm", "lodash", "lodash"),
        ("requirements.txt", "PyPI", "Django", "django"),
        ("requirements.txt", "PyPI", "Some_Pkg.test", "some-pkg-test"),
    ] {
        let mut old: SensorHit = serde_json::from_value(serde_json::json!({
            "tool":"osv-scanner","file":file,"rule":"OSV-1","vendored":false,"class":"code","fingerprint":"test"
        })).unwrap();
        old.package = Some(PackageIdentity {
            name: name.into(),
            version: "1".into(),
            ecosystem: eco.into(),
        });
        let mut fresh = SensorsReport {
            osv_extracted: Default::default(),
            tools_run: vec![old.tool.clone()],
            tools_unavailable: vec![],
            hits: vec![],
            gaps: vec![],
        };
        for (ecosystem, other) in [(eco, "lodahs"), ("other", name), (eco, "ms")] {
            fresh.osv_extracted.record(file, ecosystem, other, "2");
        }
        assert!(matches!(
            check_report(&[&old], &fresh, false),
            Unavailable(_)
        ));
        fresh.osv_extracted.record(file, eco, upgraded, "2");
        fresh.osv_extracted.record(file, eco, upgraded, "3");
        assert_eq!(check_report(&[&old], &fresh, false), Pass);
        for bad in ["", "1"] {
            let mut mixed = fresh.clone();
            mixed.osv_extracted.record(file, eco, name, bad);
            assert!(matches!(
                check_report(&[&old], &mixed, false),
                Unavailable(_)
            ));
        }
        fresh.hits.push(old.clone());
        assert!(matches!(check_report(&[&old], &fresh, false), Fail(_)));
        fresh.osv_extracted.record(file, eco, name, "");
        assert!(matches!(
            check_report(&[&old], &fresh, false),
            Unavailable(_)
        ));
    }
}

#[cfg(unix)]
#[test]
fn interrupted_sensor_report_cannot_pass_verification() {
    let dir = platform::temp_root()
        .unwrap()
        .join(platform::random_nonce().unwrap());
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("a.rs"), "fixture").unwrap();
    let hit:SensorHit=serde_json::from_value(serde_json::json!({
        "tool":"semgrep","semgrep_secret":false,"file":"a.rs","rule":"test","vendored":false,"class":"code","fingerprint":"test"
    })).unwrap();
    let mut verifier = ReportVerifier::new(|_: &Path, _: &[&SensorHit]| {
        let _nested = supervise::interruption::Guard::install().unwrap();
        // SAFETY: the installed guard handles the signal on this test thread.
        unsafe {
            libc::raise(libc::SIGINT);
        }
        Ok(SensorsReport {
            osv_extracted: Default::default(),
            tools_run: vec!["semgrep".into()],
            tools_unavailable: vec![],
            hits: vec![hit.clone()],
            gaps: vec![],
        })
    });
    let outcome = verifier.check(&dir, &dir, Check::Sensor(&[&hit]), true);
    std::fs::remove_dir_all(dir).unwrap();
    assert_eq!(outcome, Interrupted);
}
