//! Defensive planning for an existing finding. Classification never authorizes a change.
mod brief;
mod risk;
mod ship;
pub mod workspace;

use crate::{model::Finding, sensors::SensorsReport};
pub use brief::FixBrief;
pub use risk::{classify, RiskBucket};
pub use ship::{export_review, export_run_review, ApplyPreview, DraftPreview, Publisher};
use std::path::Path;

#[derive(Debug, serde::Serialize)]
pub enum Plan {
    GuidedChecklist(Vec<&'static str>),
    Review(Box<FixBrief>),
}

/// Prepare a manual review. Supply the original sensor report for scanner attribution.
/// Checklist cases never include finding text, diagnostics or patch instructions.
pub fn prepare(
    finding: &Finding,
    target: Option<&Path>,
    sensors: Option<&SensorsReport>,
    additional_paths: &[String],
    previous_output: Option<&str>,
) -> Result<Plan, String> {
    let risk = risk::assess(finding, target, sensors);
    if risk.bucket() == RiskBucket::GuidedChecklist {
        return Ok(Plan::GuidedChecklist(risk.steps()));
    }
    brief::build(finding, risk.bucket(), additional_paths, previous_output)
        .map(Box::new)
        .map(Plan::Review)
}

fn files(f: &Finding) -> impl Iterator<Item = &str> {
    std::iter::once(&f.location)
        .chain(&f.locations)
        .chain(f.trace.iter().map(|step| &step.location))
        .map(|location| location.path.as_str())
}

fn relative(path: &str) -> bool {
    crate::paths::safe_relative(Path::new(path))
        && !path.contains(':')
        && !path.chars().any(char::is_control)
        && path.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && !part.ends_with([' ', '.'])
                && !part.eq_ignore_ascii_case(".git")
        })
}

mod verify;
use crate::{budget, model, proof, runmeta, sensors, sha256, supervise};
use std::{collections::BTreeSet, path::PathBuf};
pub use verify::{check_report, Check, Outcome, ReportVerifier, SandboxVerifier, Verifier};
use workspace::{Candidate, Workspace};

pub struct Request<'a> {
    pub finding: &'a Finding,
    pub target: &'a Path,
    pub run: &'a Path,
    pub commands: &'a [String],
    /// Per project command. None uses 600,000 ms. Recorded tests keep their own timeout.
    pub build_timeout_ms: Option<u64>,
    pub additional_paths: &'a [String],
    pub folder: bool,
}

/// One call is charged before each dispatch on managed runs. Confine all
/// writes to the checkout and never run project code directly on the host.
pub trait FixProvider {
    fn fix(&mut self, brief: &FixBrief, workspace: &Path) -> Result<(), String>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    VerifiedFixed,
    NeedsManualReview,
    ManualChecklist,
}

pub struct Remediation {
    status: Status,
    candidate: Candidate,
    diagnostics: Vec<String>,
    checks: Vec<String>,
    target: PathBuf,
    run: PathBuf,
    brief: Option<Box<FixBrief>>,
    head: String,
    folder: bool,
}

impl Remediation {
    pub fn status(&self) -> Status {
        self.status
    }
    pub fn patch(&self) -> &str {
        &self.candidate.patch
    }
    pub fn files(&self) -> &[String] {
        &self.candidate.files
    }
    pub fn patch_sha256(&self) -> String {
        sha256::digest(self.patch().as_bytes())
    }
    pub fn checks(&self) -> &[String] {
        &self.checks
    }
    pub fn risk(&self) -> Option<RiskBucket> {
        match self.status {
            Status::ManualChecklist => Some(RiskBucket::GuidedChecklist),
            _ => self.brief.as_ref().map(|b| b.risk),
        }
    }
    pub fn diagnostics(&self) -> &[String] {
        &self.diagnostics
    }
    fn note(&mut self, s: &str) {
        self.diagnostics.push(brief::bounded(s))
    }
    fn cleanup(&mut self, w: &mut Workspace) {
        if let Err(e) = w.cleanup() {
            self.note(&format!(
                "workspace cleanup incomplete; check for remaining files or refs: {e}"
            ));
        }
    }
}

fn protected_paths<'a>(paths: impl Iterator<Item = &'a String>) -> BTreeSet<String> {
    paths.map(|s| s.replace('\\', "/")).collect()
}

pub fn remediate(req: &Request<'_>, provider: &mut dyn FixProvider) -> Result<Remediation, String> {
    remediate_with_verifier(req, provider, &mut SandboxVerifier::default())
}

/// Trusted integration seam. The supplied verifier decides whether a patch
/// may ship. Use remediate for the built-in sandbox gate.
pub fn remediate_with_verifier(
    req: &Request<'_>,
    provider: &mut dyn FixProvider,
    v: &mut dyn Verifier,
) -> Result<Remediation, String> {
    run_checked(req, v, |brief, path, dispatch| {
        dispatch.admit(|_| Ok(()))?;
        provider.fix(brief, path)
    })
}

type Metadata = serde_json::Map<String, serde_json::Value>;

fn check_scope(m: &Metadata, target: &Path) -> Result<(), String> {
    if m.contains_key("target")
        || m.contains_key("target_scope")
        || m.contains_key("execution_contract")
    {
        budget::check_copy_source(m, target)
    } else {
        crate::contract::require_if_marked(m)
    }
}

/// Keep admission and the single charge together, even for providers that
/// resolve their runtime and build the prompt inside the dispatch callback.
pub(crate) struct Dispatch<'a> {
    req: &'a Request<'a>,
    target: &'a Path,
    managed: bool,
}
impl Dispatch<'_> {
    pub(crate) fn admit(
        &self,
        check: impl FnOnce(Option<&Metadata>) -> Result<(), String>,
    ) -> Result<(), String> {
        let run = self.req.run;
        if !self.managed {
            return runmeta::with_lock(run, || {
                if runmeta::read_optional(run)?.is_some() {
                    return Err("run metadata appeared; reload before dispatch".into());
                }
                check(None)
            });
        }
        runmeta::update(run, |m| {
            check(Some(m))?;
            check_scope(m, self.target)?;
            crate::contract::check_dispatch(run, m, &self.req.finding.fingerprint)?;
            if budget::remaining_locked(run, m)? == Some(0) {
                return Err("run budget exhausted".into());
            }
            budget::charge_calls_locked(run, m, 1)
        })
    }
}

pub(crate) fn run_checked(
    req: &Request<'_>,
    v: &mut dyn Verifier,
    mut fix: impl FnMut(&FixBrief, &Path, Dispatch<'_>) -> Result<(), String>,
) -> Result<Remediation, String> {
    let mut result = Remediation {
        status: Status::NeedsManualReview,
        candidate: Candidate::default(),
        diagnostics: vec![],
        checks: vec![],
        target: req.target.canonicalize().map_err(|e| e.to_string())?,
        run: std::path::absolute(req.run).map_err(|e| e.to_string())?,
        brief: None,
        head: String::new(),
        folder: req.folder,
    };
    let metadata = runmeta::read_optional(req.run)?;
    let managed = metadata.is_some();
    if let Some(m) = &metadata {
        if let Err(e) = check_scope(m, &result.target) {
            result.note(&e);
            return Ok(result);
        }
    }
    let f = req.finding;
    let report = if f.attack_class == "sensor_hit" {
        sensors::read_report(req.run)?
    } else {
        None
    };
    let plan = prepare(
        f,
        Some(req.target),
        report.as_ref(),
        req.additional_paths,
        None,
    )?;
    let mut brief = match plan {
        Plan::GuidedChecklist(steps) => {
            result.status = Status::ManualChecklist;
            result.diagnostics = steps.into_iter().map(String::from).collect();
            return Ok(result);
        }
        Plan::Review(b) => b,
    };
    let mut protected = BTreeSet::new();
    let record;
    let hits = risk::matches(f, report.as_ref());
    let check = if f.verdict == model::Verdict::Confirmed && f.proof_ref.is_some() {
        let errors = proof::validate_proofs(
            &model::FindingsFile {
                findings: vec![f.clone()],
            },
            req.run,
        );
        if !errors.is_empty() {
            return Err(errors.join("; "));
        }
        record = proof::load(req.run, f.proof_ref.as_deref().unwrap())?;
        protected = protected_paths(
            record
                .test
                .iter()
                .chain(record.harness.iter().map(|h| &h.path)),
        );
        brief = Box::new(brief.with_record(req.run)?);
        Check::Regression(&record)
    } else if f.attack_class == "sensor_hit"
        && f.verdict != model::Verdict::Rejected
        && !hits.is_empty()
        && hits.iter().all(|h| risk::identifies(f, h))
    {
        Check::Sensor(&hits)
    } else {
        return Err("expected a confirmed retained regression or attributed sensor finding".into());
    };
    let mut w = if req.folder {
        Workspace::folder(&result.target, &f.fingerprint)
    } else {
        Workspace::new(&result.target, &f.fingerprint)
    }?;
    result.head = w.head.clone();
    result.folder = w.branch.is_none();
    // HEAD can differ from a dirty target. Never dispatch against a compiled
    // artifact even when the live checkout replaced it with a text file.
    let actual = risk::assess(f, Some(w.path()), report.as_ref());
    if actual.bucket() == RiskBucket::GuidedChecklist {
        result.status = Status::ManualChecklist;
        result.diagnostics = actual.steps().into_iter().map(String::from).collect();
        result.cleanup(&mut w);
        return Ok(result);
    }

    let mut run = || -> Result<(), String> {
        use Outcome::*;
        let interrupted = || supervise::check_interrupted().map_err(|e| e.to_string());
        interrupted()?;
        result.checks.push("baseline".into());
        match v.check_workspace(req.run, &w, check, true) {
            Pass => {}
            Interrupted => return Err("interrupted".into()),
            Fail(e) | Unavailable(e) => {
                result.note(&format!("baseline not reproduced: {e}"));
                return Ok(());
            }
        }
        if req.commands.is_empty() {
            result.note("no project checks supplied");
            return Ok(());
        }
        let timeout = req.build_timeout_ms.unwrap_or(600_000);
        for command in req.commands {
            crate::sandbox::validate_input(command, timeout)?;
        }
        let baseline = w.capture()?;
        if !baseline.files.is_empty() || !baseline.violations.is_empty() {
            return Err("baseline changed during verification".into());
        }
        for attempt in 1..=2 {
            interrupted()?;
            let dispatch = fix(
                &brief,
                w.path(),
                Dispatch {
                    req,
                    target: &w.target,
                    managed,
                },
            );
            interrupted()?;
            if let Err(e) = &dispatch {
                result.note(&format!("attempt {attempt}: provider failed: {e}"));
            }
            let workspace_failure = |stage: &str, e: String| -> Result<String, String> {
                interrupted()?;
                if e == "interrupted" {
                    return Err(e);
                }
                Ok(format!("attempt {attempt}: {stage} failed: {e}"))
            };
            match w.capture() {
                Ok(candidate) => result.candidate = candidate,
                Err(e) => {
                    result.note(&workspace_failure("capture", e)?);
                    break;
                }
            }
            if dispatch.is_err() {
                break;
            }
            let c = &result.candidate;
            let outcome = if let Err(e) = c.check(&brief.allowed_paths, &protected) {
                Fail(e)
            } else {
                if let Err(e) = w.materialize(c) {
                    result.note(&workspace_failure("materialization", e)?);
                    break;
                }
                let mut outcome = Pass;
                for gate in std::iter::once(check)
                    .chain(req.commands.iter().map(|s| Check::Build(s, timeout)))
                {
                    interrupted()?;
                    result.checks.push(match gate {
                        Check::Build(cmd, _) => brief::bounded(cmd),
                        Check::Regression(_) => "regression".into(),
                        Check::Sensor(_) => "sensor".into(),
                    });
                    outcome = v.check_workspace(req.run, &w, gate, false);
                    if !matches!(outcome, Pass) {
                        break;
                    }
                }
                if matches!(outcome, Pass) {
                    match w.capture() {
                        Ok(after) if after.tree != c.tree => {
                            outcome = Fail("verification changed candidate".into())
                        }
                        Err(e) => {
                            outcome = Unavailable(workspace_failure("post-check capture", e)?)
                        }
                        _ => {}
                    }
                }
                outcome
            };
            interrupted()?;
            match outcome {
                Pass => {
                    result.status = Status::VerifiedFixed;
                    result.note(&format!("attempt {attempt}: verified"));
                    break;
                }
                Interrupted => return Err("interrupted".into()),
                Unavailable(e) => {
                    result.note(&format!("attempt {attempt}: unavailable: {e}"));
                    break;
                }
                Fail(e) => {
                    result.note(&format!("attempt {attempt}: {e}"));
                    brief.previous_output = result.diagnostics.last().cloned();
                }
            }
        }
        Ok(())
    };
    let done = run();
    result.cleanup(&mut w);
    done?;
    result.brief = Some(brief);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn protected_paths_are_portable() {
        let names = [
            String::from(r"tests\proof.cmd"),
            String::from(r"harness\helper"),
        ];
        let protected = protected_paths(names.iter());
        assert!(protected.contains("tests/proof.cmd"));
        assert!(protected.contains("harness/helper"));
    }
}
