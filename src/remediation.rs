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
    pub fn diagnostics(&self) -> &[String] {
        &self.diagnostics
    }
    fn note(&mut self, s: &str) {
        self.diagnostics.push(brief::bounded(s))
    }
}

pub fn remediate(req: &Request<'_>, provider: &mut dyn FixProvider) -> Result<Remediation, String> {
    remediate_with_verifier(req, provider, &mut SandboxVerifier)
}

/// Trusted integration seam. The supplied verifier decides whether a patch
/// may ship. Use remediate for the built-in sandbox gate.
pub fn remediate_with_verifier(
    req: &Request<'_>,
    provider: &mut dyn FixProvider,
    v: &mut dyn Verifier,
) -> Result<Remediation, String> {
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
    let mut result = Remediation {
        status: Status::NeedsManualReview,
        candidate: Candidate::default(),
        diagnostics: vec![],
        target: req.target.canonicalize().map_err(|e| e.to_string())?,
        run: std::path::absolute(req.run).map_err(|e| e.to_string())?,
        brief: None,
        head: String::new(),
        folder: req.folder,
    };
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
        protected.extend(record.test.iter().cloned());
        protected.extend(record.harness.iter().map(|h| h.path.clone()));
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
        Workspace::folder(req.target, &f.fingerprint)
    } else {
        Workspace::new(req.target, &f.fingerprint)
    }?;
    result.head = w.head.clone();
    result.folder = w.branch.is_none();
    // HEAD can differ from a dirty target. Never dispatch against a compiled
    // artifact even when the live checkout replaced it with a text file.
    let actual = risk::assess(f, Some(w.path()), report.as_ref());
    if actual.bucket() == RiskBucket::GuidedChecklist {
        result.status = Status::ManualChecklist;
        result.diagnostics = actual.steps().into_iter().map(String::from).collect();
        w.cleanup()?;
        return Ok(result);
    }
    let managed = runmeta::read_optional(req.run)?.is_some();
    let mut run = || -> Result<(), String> {
        use Outcome::*;
        let interrupted = || supervise::check_interrupted().map_err(|e| e.to_string());
        interrupted()?;
        match v.check(req.run, w.path(), check, true) {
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
        let baseline = w.capture()?;
        if !baseline.files.is_empty() || !baseline.violations.is_empty() {
            return Err("baseline changed during verification".into());
        }
        for attempt in 1..=2 {
            interrupted()?;
            if managed {
                if let Err(e) = runmeta::update(req.run, |m| {
                    crate::contract::check_dispatch(req.run, m, &f.fingerprint)?;
                    if budget::remaining_locked(req.run, m)? == Some(0) {
                        return Err("run budget exhausted".into());
                    }
                    budget::charge_calls_locked(req.run, m, 1)
                }) {
                    result.note(&e);
                    break;
                }
            }
            let dispatch = provider.fix(&brief, w.path());
            interrupted()?;
            let capture = w.capture();
            if let Err(e) = dispatch {
                result.note(&format!("attempt {attempt}: provider failed: {e}"));
                result.candidate = capture.unwrap_or_default();
                break;
            }
            result.candidate = capture?;
            let c = &result.candidate;
            let outcome = if let Err(e) = c.check(&brief.allowed_paths, &protected) {
                Fail(e)
            } else {
                w.materialize(c)?;
                let mut outcome = Pass;
                for gate in
                    std::iter::once(check).chain(req.commands.iter().map(|s| Check::Build(s)))
                {
                    interrupted()?;
                    outcome = v.check(req.run, w.path(), gate, false);
                    if !matches!(outcome, Pass) {
                        break;
                    }
                }
                if matches!(outcome, Pass) && w.capture()?.tree != c.tree {
                    Fail("verification changed candidate".into())
                } else {
                    outcome
                }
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
    w.cleanup()?;
    done?;
    result.brief = Some(brief);
    Ok(result)
}
