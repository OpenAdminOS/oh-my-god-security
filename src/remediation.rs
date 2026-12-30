//! Defensive planning for an existing finding. Classification never authorizes a change.
mod brief;
mod risk;
mod ship;
pub mod workspace;

use crate::{model::Finding, sensors::SensorsReport};
pub use brief::FixBrief;
pub use risk::{classify, RiskBucket};
pub use ship::{export_review, export_run_review};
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
