//! The sole publication projection of a run. All inputs are read under its lock.
use crate::model::{FindingsFile, Verdict};
use crate::report::ReportMeta;
use serde_json::{json, Value};
use std::path::Path;

pub struct View {
    pub findings: FindingsFile,
    pub saved: serde_json::Map<String, Value>,
    pub budget: Option<String>,
    pub accounting: crate::accounting::Accounting,
    pub meta: ReportMeta,
    pub state: Option<String>,
    pub reasons: Vec<String>,
    pub progress: Value,
    pub attempts: std::collections::BTreeMap<String, crate::attempts::Attempt>,
    pub confirmed: usize,
    pub needs_validation: usize,
    pub rejected: usize,
    pub awaiting_completion: bool,
    pub strict_errors: Vec<String>,
    pub proof_errors: Vec<String>,
    pub attempt_gaps: Vec<String>,
    pub adjudication_gaps: Vec<String>,
    pub decision_errors: std::collections::BTreeMap<String, Vec<String>>,
}

impl View {
    pub fn load(run: &Path) -> Result<Self, String> {
        crate::runmeta::with_lock(run, || Self::load_locked(run))
    }

    pub fn with_findings(run: &Path, findings: &FindingsFile) -> Result<Self, String> {
        crate::runmeta::with_lock(run, || Self::build_locked(run, Some(findings), false))
    }

    /// Caller holds the metadata lock, including through publication.
    pub fn load_locked(run: &Path) -> Result<Self, String> {
        Self::build_options(run, None, false, None, None, true, None)
    }

    /// Strict diagnostic commands must preserve malformed-input errors.
    /// Caller holds the run lock through the diagnostic.
    pub fn load_strict_locked(run: &Path) -> Result<Self, String> {
        Self::build_locked(run, None, false)
    }

    /// Caller holds every archive input lock through output publication.
    pub fn load_archive_locked(run: &Path) -> Result<Self, String> {
        Self::build_locked(run, None, true)
    }

    /// Use the metadata transaction that will be saved with these artifacts.
    /// Caller holds the family/run locks and has read findings under that lock.
    pub fn for_publication_locked(
        run: &Path,
        findings: &FindingsFile,
        saved: &serde_json::Map<String, Value>,
    ) -> Result<Self, String> {
        Self::build_options(run, Some(findings), false, Some(saved), None, false, None)
    }

    pub fn with_progress_locked(
        run: &Path,
        saved: &serde_json::Map<String, Value>,
        progress: &Value,
        tolerant: bool,
    ) -> Result<Self, String> {
        Self::build_options(
            run,
            None,
            false,
            Some(saved),
            Some(progress),
            tolerant,
            None,
        )
    }

    pub fn for_report_locked(
        run: &Path,
        findings: &FindingsFile,
        saved: &serde_json::Map<String, Value>,
        progress: Option<&Value>,
    ) -> Result<Self, String> {
        Self::build_options(
            run,
            Some(findings),
            false,
            Some(saved),
            progress,
            false,
            None,
        )
    }

    pub fn for_sensors_locked(
        run: &Path,
        saved: &serde_json::Map<String, Value>,
        progress: &Value,
        sensors: &crate::sensors::SensorsReport,
    ) -> Result<Self, String> {
        Self::build_options(
            run,
            None,
            false,
            Some(saved),
            Some(progress),
            true,
            Some(sensors),
        )
    }

    fn build_locked(
        run: &Path,
        supplied: Option<&FindingsFile>,
        archive: bool,
    ) -> Result<Self, String> {
        Self::build_options(run, supplied, archive, None, None, false, None)
    }

    fn build_options(
        run: &Path,
        supplied: Option<&FindingsFile>,
        archive: bool,
        proposed: Option<&serde_json::Map<String, Value>>,
        progress: Option<&Value>,
        tolerant: bool,
        sensors: Option<&crate::sensors::SensorsReport>,
    ) -> Result<Self, String> {
        fn read<T: Default>(
            result: Result<T, String>,
            name: &str,
            tolerant: bool,
            errors: &mut Vec<String>,
        ) -> Result<T, String> {
            match result {
                Ok(value) => Ok(value),
                Err(error) if tolerant => {
                    errors.push(format!("artifact unreadable: {name}: {error}"));
                    Ok(T::default())
                }
                Err(error) => Err(format!("{name}: {error}")),
            }
        }
        let mut unreadable = Vec::new();
        let saved = match proposed {
            Some(m) => m.clone(),
            None => crate::runmeta::read_optional(run)?.unwrap_or_default(),
        };
        let stored = read(
            crate::run_artifact::optional_text(
                run,
                Path::new("findings.json"),
                crate::run_artifact::FINDINGS_BYTES,
            ),
            "findings.json",
            tolerant,
            &mut unreadable,
        )?;
        let raw = match supplied {
            Some(file) => file.clone(),
            None => read(
                stored.as_deref().map(crate::shape::findings).transpose(),
                "findings.json",
                tolerant,
                &mut unreadable,
            )?
            .unwrap_or_default(),
        };
        let mut progress = match progress {
            Some(value) => value.clone(),
            None => read(
                (|| {
                    let text = crate::run_artifact::optional_text(
                        run,
                        Path::new(crate::status::FILE),
                        crate::run_artifact::STATUS_BYTES,
                    )?;
                    text.as_deref().map(crate::shape::strict_json).transpose()
                })(),
                crate::status::FILE,
                tolerant,
                &mut unreadable,
            )?
            .unwrap_or_else(|| json!({"stages":[],"updated_ms":0})),
        };
        if !progress.is_object() {
            progress = json!({"stages":[]});
            unreadable.push("artifact unreadable: pipeline-status.json: expected object".into());
        }
        let strict_errors = crate::model::validate(&raw);
        let mut draft_errors = crate::model::validate_drafts(&raw);
        draft_errors.extend(crate::model::description_errors(&raw));
        let attempts = crate::attempts::states(&crate::attempts::history(&saved)?)?;
        let mut awaiting_completion = false;
        let mut invalid = !draft_errors.is_empty();
        let mut proof_errors = Vec::new();
        let mut decision_errors = std::collections::BTreeMap::new();
        for finding in &raw.findings {
            let one = FindingsFile {
                findings: vec![finding.clone()],
            };
            let mut errors = crate::attempts::finding_gaps_for(&saved, &one)?;
            // Only a matching live verifier may still finish this decision.
            match &finding.verification {
                Some(v) if errors.is_empty() => invalid |= v.state == "draft",
                Some(v)
                    if attempts.get(&v.attempt).is_some_and(|a| {
                        a.state == "active"
                            && a.role == "verifier"
                            && crate::model::identity(&Some(a.identity.clone()))
                                == crate::model::identity(&finding.verified_by)
                    }) =>
                {
                    awaiting_completion = true
                }
                _ => invalid = true,
            }
            if crate::contract::load(&saved)?.is_some_and(|c| c.verification == "source_only")
                && finding.proof_tier != crate::model::ProofTier::Traced
            {
                invalid = true;
                errors.push("source-only contract cannot credit runtime proof".into());
            }
            let proofs = crate::proof::validate_proofs(&one, run);
            proof_errors.extend(proofs.clone());
            errors.extend(proofs);
            decision_errors.insert(finding.fingerprint.clone(), errors);
        }
        let findings = crate::attempts::project(&saved, &raw);

        let mut coverage_reasons = Vec::new();
        let attempt_gaps = crate::attempts::gaps(&saved)?;
        let mut meta = ReportMeta {
            review_limits: attempt_gaps.clone(),
            blocked_review: attempts
                .values()
                .any(|a| a.state == "stopped" && a.replacement.is_none())
                || !crate::attempts::active_blockers(&saved)?.is_empty()
                || (saved.contains_key("pilot_failure")
                    && crate::contract::load(&saved)?.is_some()),
            execution_contract: crate::contract::describe(&saved)?,
            timeline: read(
                crate::report::timeline_document(&progress),
                crate::status::FILE,
                tolerant,
                &mut unreadable,
            )?,
            ..Default::default()
        };
        if let Some(rows) = saved
            .get("provider_refusals")
            .and_then(serde_json::Value::as_array)
        {
            for r in rows {
                meta.review_limits.push(format!(
                    "Unfinished work: provider refusal for {} by {} ({}) at {}. Review manually.",
                    r["fingerprint"].as_str().unwrap_or("summary"),
                    r["provider"].as_str().unwrap(),
                    r["model"].as_str().unwrap_or("default"),
                    crate::runmeta::timestamp(r["time"].as_u64().unwrap().saturating_mul(1000))
                ));
            }
        }
        meta.review_limits.extend(crate::contract::gaps(&saved)?);
        meta.review_limits.extend(draft_errors);
        meta.review_limits
            .extend(decision_errors.values().flatten().cloned());
        if stored.is_none() && supplied.is_none() {
            meta.review_limits.push("findings.json missing".into());
        }
        let ledger = read(
            (|| {
                crate::run_artifact::optional_text(
                    run,
                    Path::new("coverage-ledger.json"),
                    crate::run_artifact::LEDGER_BYTES,
                )?
                .as_deref()
                .map(crate::shape::ledger)
                .transpose()
            })(),
            "coverage-ledger.json",
            tolerant,
            &mut unreadable,
        )?;
        let stored_sensors = if sensors.is_none() {
            read(
                crate::sensors::read_report(run),
                "sensor artifacts",
                tolerant,
                &mut unreadable,
            )?
        } else {
            None
        };
        let sensors = sensors.or(stored_sensors.as_ref());
        let scanner_limits = sensors
            .map(crate::sensors::scanner_limits)
            .unwrap_or_default();
        if let Some(ledger) = ledger {
            coverage_reasons.extend(
                ledger
                    .units
                    .iter()
                    .filter(|u| u.status == "blocked")
                    .map(|u| format!("blocked unit {}", u.id)),
            );
            meta.coverage = ledger.units;
            crate::dependencies::recover_labels(&mut meta.coverage, sensors);
            meta.critic = read(
                crate::critic::critique_projection(run, &findings, sensors),
                "coverage critic",
                tolerant,
                &mut unreadable,
            )?;
        }
        let (adjudication_gaps, limits) = read(
            crate::adjudication::check_with_limits(run, &findings),
            "evaluation.json",
            tolerant,
            &mut unreadable,
        )?;
        meta.disclosed_limits = limits;
        meta.review_limits.extend(
            adjudication_gaps
                .iter()
                .map(|gap| format!("Adjudication gap: {gap}")),
        );
        let architecture = read(
            (|| {
                crate::run_artifact::optional_text(
                    run,
                    Path::new("architecture.json"),
                    crate::run_artifact::ARCHITECTURE_BYTES,
                )?
                .map(|text| {
                    serde_json::from_value::<crate::architecture::ArchitectureFile>(
                        crate::shape::strict_json(&text)?,
                    )
                    .map_err(|e| e.to_string())
                })
                .transpose()
            })(),
            "architecture.json",
            tolerant,
            &mut unreadable,
        )?;
        if let Some(architecture) = architecture {
            meta.disclosed_limits.extend(
                architecture
                    .unexamined
                    .into_iter()
                    .map(|gap| format!("Unexamined: {gap}")),
            );
        }
        for finding in &raw.findings {
            if finding.verdict == Verdict::Confirmed && finding.verification.is_none() {
                meta.review_limits.push(format!("Legacy confirmed finding {} demoted: final verification and its completed attempt were not recorded; reverify before confirming", finding.fingerprint));
            }
        }
        meta.review_limits.extend(unreadable);
        if let Some(critic) = &mut meta.critic {
            critic.strict_limit_count = meta.disclosed_limits.len();
            meta.review_limits.extend(critic.gaps.clone());
        }
        meta.disclosed_limits.extend(scanner_limits);
        let mut seen = std::collections::BTreeSet::new();
        meta.review_limits.retain(|gap| seen.insert(gap.clone()));
        let state = completion_state(&findings, &meta);
        let mut reasons = meta.review_limits.clone();
        if let Some(critic) = &meta.critic {
            if !critic.passed() {
                reasons.push(format!("critic: {}", critic.summary()));
            }
        } else {
            reasons.push("coverage-ledger.json missing".into());
        }
        reasons.extend(coverage_reasons);
        reasons.extend(
            meta.timeline
                .iter()
                .filter(|row| !row.historical && row.state != "done")
                .map(|row| format!("stage {}: {}", row.label, row.state)),
        );
        reasons.extend(state.clone());
        let count = |verdict| {
            findings
                .findings
                .iter()
                .filter(|f| f.verdict == verdict)
                .count()
        };
        let confirmed = count(Verdict::Confirmed);
        let needs_validation = count(Verdict::NeedsValidation);
        let rejected = count(Verdict::Rejected);
        if !progress.get("counters").is_some_and(Value::is_object) {
            progress["counters"] = json!({});
        }
        progress["counters"]["confirmed"] = json!(confirmed);
        progress["counters"]["needs_validation"] = json!(needs_validation);
        progress["counters"]["rejected"] = json!(rejected);
        progress["review_state"] = json!(state.as_deref().unwrap_or(meta.complete_label()));
        progress["review_complete"] = json!(state.is_none());
        let accounting = crate::accounting::read(&saved)?;
        meta.accounting = accounting.clone();
        let budget = if archive || saved.is_empty() || crate::runmeta::read_optional(run)?.is_none()
        {
            None
        } else {
            let mut summary = crate::budget::summary_proposed_locked(run, &saved)?;
            let receipts = crate::attempts::dispatch_count(&saved)?;
            if receipts > 0 {
                summary.push_str(&format!(
                    ". Recorded dispatch receipts for this run: {receipts}"
                ));
            }
            Some(summary)
        };
        Ok(Self {
            saved,
            budget,
            accounting,
            findings,
            meta,
            state,
            reasons,
            progress,
            attempts,
            confirmed,
            needs_validation,
            rejected,
            awaiting_completion: awaiting_completion && !invalid && proof_errors.is_empty(),
            strict_errors,
            proof_errors,
            attempt_gaps,
            adjudication_gaps,
            decision_errors,
        })
    }

    /// Strict finding validation reuses the evidence checks in this view.
    /// Run-level attempt gaps limit the review, not the findings, so they are
    /// reported through the review state; per-finding attempt gaps stay errors.
    pub fn validation_errors(&self) -> Vec<String> {
        let mut errors = self.strict_errors.clone();
        errors.extend(self.decision_errors.values().flatten().cloned());
        let mut seen = std::collections::BTreeSet::new();
        errors.retain(|error| seen.insert(error.clone()));
        errors
    }

    pub fn complete(&self) -> bool {
        self.state.is_none()
    }

    /// Present each blocked unit once, ahead of the remaining review reasons.
    /// The batch summary still consumes the original blocker IDs in `reasons`.
    pub fn open_items(&self) -> Vec<String> {
        let mut represented = std::collections::BTreeSet::new();
        let mut items = Vec::new();
        for unit in &self.meta.coverage {
            if unit.status == "blocked" {
                represented.insert(format!("blocked unit {}", unit.id));
                represented.extend(unit.blocked_reason());
            }
            if matches!(unit.status.as_str(), "blocked" | "deferred") {
                items.push(unit.coverage_line());
            }
        }
        items.extend(
            self.reasons
                .iter()
                .filter(|line| represented.insert((*line).clone()))
                .cloned(),
        );
        items
    }

    pub fn state_label(&self) -> &str {
        self.state.as_deref().unwrap_or(self.meta.complete_label())
    }

    /// Keep evidence-sensitive consumers conservative even on finished runs.
    pub fn evidence_warning(&self) -> Option<String> {
        self.state.clone().or_else(|| {
            self.meta
                .has_strict_limits()
                .then(|| self.meta.complete_label().into())
        })
    }

    /// Carry the canonical completion inputs into a format renderer.
    pub fn apply(&self, meta: &mut ReportMeta) {
        meta.execution_contract
            .clone_from(&self.meta.execution_contract);
        meta.disclosed_limits
            .clone_from(&self.meta.disclosed_limits);
        meta.blocked_review = self.meta.blocked_review;
        meta.review_limits.clone_from(&self.meta.review_limits);
        meta.timeline = self.meta.timeline.clone();
        meta.coverage.clone_from(&self.meta.coverage);
        meta.critic.clone_from(&self.meta.critic);
    }
}

pub(crate) fn completion_state(file: &FindingsFile, meta: &ReportMeta) -> Option<String> {
    let blocked = meta.blocked_review || meta.coverage.iter().any(|s| s.status == "blocked");
    let unfinished = blocked
        || meta.critic.as_ref().is_none_or(|c| !c.passed())
        || !meta.review_limits.is_empty()
        || meta.coverage.iter().any(|s| {
            matches!(
                s.status.as_str(),
                "blocked" | "deferred" | "planned" | "candidate"
            )
        })
        || !crate::model::validate(file).is_empty()
        || file
            .findings
            .iter()
            .any(|f| f.verdict == Verdict::NeedsValidation)
        || meta
            .timeline
            .iter()
            .any(|r| !r.historical && r.state != "done");
    let blocked_units = meta
        .coverage
        .iter()
        .filter(|s| s.status == "blocked")
        .count();
    let deferred_units = meta
        .coverage
        .iter()
        .filter(|s| s.status == "deferred")
        .count();
    if blocked_units > 0 || deferred_units > 0 {
        let mut state = format!("Incomplete coverage: {blocked_units} blocked unit(s), {deferred_units} deferred unit(s). Verification and pending work still require review.");
        let pending = file
            .findings
            .iter()
            .filter(|f| f.verdict == Verdict::NeedsValidation)
            .count();
        if pending > 0 {
            state.push_str(&format!(" {pending} finding(s) need validation."));
        }
        for refusal in meta
            .review_limits
            .iter()
            .filter(|s| s.starts_with("Unfinished work: provider refusal"))
        {
            state.push(' ');
            state.push_str(refusal);
        }
        return Some(state);
    }
    if unfinished {
        Some(format!("{} review: verification, coverage or pending work remains. {} confirmed finding(s) recorded.{}", if blocked { "Blocked" } else { "Incomplete" }, file.findings.iter().filter(|f| f.verdict == Verdict::Confirmed).count(), if meta.review_limits.is_empty() { String::new() } else { format!(" {}", meta.review_limits.join("; ")) }))
    } else {
        None
    }
}
