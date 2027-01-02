use crate::critic::CriticReport;
use crate::handoff::{display_text, markdown_code, markdown_data, markdown_inline, markdown_link};
use crate::model::{Finding, FindingsFile, Location, Verdict};

fn html_escape(s: &str) -> String {
    crate::html_escape(&display_text(s))
}

#[derive(Default)]
pub struct ReportMeta {
    pub accounting: crate::accounting::Accounting,
    pub artifact_base: String,
    pub disclosed_limits: Vec<String>,
    pub blocked_review: bool,
    pub review_limits: Vec<String>,
    pub timeline: Vec<TimelineRow>,
    pub persona: String,
    pub report_depth: String,
    pub repo: String,
    pub source_ref: String,
    pub mode: String,
    pub sandbox: String,
    /// Structured ledger units keep identifiers separate from notes.
    pub coverage: Vec<crate::ledger::Unit>,
    /// One line sensor summary, for example "gitleaks: 0 hits (2 vendored)".
    pub sensors: Option<String>,
    /// Isolated hunters dispatched this run, when recorded.
    pub hunters: Option<u32>,
    /// Independent verifier identity, when recorded.
    pub verifier: Option<String>,
    /// Total agent/model calls across hunt, challenge and verify, when recorded.
    pub agent_calls: Option<u32>,
    /// Coverage critic result, when the run files were available to check.
    pub critic: Option<CriticReport>,
    /// Model per role, for example "hunter: model-a", from run metadata.
    pub models: Vec<String>,
    pub execution_contract: Vec<String>,
    /// Recorded reroutes after a refusal, one line each.
    pub reroutes: Vec<String>,
    /// The reviewer's recorded intent answers for this run.
    pub intent_answers: crate::intent::Answers,
    /// Verified proof screenshots by proof reference.
    pub screenshots: std::collections::BTreeMap<String, ProofShots>,
}

/// A proof's screenshot outcome as the report shows it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ProofShots {
    pub blocker: Option<String>,
    pub skipped: Vec<String>,
    pub shots: Vec<ShownShot>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShownShot {
    pub name: String,
    pub sha256: String,
    pub width: u32,
    pub height: u32,
    /// Run-relative location of the kept original.
    pub path: String,
    /// Base64 of bytes that still match the recorded digest.
    pub data: Option<String>,
    pub problem: Option<String>,
}

/// Loads and verifies every screenshot named by the proofs these findings
/// reference. A file that is missing or changed since the proof ran is never
/// embedded; the report says so instead.
pub fn screenshots(
    run: &std::path::Path,
    file: &FindingsFile,
) -> std::collections::BTreeMap<String, ProofShots> {
    let mut out = std::collections::BTreeMap::new();
    for reference in file.findings.iter().filter_map(|f| f.proof_ref.as_ref()) {
        if out.contains_key(reference) {
            continue;
        }
        let Ok(record) = crate::proof::load(run, reference) else {
            continue;
        };
        let Some(recorded) = record.screenshots else {
            continue;
        };
        let shots = recorded
            .files
            .iter()
            .map(|shot| {
                let path = std::path::Path::new(crate::proof::DIR)
                    .join(record.n.to_string())
                    .join(crate::screenshot::relative(&shot.name));
                let verified = crate::screenshot::valid_name(&shot.name)
                    .then(|| {
                        crate::run_artifact::read(run, &path, crate::screenshot::MAX_BYTES).ok()
                    })
                    .flatten()
                    .filter(|bytes| {
                        crate::sha256::digest(bytes) == shot.sha256
                            && crate::screenshot::admit(bytes) == Ok((shot.width, shot.height))
                    });
                ShownShot {
                    name: shot.name.clone(),
                    sha256: shot.sha256.clone(),
                    width: shot.width,
                    height: shot.height,
                    path: path.to_string_lossy().replace('\\', "/"),
                    problem: verified
                        .is_none()
                        .then(|| "missing or changed since the proof ran".to_string()),
                    data: verified.map(|bytes| crate::screenshot::base64(&bytes)),
                }
            })
            .collect();
        out.insert(
            reference.clone(),
            ProofShots {
                blocker: recorded.blocker,
                skipped: recorded.skipped,
                shots,
            },
        );
    }
    out
}

fn render_shots_html(shots: &ProofShots) -> String {
    let mut out = String::new();
    for shot in &shots.shots {
        match &shot.data {
            Some(data) => out.push_str(&format!(
                "<figure class=\"shot\"><img src=\"data:image/png;base64,{data}\" width=\"{w}\" height=\"{h}\" alt=\"Proof screenshot {name}\"><figcaption>Screenshot {name}, {w}x{h}, sha256 <code>{sha}</code>. Dummy data only; the proof test, not this image, is the evidence.</figcaption></figure>",
                w = shot.width,
                h = shot.height,
                name = html_escape(&shot.name),
                sha = html_escape(&shot.sha256),
            )),
            None => out.push_str(&format!(
                "<p class=\"note\">Screenshot {} not shown: {}.</p>",
                html_escape(&shot.name),
                html_escape(shot.problem.as_deref().unwrap_or("unavailable"))
            )),
        }
    }
    if let Some(blocker) = &shots.blocker {
        out.push_str(&format!(
            "<p class=\"note\">No screenshot: {}</p>",
            html_escape(blocker)
        ));
    }
    for skipped in &shots.skipped {
        out.push_str(&format!(
            "<p class=\"note\">Screenshot refused: {}</p>",
            html_escape(skipped)
        ));
    }
    out
}

fn render_shots_markdown(shots: &ProofShots, meta: &ReportMeta) -> String {
    let mut out = String::new();
    for shot in &shots.shots {
        out.push_str(&format!(
            "Screenshot {}: {} ({}x{}, sha256 {}){}\n\n",
            markdown_inline(&shot.name),
            markdown_link(&shot.path, &meta.artifact_base),
            shot.width,
            shot.height,
            markdown_inline(&shot.sha256),
            match &shot.problem {
                Some(problem) => format!(", not verified: {}", markdown_inline(problem)),
                None => String::new(),
            }
        ));
    }
    if let Some(blocker) = &shots.blocker {
        out.push_str(&format!("No screenshot: {}\n\n", markdown_inline(blocker)));
    }
    for skipped in &shots.skipped {
        out.push_str(&format!(
            "Screenshot refused: {}\n\n",
            markdown_inline(skipped)
        ));
    }
    out
}

/// The intent question a record asks: its own text, else the library text
/// for its `intent_id`.
pub(crate) fn question_of(f: &Finding) -> Option<String> {
    nonblank(&f.intent_question).map(String::from).or_else(|| {
        f.intent_id
            .as_deref()
            .and_then(crate::intent::find)
            .map(|q| q.question.clone())
    })
}

/// Recorded answers that apply to a record, as display lines.
fn answers_for(meta: &ReportMeta, f: &Finding) -> Vec<String> {
    let Some(id) = f.intent_id.as_deref() else {
        return Vec::new();
    };
    let mut lines: Vec<String> = Vec::new();
    for loc in std::iter::once(&f.location).chain(&f.locations) {
        for a in crate::intent::applicable(&meta.intent_answers, id, &loc.path) {
            let line = format!("{} (scope {}, from {})", a.answer, a.scope, a.source);
            if !lines.contains(&line) {
                lines.push(line);
            }
        }
    }
    lines
}

/// A record's intent question and any recorded answers, for every verdict,
/// matching what the HTML card shows.
fn push_intent(out: &mut String, meta: &ReportMeta, f: &Finding) {
    if let Some(q) = question_of(f) {
        out.push_str(&markdown_data("Intent question", &q));
    }
    for a in answers_for(meta, f) {
        out.push_str(&markdown_data("Recorded answer", &a));
    }
}

fn models_text(meta: &ReportMeta) -> Option<String> {
    let mut parts = Vec::new();
    parts.extend(meta.execution_contract.clone());
    if !meta.models.is_empty() {
        parts.push(meta.models.join(", "));
    }
    if !meta.reroutes.is_empty() {
        parts.push(format!("reroutes: {}", meta.reroutes.join("; ")));
    }
    (!parts.is_empty()).then(|| parts.join(". "))
}

fn coverage_counts(meta: &ReportMeta) -> (usize, usize) {
    (
        meta.coverage
            .iter()
            .filter(|s| s.status == "blocked")
            .count(),
        meta.coverage
            .iter()
            .filter(|s| s.status == "deferred")
            .count(),
    )
}
/// The sandbox line: the recorded run setting, plus the MXC versions and
/// containment that actually ran this run's proof records. Unreadable or
/// missing records are skipped; they are reported by proof validation.
pub fn sandbox_text(run: &std::path::Path, recorded: &str) -> String {
    let mut ran = std::collections::BTreeMap::<String, usize>::new();
    // Reservations can leave numbers without a record, so list the directory
    // for canonical `<n>.json` names instead of stopping at the first gap.
    let mut numbers: Vec<u32> = std::fs::read_dir(run.join("proofs"))
        .into_iter()
        .flatten()
        .take(100_000)
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| {
            let name = entry.file_name();
            let n: u32 = name.to_str()?.strip_suffix(".json")?.parse().ok()?;
            (crate::proof::reference(n) == format!("proofs/{}", name.to_str()?)).then_some(n)
        })
        .collect();
    numbers.sort_unstable();
    numbers.truncate(10_000);
    for n in numbers {
        if let Ok(record) = crate::proof::load(run, &crate::proof::reference(n)) {
            *ran.entry(format!(
                "MXC {} ({})",
                record.mxc_version, record.containment
            ))
            .or_default() += 1;
        }
    }
    if ran.is_empty() {
        return recorded.to_string();
    }
    let used = ran
        .iter()
        .map(|(executor, count)| format!("{executor} ran {count} proof record(s)"))
        .collect::<Vec<_>>()
        .join(", ");
    if recorded == crate::sandbox::REQUIRED_TEXT
        || recorded == "MXC required; runtime version not recorded"
    {
        used
    } else {
        format!("{recorded}; {used}")
    }
}

/// The gaps `omgs critic` reports for this run: the coverage reconciliation
/// plus every review limit, or the completion state when both are clean.
/// The report shows exactly this list so the two never disagree.
fn critic_gaps(file: &FindingsFile, meta: &ReportMeta) -> Option<Vec<String>> {
    let critic = meta.critic.as_ref()?;
    let mut gaps = critic.gaps.clone();
    for limit in &meta.review_limits {
        if !gaps.contains(limit) {
            gaps.push(limit.clone());
        }
    }
    if gaps.is_empty() {
        gaps.extend(review_state(file, meta));
    }
    Some(gaps)
}

const UNFINISHED_LIMIT: usize = 100;

// Keep the full count in critic_text, even when the ledger already shows a gap.
fn remaining_gaps(meta: &ReportMeta, gaps: Vec<String>, compact: bool) -> Vec<String> {
    let shown: std::collections::BTreeSet<_> = meta
        .coverage
        .iter()
        .filter(|u| matches!(u.status.as_str(), "blocked" | "deferred"))
        .take(if compact {
            UNFINISHED_LIMIT
        } else {
            usize::MAX
        })
        .filter(|u| u.status == "blocked")
        .filter(|u| {
            !compact
                || [u.coverage_label(), u.note.clone().unwrap_or_default()]
                    .iter()
                    .all(|s| crate::platform::bounded_label(s, 1024) == *s)
        })
        .filter_map(crate::ledger::Unit::blocked_reason)
        .collect();
    gaps.into_iter().filter(|g| !shown.contains(g)).collect()
}

impl ReportMeta {
    /// The sensor section prints each original gap in full. Reference it
    /// from coverage and critic rows only while the seeded note is intact.
    pub fn reference_scanner_gaps(&mut self, sensors: &crate::sensors::SensorsReport) {
        let originals: std::collections::BTreeSet<_> = sensors
            .gaps
            .iter()
            .filter(|g| crate::sensors::ledger_gap(g))
            .collect();
        let mut references = std::collections::BTreeMap::new();
        for unit in &mut self.coverage {
            if unit.status != "blocked"
                || !unit.id.starts_with("inventory:sensor-")
                || !unit
                    .note
                    .as_ref()
                    .is_some_and(|note| originals.contains(note))
            {
                continue;
            }
            if let Some(reason) = unit.blocked_reason() {
                unit.note = Some("See the original scanner gap in the sensor section".into());
                references.insert(reason, unit.blocked_reason().unwrap());
            }
        }
        for line in self
            .review_limits
            .iter_mut()
            .chain(self.critic.iter_mut().flat_map(|c| &mut c.gaps))
        {
            if let Some(reference) = references.get(line) {
                line.clone_from(reference);
            }
        }
    }

    pub(crate) fn has_strict_limits(&self) -> bool {
        self.critic
            .as_ref()
            .is_some_and(|c| c.strict_limit_count > 0)
    }

    pub fn complete_label(&self) -> &'static str {
        if self.disclosed_limits.is_empty() {
            "complete"
        } else {
            "complete with disclosed limits"
        }
    }
}

fn critic_text(file: &FindingsFile, meta: &ReportMeta) -> String {
    let (blocked, deferred) = coverage_counts(meta);
    let summary = match (meta.critic.as_ref(), critic_gaps(file, meta)) {
        (Some(c), Some(gaps)) => c.summary_for(gaps.len(), meta.disclosed_limits.len()),
        _ => "not run".into(),
    };
    format!("{summary}; blocked units: {blocked}; deferred units: {deferred}. Reconciliation does not establish complete coverage")
}

/// One line describing who ran the review and at what cost. Each unrecorded
/// value reads "not recorded" so a report never implies metadata it lacks.
fn run_meta_text(meta: &ReportMeta) -> String {
    let hunters = meta
        .hunters
        .map(|n| n.to_string())
        .unwrap_or_else(|| "not recorded".into());
    let verifier = meta
        .verifier
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("not recorded");
    let agent_calls = meta
        .agent_calls
        .map(|n| n.to_string())
        .unwrap_or_else(|| "not recorded".into());
    format!("hunters {hunters}, verifier {verifier}, agent calls {agent_calls}. Persona {}, report depth {}. Accounting: {}",
        if meta.persona.is_empty() { "unknown" } else { &meta.persona },
        if meta.report_depth.is_empty() { "full" } else { &meta.report_depth },
        crate::accounting::lines(&meta.accounting).join("; "))
}

fn confirmed(file: &FindingsFile) -> Vec<&crate::model::Finding> {
    file.findings
        .iter()
        .filter(|f| f.verdict == Verdict::Confirmed)
        .collect()
}

/// A recorded pipeline stage or child, in saved order. Times are UTC.
#[derive(Default, Clone)]
pub struct TimelineRow {
    pub historical: bool,
    pub label: String,
    pub state: String,
    pub started: String,
    pub ended: String,
    pub detail: String,
}

pub fn timeline(run: &std::path::Path) -> Result<Vec<TimelineRow>, String> {
    let Some(text) = crate::run_artifact::optional_text(
        run,
        std::path::Path::new(crate::status::FILE),
        crate::run_artifact::STATUS_BYTES,
    )?
    else {
        return Ok(Vec::new());
    };
    let doc = crate::shape::strict_json(&text)?;
    crate::status::check_document(doc.as_object().ok_or("pipeline status must be an object")?)?;
    timeline_document(&doc)
}

pub fn timeline_document(doc: &serde_json::Value) -> Result<Vec<TimelineRow>, String> {
    crate::status::check_document(doc.as_object().ok_or("pipeline status must be an object")?)?;
    fn row(v: &serde_json::Value, parent: &str, historical: bool) -> TimelineRow {
        let clock = |key: &str| {
            v.get(key)
                .and_then(|v| v.as_u64())
                .map(crate::runmeta::timestamp)
                .unwrap_or_else(|| "not recorded".into())
        };
        TimelineRow {
            historical,
            label: format!("{parent}{}", v["label"].as_str().unwrap_or_default()),
            state: v["status"].as_str().unwrap_or_default().into(),
            started: clock("started_ms"),
            ended: clock("ended_ms"),
            detail: v["detail"].as_str().unwrap_or_default().into(),
        }
    }
    fn collect(v: &serde_json::Value, parent: &str, historical: bool, rows: &mut Vec<TimelineRow>) {
        if let Some(history) = v["history"].as_array() {
            for old in history {
                collect(old, parent, true, rows);
            }
        }
        rows.push(row(v, parent, historical));
        if let Some(children) = v["children"].as_array() {
            for child in children {
                collect(
                    child,
                    &format!("{parent}{} / ", v["label"].as_str().unwrap_or_default()),
                    historical,
                    rows,
                );
            }
        }
    }
    let mut rows = Vec::new();
    if let Some(stages) = doc["stages"].as_array() {
        for v in stages {
            collect(v, "", false, &mut rows);
        }
    }
    Ok(rows)
}

/// Build the completion inputs from current run artifacts for every index consumer.
pub fn run_review_state(
    run: &std::path::Path,
    file: &FindingsFile,
) -> Result<Option<String>, String> {
    Ok(crate::review::View::with_findings(run, file)?.state)
}

pub fn review_state(file: &FindingsFile, meta: &ReportMeta) -> Option<String> {
    crate::review::completion_state(file, meta)
}

fn short(meta: &ReportMeta) -> bool {
    meta.persona == "builder"
}
fn md_cell(s: &str) -> String {
    markdown_inline(s)
}
fn proof_link(f: &Finding, meta: &ReportMeta) -> String {
    f.proof_ref
        .as_ref()
        .map(|p| markdown_link(p, &meta.artifact_base))
        .unwrap_or_else(|| "No executed proof record".into())
}
const GLOSSARY: &[(&str, &str)] = &[
    ("Confirmed", "Decided by executed proof at the test proven or sandbox exploited tier. Traced evidence alone is never confirmed."),
    ("Needs validation", "A named fact or question about intent is still open. Verify before fixing; this is not a confirmed vulnerability."),
    ("Rejected after verification", "Concrete counterevidence defeats the claimed result."),
    ("Proof: traced", "Input to sink trace read from source, not executed."),
    ("Proof: test proven", "A security invariant test failed on the real code path inside the sandbox."),
    ("Proof: sandbox exploited", "Shown against a locally built copy of the app on synthetic data, inside the sandbox."),
    ("Fingerprint", "Stable identity from attack class, entry point, sink and boundary."),
];

pub fn render_markdown(file: &FindingsFile, meta: &ReportMeta) -> String {
    let conf = confirmed(file);
    let pending = file
        .findings
        .iter()
        .filter(|f| f.verdict == Verdict::NeedsValidation)
        .count();
    let rejected = file
        .findings
        .iter()
        .filter(|f| f.verdict == Verdict::Rejected)
        .count();
    let fix = if let Some(state) = review_state(file, meta) {
        state
    } else if !meta.disclosed_limits.is_empty() {
        format!("Review complete with disclosed limits. {} confirmed finding(s). See HANDOFF.md before acting.", conf.len())
    } else if conf.is_empty() {
        "Completed review: no confirmed findings.".into()
    } else {
        format!(
            "Review {} and their fix briefs in HANDOFF.md. Obtain authorization before editing.",
            plural(conf.len(), "confirmed finding", "confirmed findings")
        )
    };
    let fix = markdown_inline(&fix);
    let mut out = format!("# What this asks of you\n\n{fix}\n\nVerify {} before fixing. {} were rejected after verification and need no action. Answer the intent questions below where recorded.\n\nRepository: {} at {}\nMode: {}\nSandbox: {}\n\nConfirmed findings: {}\nNeeds validation: {pending}\nRejected after verification: {rejected}\n\n", plural(pending, "pending record", "pending records"), plural(rejected, "lead", "leads"), markdown_inline(&meta.repo), markdown_inline(&meta.source_ref), markdown_inline(&meta.mode), markdown_inline(&meta.sandbox), conf.len());
    out.push_str(&crate::handoff::markdown_limits(&meta.disclosed_limits));
    if let Some(sensors) = &meta.sensors {
        out.push_str(&format!("Sensors: {}\n\n", markdown_inline(sensors)));
    }
    out.push_str(&format!(
        "Run: {}\n\nCoverage critic: {}\n\n",
        markdown_inline(&run_meta_text(meta)),
        markdown_inline(&critic_text(file, meta))
    ));
    if let Some(models) = models_text(meta) {
        out.push_str(&format!("Models: {}\n\n", markdown_inline(&models)));
    }
    out.push_str("## Index of records\n\n| Ref | Record | Outcome | Proof tier | Proof record |\n| --- | --- | --- | --- | --- |\n");
    let ids = anchors(file);
    let all = [
        records(file, &ids, Verdict::Confirmed, 'C'),
        records(file, &ids, Verdict::NeedsValidation, 'V'),
        records(file, &ids, Verdict::Rejected, 'R'),
    ];
    for r in all.iter().flatten() {
        out.push_str(&format!(
            "| {} | [{}](#{}) | {} | {} | {} |\n",
            r.reference,
            md_cell(&r.f.title),
            r.anchor,
            verdict_label(r.f.verdict).1,
            tier_label(r.f),
            proof_link(r.f, meta)
        ));
    }
    for (list, title) in all.iter().zip([
        "Confirmed findings",
        "Needs validation",
        "Rejected after verification",
    ]) {
        out.push_str(&format!("\n## {title}\n\n"));
        for r in list {
            let f = r.f;
            out.push_str(&format!("<a id=\"{}\"></a>\n\n### {}: {}\n\n{}\n\nVerdict: {}. Tier: {}. Severity: {}.\n\nFingerprint: {}\n\nProof record: {}\n\n", r.anchor, r.reference, markdown_inline(&f.title), location_line(f), verdict_label(f.verdict).1, tier_label(f), f.severity.map(|s| s.label()).unwrap_or("none"), markdown_inline(&f.fingerprint), proof_link(f, meta)));
            if let Some(shots) = f.proof_ref.as_ref().and_then(|p| meta.screenshots.get(p)) {
                out.push_str(&render_shots_markdown(shots, meta));
            }
            push_intent(&mut out, meta, f);
            if let Some(brief) = &f.fix_brief {
                out.push_str("#### Fix brief\n\n");
                out.push_str(&markdown_data("Fix brief", brief));
            }
            if !short(meta) {
                for (name, value) in [
                    ("Entry point", Some(f.entry_point.as_str())),
                    ("Sink", Some(f.sink.as_str())),
                    ("Boundary", Some(f.boundary.as_str())),
                    ("Class", Some(f.attack_class.as_str())),
                    ("Family", f.family.as_deref()),
                    ("Prerequisites", f.prerequisites.as_deref()),
                    ("Hunted by", f.hunted_by.as_deref()),
                    ("Verified by", f.verified_by.as_deref()),
                ] {
                    if let Some(value) = value {
                        out.push_str(&format!("{name}: {}\n\n", markdown_inline(value)));
                    }
                }
            }
            out.push_str("#### Evidence\n\n");
            out.push_str(&markdown_data("Evidence", &f.evidence));
            if !f.trace.is_empty() {
                out.push_str("#### Trace steps\n\n");
                for (i, t) in f.trace.iter().enumerate() {
                    out.push_str(&format!(
                        "{}. {}\n\n",
                        i + 1,
                        markdown_code(&place(&t.location))
                    ));
                    out.push_str(&markdown_data("Trace note", &t.note));
                }
                out.push('\n');
            }
        }
    }
    out.push_str("## Pipeline timeline\n\n");
    if meta.timeline.is_empty() {
        out.push_str("No pipeline timeline recorded.\n\n");
    } else {
        out.push_str("| Stage | State | Started (UTC) | Ended (UTC) | Detail |\n| --- | --- | --- | --- | --- |\n");
        for r in &meta.timeline {
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} |\n",
                md_cell(&r.label),
                md_cell(&r.state),
                md_cell(&r.started),
                md_cell(&r.ended),
                md_cell(&r.detail)
            ));
        }
        out.push('\n');
    }
    out.push_str("## Coverage\n\n");
    if short(meta) {
        const LIMIT: usize = UNFINISHED_LIMIT;
        let unfinished = meta
            .coverage
            .iter()
            .filter(|u| matches!(u.status.as_str(), "blocked" | "deferred"));
        let total = unfinished.clone().count();
        if total > 0 {
            out.push_str("### Unfinished work\n\n");
            for unit in unfinished.take(LIMIT) {
                let reason = unit.note.as_deref().unwrap_or("not stated");
                out.push_str(&format!(
                    "- {}, note: {}\n",
                    markdown_inline(&crate::platform::bounded_label(
                        &unit.coverage_label(),
                        1024
                    )),
                    markdown_inline(&crate::platform::bounded_label(reason, 1024))
                ));
            }
            if total > LIMIT {
                out.push_str(&format!("\nShowing {LIMIT} of {total} unfinished units. {} more in coverage-ledger.json.\n",total-LIMIT));
            }
            out.push('\n');
        }
        out.push_str("See findings.json and the full coverage ledger for details.\n\n");
    } else {
        for unit in &meta.coverage {
            out.push_str(&format!("- {}\n", markdown_inline(&unit.coverage_line())));
        }
        out.push('\n');
    }
    if let Some(gaps) = critic_gaps(file, meta)
        .map(|g| remaining_gaps(meta, g, short(meta)))
        .filter(|g| !g.is_empty())
    {
        out.push_str("### Coverage critic gaps\n\n");
        for gap in &gaps {
            out.push_str(&format!("- {}\n", markdown_inline(gap)));
        }
        out.push('\n');
    }
    out.push_str("## Glossary\n\n");
    for (term, definition) in GLOSSARY {
        out.push_str(&format!("- **{term}**: {definition}\n"));
    }
    out.push_str("\nFull evidence lives in findings.json. Anything not listed as examined in coverage was not examined.\n");
    crate::handoff::normalized(&out)
}

/// One labelled block of evidence prose, for example "Trace" or "Missing fact".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidencePart {
    /// Lead-in exactly as written before its colon, `None` for opening prose.
    pub label: Option<String>,
    pub body: String,
}

/// Lead-ins that open a new evidence block when they start a sentence.
const EVIDENCE_MARKERS: &[&str] = &[
    "Trace",
    "Sandbox evidence",
    "Runner disclosure",
    "Missing fact",
    "Safe manual validation plan",
    "Manual validation plan",
    "Manual plan",
    "Validation plan",
    "Proposed fix",
    "Evaluator adjudication",
    "Evaluator overturn",
    "Evaluator narrowing",
    "Evaluation note",
    "Scope note",
    "Tier note",
    "Partial counterevidence",
    "Counterevidence",
];

/// Lead-ins that open a new paragraph inside one evidence block.
const PARAGRAPH_MARKERS: &[&str] = &[
    "Invariant",
    "Narrowest change",
    "Acceptance check",
    "Observed output",
];

/// Longest lead-in promoted to a label, so ordinary prose is never split.
const MAX_LEAD_IN: usize = 140;

/// Paragraph length after which a sentence boundary starts a new paragraph.
const PARAGRAPH_TARGET: usize = 320;

/// Split evidence prose on its known lead-ins. Text without any lead-in comes
/// back as one unlabelled part, and no text is dropped or reordered.
pub fn split_evidence(text: &str) -> Vec<EvidencePart> {
    split_labeled(text, EVIDENCE_MARKERS)
}

fn split_labeled(text: &str, markers: &[&str]) -> Vec<EvidencePart> {
    // Each cut is (label start, colon index).
    let mut cuts: Vec<(usize, usize)> = Vec::new();
    for (p, ch) in text.char_indices() {
        if !ch.is_ascii_uppercase() || !is_sentence_start(text, p) {
            continue;
        }
        if cuts.last().is_some_and(|&(_, colon)| p <= colon) {
            continue;
        }
        if let Some(colon) = lead_in_end(text, p, markers) {
            cuts.push((p, colon));
        }
    }
    let mut parts = Vec::new();
    let head = text[..cuts.first().map_or(text.len(), |c| c.0)].trim();
    if !head.is_empty() {
        parts.push(EvidencePart {
            label: None,
            body: head.to_string(),
        });
    }
    for (i, &(start, colon)) in cuts.iter().enumerate() {
        let end = cuts.get(i + 1).map_or(text.len(), |c| c.0);
        parts.push(EvidencePart {
            label: Some(text[start..colon].trim().to_string()),
            body: text[colon + 1..end].trim().to_string(),
        });
    }
    parts
}

/// True at the start of the text or after sentence punctuation and whitespace,
/// allowing closing brackets or quotes after the punctuation.
fn is_sentence_start(text: &str, p: usize) -> bool {
    let before = &text[..p];
    let prior = before.trim_end();
    prior.is_empty()
        || (before.ends_with(char::is_whitespace)
            && prior
                .trim_end_matches([')', ']', '"', '\'', '`'])
                .ends_with(['.', '?', '!']))
}

/// Index of the colon closing a lead-in that starts at `start`, if any.
fn lead_in_end(text: &str, start: usize, markers: &[&str]) -> Option<usize> {
    let rest = &text[start..];
    let opens = markers.iter().any(|m| {
        rest.strip_prefix(m)
            .is_some_and(|after| after.starts_with([':', ' ', '(']))
    });
    if !opens {
        return None;
    }
    let mut depth = 0usize;
    for (i, ch) in rest.char_indices() {
        if i > MAX_LEAD_IN {
            return None;
        }
        let ends_word = rest[i + ch.len_utf8()..]
            .chars()
            .next()
            .is_none_or(char::is_whitespace);
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            '.' if ends_word => return None,
            ':' if depth == 0 && ends_word => return Some(start + i),
            _ => {}
        }
    }
    None
}

/// Break long prose into paragraphs at sentence boundaries.
fn sentence_chunks(text: &str) -> Vec<&str> {
    let mut chunks = Vec::new();
    let mut start = 0;
    for (i, _) in text.match_indices(". ") {
        let next_upper = text[i + 2..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_uppercase());
        if next_upper && i + 1 - start >= PARAGRAPH_TARGET {
            chunks.push(text[start..=i].trim());
            start = i + 2;
        }
    }
    let tail = text[start..].trim();
    if !tail.is_empty() {
        chunks.push(tail);
    }
    chunks
}

/// Escaped paragraphs for one block of prose, with inline lead-ins in bold.
fn render_prose(text: &str) -> String {
    let mut out = String::new();
    for part in split_labeled(text, PARAGRAPH_MARKERS) {
        let lead = part
            .label
            .as_deref()
            .map(|l| format!("<strong>{}:</strong> ", html_escape(l)))
            .unwrap_or_default();
        let chunks = sentence_chunks(&part.body);
        if chunks.is_empty() && !lead.is_empty() {
            out.push_str(&format!("<p>{}</p>", lead.trim_end()));
        }
        for (i, chunk) in chunks.into_iter().enumerate() {
            let lead = if i == 0 { lead.as_str() } else { "" };
            out.push_str(&format!("<p>{lead}{}</p>", html_escape(chunk)));
        }
    }
    out
}

fn evidence_kind(label: &str) -> &'static str {
    let l = label.to_lowercase();
    if l.starts_with("trace") {
        "trace"
    } else if l.starts_with("missing fact") {
        "missing"
    } else if l.starts_with("proposed fix") {
        "fix"
    } else if l.starts_with("evaluator") || l.starts_with("evaluation") {
        "review"
    } else if l.ends_with("plan") {
        "plan"
    } else if l.starts_with("sandbox evidence")
        || l.starts_with("runner disclosure")
        || l.contains("counterevidence")
    {
        "proof"
    } else {
        "note"
    }
}

fn render_evidence_parts(parts: &[&EvidencePart]) -> String {
    let mut out = String::new();
    for part in parts {
        match &part.label {
            None => out.push_str(&format!(
                "<div class=\"ev ev-plain\">{}</div>",
                render_prose(&part.body)
            )),
            Some(label) => out.push_str(&format!(
                "<div class=\"ev ev-{}\"><h5>{}</h5>{}</div>",
                evidence_kind(label),
                html_escape(label),
                render_prose(&part.body)
            )),
        }
    }
    out
}

/// A finding with its stable anchor and its short reference such as "V3".
struct Record<'a> {
    f: &'a Finding,
    anchor: String,
    reference: String,
}

/// Anchors derived from fingerprints, so links survive reruns unchanged.
fn anchors(file: &FindingsFile) -> Vec<String> {
    let mut seen = std::collections::BTreeSet::new();
    file.findings
        .iter()
        .enumerate()
        .map(|(i, f)| {
            let clean: String = f
                .fingerprint
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                .collect::<String>()
                .to_ascii_lowercase();
            let base = if clean.is_empty() {
                format!("f-record-{}", i + 1)
            } else {
                format!("f-{clean}")
            };
            let mut id = base.clone();
            let mut n = i + 1;
            // Each record also owns "{id}-t" for its heading, so reserve both.
            while seen.contains(&id) || seen.contains(&format!("{id}-t")) {
                id = format!("{base}-{n}");
                n += 1;
            }
            seen.insert(format!("{id}-t"));
            seen.insert(id.clone());
            id
        })
        .collect()
}

fn records<'a>(
    file: &'a FindingsFile,
    ids: &[String],
    verdict: Verdict,
    prefix: char,
) -> Vec<Record<'a>> {
    file.findings
        .iter()
        .zip(ids)
        .filter(|(f, _)| f.verdict == verdict)
        .enumerate()
        .map(|(n, (f, id))| Record {
            f,
            anchor: id.clone(),
            reference: format!("{prefix}{}", n + 1),
        })
        .collect()
}

fn nonblank(value: &Option<String>) -> Option<&str> {
    value.as_deref().map(str::trim).filter(|v| !v.is_empty())
}

fn place(l: &Location) -> String {
    format!(
        "{}{}",
        crate::handoff::path_text(&l.path),
        l.line.map(|n| format!(":{n}")).unwrap_or_default()
    )
}

fn location(f: &Finding) -> String {
    place(&f.location)
}

/// Markdown location line: the primary location, then any further copies.
fn location_line(f: &Finding) -> String {
    if f.locations.is_empty() {
        format!("Location: {}", markdown_code(&location(f)))
    } else {
        let all: Vec<String> = std::iter::once(&f.location)
            .chain(&f.locations)
            .map(|l| markdown_code(&place(l)))
            .collect();
        format!("Locations: {}", all.join(", "))
    }
}

fn verdict_label(verdict: Verdict) -> (&'static str, &'static str) {
    match verdict {
        Verdict::Confirmed => ("confirmed", "Confirmed"),
        Verdict::NeedsValidation => ("pending", "Needs validation"),
        Verdict::Rejected => ("rejected", "Rejected after verification"),
    }
}

/// Summary tile; an empty bucket drops its accent so zero never reads as an alarm.
fn count_tile(kind: &str, n: usize, label: &str, detail: &str) -> String {
    let zero = if n == 0 { " zero" } else { "" };
    format!("<li class=\"count k-{kind}{zero}\"><span class=\"n\">{n}</span><span class=\"l\">{label}</span><span class=\"d\">{detail}</span></li>")
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn render_tags(f: &Finding) -> String {
    let (class, text) = verdict_label(f.verdict);
    let mut out = format!(
        "<ul class=\"tags\" aria-label=\"Classification\"><li class=\"tag tag-{class}\">{text}</li><li class=\"tag\">Proof: {}</li>",
        html_escape(&tier_label(f))
    );
    if let Some(sev) = f.severity {
        out.push_str(&format!(
            "<li class=\"tag tag-sev\">Severity: {}</li>",
            html_escape(sev.label())
        ));
    }
    out.push_str("</ul>");
    out
}

fn render_facts(f: &Finding) -> String {
    let mut rows: Vec<(&str, String)> = Vec::new();
    for (name, value) in [
        ("Entry point", &f.entry_point),
        ("Sink", &f.sink),
        ("Boundary", &f.boundary),
    ] {
        if !value.trim().is_empty() {
            rows.push((name, html_escape(value)));
        }
    }
    if !f.attack_class.trim().is_empty() {
        rows.push((
            "Class",
            format!("<code>{}</code>", html_escape(&f.attack_class)),
        ));
    }
    if !f.locations.is_empty() {
        let also: Vec<String> = f
            .locations
            .iter()
            .map(|l| format!("<code>{}</code>", html_escape(&place(l))))
            .collect();
        rows.push(("Also at", also.join(" ")));
    }
    for (name, value) in [
        ("Family", &f.family),
        ("Prerequisites", &f.prerequisites),
        ("Hunted by", &f.hunted_by),
        ("Verified by", &f.verified_by),
    ] {
        if let Some(v) = nonblank(value) {
            rows.push((name, html_escape(v)));
        }
    }
    if rows.is_empty() {
        return String::new();
    }
    let mut out = String::from("<dl class=\"facts\">");
    for (name, value) in rows {
        out.push_str(&format!("<div><dt>{name}</dt><dd>{value}</dd></div>"));
    }
    out.push_str("</dl>");
    out
}

fn render_finding(r: &Record, meta: &ReportMeta) -> String {
    let f = r.f;
    let parts = split_evidence(&f.evidence);
    // An open record leads with what is missing, ahead of the supporting trace.
    let (missing, rest): (Vec<&EvidencePart>, Vec<&EvidencePart>) = parts.iter().partition(|p| {
        f.verdict == Verdict::NeedsValidation
            && p.label
                .as_deref()
                .is_some_and(|l| l.starts_with("Missing fact"))
    });
    let mut callouts = String::new();
    if let Some(q) = question_of(f) {
        let answers: String = answers_for(meta, f)
            .iter()
            .map(|a| {
                format!(
                    "<p class=\"answer\">Recorded answer: {}</p>",
                    html_escape(a)
                )
            })
            .collect();
        callouts.push_str(&format!(
            "<div class=\"callout c-intent\"><h4>Question for you</h4><p>{}</p>{answers}</div>",
            html_escape(&q)
        ));
    }
    for part in &missing {
        callouts.push_str(&format!(
            "<div class=\"callout c-missing\"><h4>{}</h4>{}</div>",
            html_escape(part.label.as_deref().unwrap_or("Missing fact")),
            render_prose(&part.body)
        ));
    }
    if let Some(brief) = nonblank(&f.fix_brief) {
        callouts.push_str(&format!(
            "<div class=\"callout c-fix\"><h4>Fix brief</h4>{}</div>",
            render_prose(brief)
        ));
    }
    let caption = if f.verdict == Verdict::Rejected {
        "Why it was ruled out"
    } else {
        "Evidence"
    };
    let evidence = if !rest.is_empty() {
        format!(
            "<div class=\"evidence\"><h4>{caption}</h4>{}</div>",
            render_evidence_parts(&rest)
        )
    } else if missing.is_empty() {
        format!("<div class=\"evidence\"><h4>{caption}</h4><p class=\"note\">No evidence text was recorded for this record.</p></div>")
    } else {
        String::new()
    };
    let mut evidence = evidence;
    if !f.trace.is_empty() {
        evidence.push_str("<h4>Trace steps</h4><ol>");
        for t in &f.trace {
            evidence.push_str(&format!(
                "<li><code>{}</code>: {}</li>",
                html_escape(&place(&t.location)),
                html_escape(&t.note)
            ));
        }
        evidence.push_str("</ol>");
    }
    if let Some(p) = &f.proof_ref {
        evidence.push_str(&format!(
            "<p>Proof record: <a href=\"{}\">{}</a></p>",
            html_escape(&format!("{}{p}", meta.artifact_base)),
            html_escape(p)
        ));
        if let Some(shots) = meta.screenshots.get(p) {
            evidence.push_str(&render_shots_html(shots));
        }
    }
    let fingerprint = if f.fingerprint.trim().is_empty() {
        "not recorded".to_string()
    } else {
        format!("<code>{}</code>", html_escape(&f.fingerprint))
    };
    let (class, _) = verdict_label(f.verdict);
    format!(
        "<article class=\"finding v-{class}\" id=\"{id}\" aria-labelledby=\"{id}-t\"><header class=\"fhead\"><p class=\"ref\">{reference}</p><h3 id=\"{id}-t\">{title}</h3><p class=\"floc\"><code>{loc}</code></p>{tags}</header>{callouts}{facts}{evidence}<p class=\"fp\">Fingerprint {fingerprint}</p></article>",
        id = html_escape(&r.anchor),
        reference = html_escape(&r.reference),
        title = html_escape(&f.title),
        loc = std::iter::once(&f.location).chain(&f.locations).map(|l| html_escape(&place(l))).collect::<Vec<_>>().join("</code>, <code>"),
        tags = render_tags(f),
        facts = if short(meta) { String::new() } else { render_facts(f) },
    )
}

fn render_section(id: &str, title: &str, intro: &str, body: &str) -> String {
    let intro = if intro.is_empty() {
        String::new()
    } else {
        format!("<p class=\"intro\">{}</p>", html_escape(intro))
    };
    format!("<section class=\"sec sec-{id}\" id=\"{id}\" aria-labelledby=\"{id}-h\"><h2 id=\"{id}-h\">{title}</h2>{intro}{body}</section>")
}

fn render_cards(list: &[Record], empty: &str, meta: &ReportMeta) -> String {
    if list.is_empty() {
        return format!("<p class=\"empty\">{empty}</p>");
    }
    list.iter().map(|r| render_finding(r, meta)).collect()
}

/// Records that ask the same library question form one group, so one answer
/// resolves them together; a free-text question is its own group.
fn intent_groups<'a>(records: &[&'a Record<'a>]) -> Vec<Vec<&'a Record<'a>>> {
    let mut groups: Vec<Vec<&Record>> = Vec::new();
    for r in records {
        let shared = r.f.intent_id.as_deref().and_then(|id| {
            groups
                .iter()
                .position(|g| g[0].f.intent_id.as_deref() == Some(id))
        });
        match shared {
            Some(i) => groups[i].push(r),
            None => groups.push(vec![r]),
        }
    }
    groups
}

pub fn render_html(file: &FindingsFile, meta: &ReportMeta) -> String {
    let ids = anchors(file);
    let conf = records(file, &ids, Verdict::Confirmed, 'C');
    let pending = records(file, &ids, Verdict::NeedsValidation, 'V');
    let rejected = records(file, &ids, Verdict::Rejected, 'R');
    let intent: Vec<&Record> = conf
        .iter()
        .chain(&pending)
        .chain(&rejected)
        .filter(|r| question_of(r.f).is_some())
        .collect();
    let groups = intent_groups(&intent);
    let pending_open = pending
        .iter()
        .filter(|r| question_of(r.f).is_none())
        .count();
    let mut families = std::collections::BTreeSet::new();
    for f in &file.findings {
        families.insert(f.family.clone().unwrap_or_else(|| f.attack_class.clone()));
    }
    let sensors_text = meta.sensors.as_deref().unwrap_or("not recorded");

    let masthead = format!(
        "<header class=\"masthead\"><div class=\"wrap\"><p class=\"eyebrow\">OMGS security review</p><h1>Security review of {repo}</h1><dl class=\"meta\"><div><dt>Commit</dt><dd><code>{source_ref}</code></dd></div><div><dt>Mode</dt><dd>{mode}</dd></div><div><dt>Sandbox</dt><dd>{sandbox}</dd></div><div><dt>Sensors</dt><dd>{sensors}</dd></div><div><dt>Run</dt><dd>{run}</dd></div>{models}</dl></div></header>",
        repo = html_escape(&meta.repo),
        source_ref = html_escape(&meta.source_ref),
        mode = html_escape(&meta.mode),
        sandbox = html_escape(&meta.sandbox),
        sensors = html_escape(sensors_text),
        run = html_escape(&run_meta_text(meta)),
        models = models_text(meta)
            .map(|m| format!("<div><dt>Models</dt><dd>{}</dd></div>", html_escape(&m)))
            .unwrap_or_default(),
    );

    let nav = format!(
        "<nav class=\"toc\" aria-label=\"Report sections\"><ol><li><a href=\"#summary\">Summary</a></li><li><a href=\"#index\">Index</a></li><li><a href=\"#confirmed\">Confirmed <span class=\"c\">{}</span></a></li><li><a href=\"#intent\">Needs your intent <span class=\"c\">{}</span></a></li><li><a href=\"#pending\">Needs validation <span class=\"c\">{}</span></a></li><li><a href=\"#rejected\">Rejected <span class=\"c\">{}</span></a></li><li><a href=\"#coverage\">Coverage</a></li><li><a href=\"#reading\">Reading this report</a></li></ol></nav>",
        conf.len(),
        groups.len(),
        pending.len(),
        rejected.len(),
    );

    let fix_line = if let Some(state) = review_state(file, meta) {
        state
    } else if !meta.disclosed_limits.is_empty() {
        format!("Review complete with disclosed limits. {} confirmed finding(s). See HANDOFF.md before acting.", conf.len())
    } else if conf.is_empty() {
        "Completed review: no confirmed findings.".to_string()
    } else {
        format!(
            "{}, each with the evidence that decided it.",
            plural(conf.len(), "confirmed finding", "confirmed findings")
        )
    };
    let fix_line = html_escape(&fix_line);
    let mut limits = String::new();
    if !meta.disclosed_limits.is_empty() {
        limits.push_str("<div class=\"callout c-missing\"><h3>Disclosed limits</h3><ul>");
        for limit in &meta.disclosed_limits {
            limits.push_str(&format!("<li>{}</li>", html_escape(limit)));
        }
        limits.push_str("</ul></div>");
    }
    let decide_line = if groups.is_empty() {
        "No open questions about intended behavior.".to_string()
    } else {
        format!(
            "{} about intended behavior, listed under Needs your intent.",
            plural(groups.len(), "question", "questions")
        )
    };
    let validate_line = if pending_open == 0 {
        "No other open records.".to_string()
    } else {
        format!(
            "{} a validation step before {} can be confirmed or ruled out.",
            plural(pending_open, "record needs", "records need"),
            if pending_open == 1 { "it" } else { "they" }
        )
    };
    let cleared_line = if rejected.is_empty() {
        "No leads were ruled out in this run.".to_string()
    } else {
        format!(
            "{} ruled out after verification, with the counterevidence recorded.",
            plural(rejected.len(), "lead was", "leads were")
        )
    };
    let summary = render_section(
        "summary",
        "What this asks of you",
        "",
        &format!(
            "<p class=\"lede\">Outcome of {}: {} confirmed, {} needs validation, {} rejected after verification.</p>{limits}<ul class=\"counts\">{}{}{}</ul><div class=\"asks\"><h3>What this asks of you</h3><ul><li><strong>Fix</strong> {fix_line}</li><li><strong>Decide</strong> {decide_line}</li><li><strong>Validate</strong> {validate_line}</li><li><strong>No action</strong> {cleared_line}</li></ul></div><p class=\"note\">{} across {}. Severity appears only on confirmed findings.</p>",
            plural(file.findings.len(), "record", "records"),
            conf.len(),
            pending.len(),
            rejected.len(),
            count_tile("confirmed", conf.len(), "Confirmed", "Decided by executed proof"),
            count_tile("pending", pending.len(), "Needs validation", "Open, a fact is still missing"),
            count_tile("rejected", rejected.len(), "Rejected after verification", "Ruled out with counterevidence"),
            plural(file.findings.len(), "record", "records"),
            plural(families.len(), "finding family", "finding families"),
        ),
    );

    let mut rows = String::new();
    for r in conf.iter().chain(&pending).chain(&rejected) {
        let (class, text) = verdict_label(r.f.verdict);
        let outcome = match r.f.severity {
            Some(sev) => format!("{text}, {}", html_escape(sev.label())),
            None => text.to_string(),
        };
        let more = if r.f.locations.is_empty() {
            String::new()
        } else {
            format!(
                "<span class=\"more\">and {}</span>",
                plural(r.f.locations.len(), "more location", "more locations")
            )
        };
        let question = if question_of(r.f).is_some() {
            "<span class=\"q\">Has a question</span>"
        } else {
            ""
        };
        rows.push_str(&format!(
            "<tr class=\"v-{class}\"><td>{reference}</td><td><a href=\"#{id}\">{title}</a><code class=\"loc\">{loc}</code>{more}</td><td class=\"out\">{outcome}{question}</td><td class=\"out\">{tier}</td></tr>",
            reference = html_escape(&r.reference),
            id = html_escape(&r.anchor),
            title = html_escape(&r.f.title),
            loc = html_escape(&location(r.f)),
            tier = html_escape(&tier_label(r.f)),
        ));
    }
    let index_body = if rows.is_empty() {
        "<p class=\"empty\">findings.json holds no records.</p>".to_string()
    } else {
        format!("<table class=\"index\"><thead><tr><th scope=\"col\">Ref</th><th scope=\"col\">Record</th><th scope=\"col\">Outcome</th><th scope=\"col\">Proof</th></tr></thead><tbody>{rows}</tbody></table>")
    };
    let index = render_section("index", "Index of records", "", &index_body);

    let confirmed_html = render_section(
        "confirmed",
        "Confirmed findings",
        if conf.is_empty() {
            ""
        } else {
            "Each finding here was decided by executed proof and needs a fix."
        },
        &render_cards(
            &conf,
            "No finding was confirmed in this run. Confirmation requires executed proof, so open records stay under Needs validation until their missing fact is established.",
            meta,
        ),
    );

    let intent_body = if groups.is_empty() {
        "<p class=\"empty\">No open questions about intended behavior.</p>".to_string()
    } else {
        let mut items = String::from("<ol class=\"intents\">");
        for (n, group) in groups.iter().enumerate() {
            let first = group[0];
            let refs: Vec<String> = group
                .iter()
                .map(|r| {
                    format!(
                        "<a href=\"#{}\">{}</a>",
                        html_escape(&r.anchor),
                        html_escape(&r.reference)
                    )
                })
                .collect();
            let abouts: String = group
                .iter()
                .map(|r| {
                    format!(
                        "<p class=\"about\"><a href=\"#{id}\">{title}</a> <code>{loc}</code></p>",
                        id = html_escape(&r.anchor),
                        title = html_escape(&r.f.title),
                        loc = html_escape(&location(r.f)),
                    )
                })
                .collect();
            let mut answers: Vec<String> = Vec::new();
            for r in group {
                for a in answers_for(meta, r.f) {
                    if !answers.contains(&a) {
                        answers.push(a);
                    }
                }
            }
            let answers: String = answers
                .iter()
                .map(|a| {
                    format!(
                        "<p class=\"answer\">Recorded answer: {}</p>",
                        html_escape(a)
                    )
                })
                .collect();
            items.push_str(&format!(
                "<li class=\"intent-item\" id=\"q-{id}\"><p class=\"ref\">Q{n}, about {refs}</p><p class=\"question\">{question}</p>{answers}{abouts}</li>",
                n = n + 1,
                id = html_escape(&first.anchor),
                refs = refs.join(", "),
                question = html_escape(&question_of(first.f).unwrap_or_default()),
            ));
        }
        items.push_str("</ol>");
        items
    };
    let intent_html = render_section(
        "intent",
        "Needs your intent",
        if groups.is_empty() {
            ""
        } else {
            "These records turn on how the project is meant to behave. Each question links to its records; one answer resolves every record that asks it."
        },
        &intent_body,
    );

    let pending_html = render_section(
        "pending",
        "Needs validation",
        if pending.is_empty() {
            ""
        } else {
            "These records are plausible from the source but not decided. Each one states what is still missing. None of them is a confirmed vulnerability."
        },
        &render_cards(&pending, "No records need validation.", meta),
    );

    let rejected_html = render_section(
        "rejected",
        "Rejected after verification",
        if rejected.is_empty() {
            ""
        } else {
            "These leads were investigated and ruled out. The counterevidence is kept here so the same question does not need to be reopened."
        },
        &render_cards(&rejected, "No candidates were rejected in this run.", meta),
    );

    let mut unfinished = String::new();
    let mut details = String::new();
    for unit in &meta.coverage {
        let list = if short(meta) && matches!(unit.status.as_str(), "blocked" | "deferred") {
            &mut unfinished
        } else {
            &mut details
        };
        list.push_str(&format!("<li>{}</li>", html_escape(&unit.coverage_line())));
    }
    let mut coverage_body = String::new();
    if meta.coverage.is_empty() {
        coverage_body
            .push_str(r#"<p class="empty">No coverage ledger was supplied for this report.</p>"#);
    }
    if !unfinished.is_empty() {
        coverage_body.push_str(&format!(
            r#"<h3>Unfinished work</h3><ul class="coverage">{unfinished}</ul>"#
        ));
    }
    if !details.is_empty() {
        let list = format!(r#"<ul class="coverage">{details}</ul>"#);
        if short(meta) {
            coverage_body.push_str(&format!(
                "<details><summary>Coverage details</summary>{list}</details>"
            ));
        } else {
            coverage_body.push_str(&list);
        }
    }
    let critic_body = match critic_gaps(file, meta) {
        None => format!("<p class=\"note\">Coverage critic: {}.</p>", html_escape(&critic_text(file, meta))),
        Some(gaps) if gaps.is_empty() => format!(
            "<p class=\"note\">Coverage critic: {}. Every candidate was verified by someone other than its hunter, and every unit was examined or closed with a reason.</p>",
            html_escape(&critic_text(file, meta))
        ),
        Some(gaps) => {
            let mut items = format!(
                r#"<div class="callout c-missing"><h4>Coverage critic: {}</h4>"#,
                html_escape(&critic_text(file, meta))
            );
            let remaining = remaining_gaps(meta, gaps, false);
            if remaining.is_empty() {
                items.push_str("<p>All gaps are listed with the blocked units above.</p>");
            } else {
                items.push_str(r#"<ul class="gaps">"#);
                for gap in remaining {
                    items.push_str(&format!("<li>{}</li>", html_escape(&gap)));
                }
                items.push_str("</ul>");
            }
            items.push_str("</div>");
            items
        }
    };
    let coverage_html = render_section(
        "coverage",
        "Coverage",
        "Anything not listed here was not examined.",
        &format!("{coverage_body}{critic_body}"),
    );

    let glossary: String = GLOSSARY
        .iter()
        .map(|(term, definition)| {
            format!(
                "<div><dt>{}</dt><dd>{}</dd></div>",
                html_escape(term),
                html_escape(definition)
            )
        })
        .collect();
    let reading_html = render_section(
        "reading",
        "Glossary",
        "",
        &format!("<dl class=\"reading\">{glossary}</dl>"),
    );
    let mut timeline_body = String::new();
    if meta.timeline.is_empty() {
        timeline_body.push_str("<p>No pipeline timeline recorded.</p>");
    } else {
        timeline_body.push_str("<table class=\"index\"><thead><tr><th>Stage</th><th>State</th><th>Started (UTC)</th><th>Ended (UTC)</th><th>Detail</th></tr></thead><tbody>");
        for r in &meta.timeline {
            timeline_body.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                html_escape(&r.label),
                html_escape(&r.state),
                html_escape(&r.started),
                html_escape(&r.ended),
                html_escape(&r.detail)
            ));
        }
        timeline_body.push_str("</tbody></table>");
    }
    let timeline_html = render_section("timeline", "Pipeline timeline", "", &timeline_body);

    let footer = format!(
        "<footer class=\"colophon\"><div class=\"wrap\"><p>Generated by omgs {version} from findings.json. The same input renders the same report. Full evidence lives in findings.json and REPORT.md.</p><p>Mode: {mode}. Sandbox: {sandbox}. Sensors: {sensors}. Run: {run}.</p><p>No OMGS cloud. No telemetry. This page loads no external resources and runs no scripts.</p></div></footer>",
        version = html_escape(env!("CARGO_PKG_VERSION")),
        mode = html_escape(&meta.mode),
        sandbox = html_escape(&meta.sandbox),
        sensors = html_escape(sensors_text),
        run = html_escape(&run_meta_text(meta)),
    );

    format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><meta name=\"color-scheme\" content=\"light dark\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'\"><title>OMGS security review: {repo}</title><style>{CSS}</style></head><body><a class=\"skip\" href=\"#main\">Skip to report</a>{masthead}{nav}<main id=\"main\"><div class=\"wrap\">{summary}{index}{confirmed_html}{intent_html}{pending_html}{rejected_html}{timeline_html}{coverage_html}{reading_html}</div></main>{footer}</body></html>\n",
        repo = html_escape(&meta.repo),
    )
}

const CSS: &str = r#"
:root{color-scheme:light dark;--bg:#f6f6f4;--surface:#fff;--sunk:#efefec;--text:#18181b;--muted:#4f4f57;--faint:#66666e;--line:#deded9;--link:#1d4ed8;--red:#b42318;--red-bg:#fdf0ee;--amber:#8a5300;--amber-bg:#fcf4e4;--blue:#1d4ed8;--green:#166534;--green-bg:#ebf6ee;--violet:#5b3cc4;--violet-bg:#f2effc;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
@media (prefers-color-scheme:dark){:root{--bg:#111113;--surface:#18181b;--sunk:#222226;--text:#ececef;--muted:#b4b4bc;--faint:#9a9aa3;--line:#2e2e34;--link:#9ab8ff;--red:#ff9b93;--red-bg:#2b1715;--amber:#f0c36a;--amber-bg:#2a2112;--blue:#9ab8ff;--green:#86d9a0;--green-bg:#12281b;--violet:#c0b0ff;--violet-bg:#211a3d}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;-webkit-text-size-adjust:100%}
.wrap{max-width:900px;margin:0 auto;padding:0 24px}
a{color:var(--link)}
code{font-family:var(--mono);font-size:.88em;overflow-wrap:anywhere}
.skip{position:absolute;left:-9999px}
.skip:focus{left:16px;top:12px;z-index:10;background:var(--surface);color:var(--text);padding:6px 10px;border:1px solid var(--line)}
.masthead{background:var(--surface);border-bottom:1px solid var(--line);padding:32px 0 24px}
.eyebrow{margin:0 0 6px;font-size:12px;font-weight:600;letter-spacing:.08em;text-transform:uppercase;color:var(--faint)}
h1{margin:0 0 18px;font-size:26px;line-height:1.25;font-weight:650;overflow-wrap:anywhere}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px 28px;margin:0}
.meta div{min-width:0}
.meta dt,.facts dt,.index th{font-size:11.5px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;color:var(--faint)}
.meta dd{margin:2px 0 0;overflow-wrap:anywhere}
.toc{position:sticky;top:0;z-index:5;background:var(--bg);border-bottom:1px solid var(--line)}
.toc ol{list-style:none;display:flex;flex-wrap:wrap;gap:4px 18px;max-width:900px;margin:0 auto;padding:10px 24px;font-size:13.5px}
.toc a{color:var(--muted);text-decoration:none}
.toc a:hover,.toc a:focus{color:var(--text);text-decoration:underline}
.toc .c{display:inline-block;min-width:1.7em;margin-left:3px;padding:0 6px;border-radius:9px;background:var(--sunk);color:var(--text);font-size:12px;text-align:center;font-variant-numeric:tabular-nums}
main{padding:4px 0 40px}
.sec{margin-top:40px;scroll-margin-top:56px}
h2{margin:0 0 6px;font-size:19px;font-weight:650}
.intro{margin:0 0 16px;max-width:70ch;color:var(--muted)}
.lede{margin:0 0 16px;font-size:16px}
.note{margin:12px 0 0;font-size:13.5px;color:var(--muted)}
figure.shot{margin:12px 0 0}
figure.shot img{display:block;max-width:100%;height:auto;border:1px solid var(--line)}
figure.shot figcaption{font-size:13.5px;color:var(--muted)}
.counts{list-style:none;display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:0 0 16px;padding:0}
.count{background:var(--surface);border:1px solid var(--line);border-top:4px solid var(--line);border-radius:8px;padding:14px 16px}
.count .n{display:block;font-size:30px;font-weight:650;line-height:1.1;font-variant-numeric:tabular-nums}
.count .l{display:block;margin-top:4px;font-weight:600}
.count .d{display:block;margin-top:2px;font-size:13px;color:var(--muted)}
.k-confirmed{border-top-color:var(--red)}
.k-pending{border-top-color:var(--amber)}
.k-rejected{border-top-color:var(--green)}
.count.zero{border-top-color:var(--line)}
.asks{background:var(--surface);border:1px solid var(--line);border-radius:8px;padding:14px 18px}
.asks h3{margin:0 0 6px;font-size:15px}
.asks ul{list-style:none;margin:0;padding:0}
.asks li{display:flex;gap:12px;padding:6px 0;border-top:1px solid var(--line)}
.asks li:first-child{border-top:0}
.asks strong{flex:0 0 6em}
table.index{width:100%;border-collapse:collapse;background:var(--surface);border:1px solid var(--line);font-size:14px}
.index th{text-align:left;padding:9px 12px;border-bottom:1px solid var(--line)}
.index td{padding:9px 12px;border-top:1px solid var(--line);vertical-align:top}
.index td:first-child{font-weight:600;white-space:nowrap;font-variant-numeric:tabular-nums;border-left:4px solid var(--line)}
.dependency-report{max-width:1150px;overflow-x:auto}
.dependencies{overflow-wrap:anywhere;min-width:760px}
.dependencies th{overflow-wrap:normal}
.dependencies td:nth-child(3),.dependencies td:nth-child(4){min-width:90px;font-variant-numeric:tabular-nums}
.dependencies td:first-child{white-space:normal}
.dependencies td:last-child{width:45%}
.dependencies div+div{margin-top:10px;padding-top:10px;border-top:1px solid var(--line)}
.index tr.v-confirmed td:first-child{border-left-color:var(--red)}
.index tr.v-pending td:first-child{border-left-color:var(--amber)}
.index tr.v-rejected td:first-child{border-left-color:var(--green)}
.index .loc{display:block;margin-top:2px;font-size:12px;color:var(--faint)}
.index .out{white-space:nowrap;color:var(--muted)}
.index .more{display:block;font-size:12px;color:var(--faint)}
.index .q{display:block;font-size:12.5px;color:var(--violet)}
.finding{background:var(--surface);border:1px solid var(--line);border-left:4px solid var(--line);border-radius:8px;padding:18px 20px;margin:0 0 16px;scroll-margin-top:56px}
.finding.v-confirmed{border-left-color:var(--red)}
.finding.v-pending{border-left-color:var(--amber)}
.finding.v-rejected{border-left-color:var(--green)}
.ref{margin:0;font-size:12px;font-weight:600;letter-spacing:.06em;color:var(--faint);font-variant-numeric:tabular-nums}
.fhead h3{margin:2px 0 4px;font-size:17px;line-height:1.35;font-weight:650}
.floc{margin:0 0 10px;font-size:13px;color:var(--muted)}
.tags{list-style:none;display:flex;flex-wrap:wrap;gap:6px;margin:0;padding:0}
.tag{padding:2px 9px;border:1px solid var(--line);border-radius:999px;background:var(--sunk);color:var(--muted);font-size:12px;font-weight:600}
.tag-confirmed,.tag-sev{border-color:currentColor;background:var(--red-bg);color:var(--red)}
.tag-pending{border-color:currentColor;background:var(--amber-bg);color:var(--amber)}
.tag-rejected{border-color:currentColor;background:var(--green-bg);color:var(--green)}
.callout{margin:14px 0 0;padding:10px 14px;border-left:3px solid;border-radius:6px}
.callout h4{margin:0 0 4px;font-size:12px;letter-spacing:.06em;text-transform:uppercase}
.callout p{margin:0 0 6px;max-width:76ch}
.callout p:last-child{margin-bottom:0}
.c-missing{border-color:var(--amber);background:var(--amber-bg)}
.c-missing h4{color:var(--amber)}
.c-intent{border-color:var(--violet);background:var(--violet-bg)}
.c-intent h4{color:var(--violet)}
.c-fix{border-color:var(--green);background:var(--green-bg)}
.c-fix h4{color:var(--green)}
.facts{display:grid;grid-template-columns:max-content 1fr;gap:6px 18px;margin:16px 0 0;font-size:14px}
.facts div{display:contents}
.facts dt{padding-top:2px}
.facts dd{margin:0;min-width:0;overflow-wrap:anywhere}
.evidence{margin-top:16px;padding-top:12px;border-top:1px solid var(--line)}
.evidence>h4{margin:0 0 10px;font-size:12px;letter-spacing:.06em;text-transform:uppercase;color:var(--faint)}
.ev{margin:0 0 14px;padding-left:12px;border-left:2px solid var(--line)}
.ev:last-child{margin-bottom:0}
.ev h5{margin:0 0 2px;font-size:13px;font-weight:650}
.ev p{margin:0 0 8px;max-width:76ch;overflow-wrap:anywhere}
.ev p:last-child{margin-bottom:0}
.ev-proof{border-left-color:var(--blue)}
.ev-proof h5{color:var(--blue)}
.ev-missing{border-left-color:var(--amber)}
.ev-missing h5{color:var(--amber)}
.ev-plan{border-left:2px dashed var(--amber)}
.ev-fix{border-left-color:var(--green)}
.ev-fix h5{color:var(--green)}
.ev-review{border-left-color:var(--violet)}
.ev-review h5{color:var(--violet)}
.ev-note{color:var(--muted)}
.fp{margin:14px 0 0;font-size:12px;color:var(--faint)}
.empty{margin:0;padding:14px 16px;border:1px dashed var(--line);border-radius:8px;background:var(--surface);color:var(--muted)}
.intents{list-style:none;margin:0;padding:0}
.intent-item{margin:0 0 12px;padding:14px 18px;background:var(--surface);border:1px solid var(--line);border-left:4px solid var(--violet);border-radius:8px;scroll-margin-top:56px}
.question{margin:4px 0 8px;max-width:70ch;font-size:16.5px;line-height:1.5;font-weight:500}
.about{margin:0;font-size:13.5px;color:var(--muted)}
.answer{margin:4px 0 8px;font-size:14px;font-weight:600;color:var(--violet)}
.sec-rejected>.intro{padding:10px 14px;border-left:3px solid var(--green);border-radius:6px;background:var(--green-bg);color:var(--text)}
.gaps{margin:4px 0 0;padding-left:20px;font-size:13.5px}
.coverage{margin:0;padding:12px 18px 12px 36px;background:var(--surface);border:1px solid var(--line);border-radius:8px;font-family:var(--mono);font-size:13px}
.reading{display:grid;grid-template-columns:max-content 1fr;gap:8px 18px;margin:0;font-size:14px}
.reading div{display:contents}
.reading dt{font-weight:600}
.reading dd{margin:0;color:var(--muted)}
.colophon{padding:18px 0 28px;border-top:1px solid var(--line);font-size:12.5px;color:var(--faint)}
.colophon p{margin:0 0 4px}
@media (max-width:640px){.wrap,.toc ol{padding:0 16px}.toc ol{padding-top:8px;padding-bottom:8px}.counts,.facts,.reading{grid-template-columns:1fr}.facts dt,.reading dt{padding-top:6px}.index .out{white-space:normal}}
@media print{
:root{--bg:#fff;--surface:#fff;--sunk:#fff;--text:#000;--muted:#2b2b2b;--faint:#4a4a4a;--line:#c4c4c4;--link:#000;--red:#9b1c13;--red-bg:#fff;--amber:#6b4100;--amber-bg:#fff;--blue:#1e3a8a;--green:#14532d;--green-bg:#fff;--violet:#4c2fa8;--violet-bg:#fff}
@page{margin:15mm 14mm}
body{font-size:10pt;line-height:1.45}
.toc,.skip{display:none}
.wrap{max-width:none;padding:0}
.masthead{padding:0 0 10pt;border-bottom:2px solid #000}
main{padding:0}
.sec{margin-top:18pt}
h2{font-size:13pt;break-after:avoid}
a{color:inherit;text-decoration:none}
.count,.asks,.finding,.intent-item,.empty,.coverage,.callout{border-radius:0}
.count .n{font-size:20pt}
.finding{padding:10pt 12pt;margin-bottom:10pt}
.fhead,.callout,.count,.asks,.intent-item,tr,.facts{break-inside:avoid}
.evidence>h4,.ev h5,.callout h4{break-after:avoid}
}
"#;

pub fn render_sarif(file: &FindingsFile, meta: &ReportMeta) -> String {
    use crate::model::Severity;
    let state = review_state(file, meta);
    let notifications: Vec<_> = state
        .iter()
        .chain(&meta.disclosed_limits)
        .map(|reason| serde_json::json!({"level":"warning", "message":{"text":reason}}))
        .collect();
    let actionable: Vec<_> = file
        .findings
        .iter()
        .filter(|f| f.verdict != Verdict::Rejected)
        .collect();
    let classes: std::collections::BTreeSet<_> =
        actionable.iter().map(|f| &f.attack_class).collect();
    let rules: Vec<_> = classes.iter().map(|class| serde_json::json!({
        "id": class,
        "shortDescription": {"text": format!("Security boundary: {class}")},
        "fullDescription": {"text": "Review the evidence, trust boundary and proof tier before acting."},
        "helpUri": "https://github.com/OpenAdminOS/oh-my-god-security#what-a-proof-record-does-and-does-not-prove",
        "help": {"text": "Fix only confirmed findings with authorization. Preserve the proof test and authorized control, rerun through omgs prove and obtain independent verification. Needs validation records require the missing fact before fixing."}
    })).collect();
    let results: Vec<_> = actionable.iter().map(|f| {
        let level = if f.verdict == Verdict::NeedsValidation { "note" } else {
            match f.severity { Some(Severity::Critical | Severity::High) => "error", Some(Severity::Medium | Severity::Low) => "warning", _ => "note" }
        };
        serde_json::json!({
            "ruleId": f.attack_class,
            "ruleIndex": classes.iter().position(|class| **class == f.attack_class).unwrap(),
            "level": level,
            "message": { "text": format!("{}: {}", f.title, f.evidence) },
            "fingerprints": { "omgs/v1": f.fingerprint },
            "properties": {"verdict": f.verdict, "proof_tier": f.proof_tier, "severity": f.severity, "proof_ref": f.proof_ref},
            "locations": std::iter::once(&f.location).chain(&f.locations).map(|l| serde_json::json!({ "physicalLocation": {
                "artifactLocation": { "uri": artifact_uri(&l.path) },
                "region": { "startLine": l.line.unwrap_or(1) }
            }})).collect::<Vec<_>>()
        })
    }).collect();
    format!("{}\n", serde_json::to_string_pretty(&serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": { "name": "omgs", "informationUri": "https://github.com/OpenAdminOS/oh-my-god-security", "version": env!("CARGO_PKG_VERSION"), "rules": rules } },
            "invocations": [{"executionSuccessful": state.is_none() && !meta.has_strict_limits(), "toolExecutionNotifications": notifications}],
            "results": results
        }]
    })).unwrap())
}

fn artifact_uri(path: &str) -> String {
    crate::handoff::path_text(path)
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// Relative links keep archived reports usable when the entire run is moved.
pub fn artifact_base(out: &std::path::Path, run: &std::path::Path) -> Result<String, String> {
    let from = std::fs::canonicalize(out).map_err(|e| e.to_string())?;
    let to = std::fs::canonicalize(run).map_err(|e| e.to_string())?;
    let a: Vec<_> = from.components().collect();
    let b: Vec<_> = to.components().collect();
    let common = a.iter().zip(&b).take_while(|(a, b)| a == b).count();
    if common == 0 {
        // Different Windows volumes cannot have relative links.
        let path = crate::handoff::path_text(&to.to_string_lossy());
        let path = path.strip_prefix("//?/").unwrap_or(&path);
        return Ok(format!(
            "file:///{}/",
            artifact_uri(path).replace("%3A", ":")
        ));
    }
    let mut parts = vec!["..".to_string(); a.len() - common];
    parts.extend(
        b[common..]
            .iter()
            .map(|c| c.as_os_str().to_string_lossy().into_owned()),
    );
    if parts.is_empty() {
        Ok(String::new())
    } else {
        Ok(format!("{}/", artifact_uri(&parts.join("/"))))
    }
}

/// A small independent section so sensor leads stay visible at every path
/// priority, without treating a scanner match as a verified finding.
pub fn sensor_section(report: Option<&crate::sensors::SensorsReport>, html: bool) -> String {
    let Some(report) = report else {
        return String::new();
    };
    let mut lines = vec!["Zero hits means no matching rule fired in scanned input, never clean or proof of safety. Sensors do not establish credential validity, exploitability or runtime authorization.".into()];
    if report.semgrep_partial() && !report.tools_run.iter().any(|t| t == "semgrep") {
        lines.push("semgrep coverage: partial, no usable batch results".into());
    }
    for tool in &report.tools_run {
        let coverage = match tool.as_str() {
            "gitleaks" => "secret pattern matches in working-tree files; coverage depends on retained configuration (new runs add the OMGS Azure Functions URL rule); no history scan or live credential validation; unknown key shapes and encodings can be missed",
            "semgrep" if report.semgrep_partial() => "partial results from locally supplied static rules; some input or results could not be verified",
            "semgrep" => "locally supplied static rules; misses semantics and languages not covered by those rules, runtime state and external controls",
            "trufflehog" => "offline secret detectors with verification disabled; no live credential validation and no guarantee for unknown secret shapes",
            "osv-scanner" if report.gaps.iter().any(|g| g.starts_with("osv-scanner:") && g.ends_with("no dependencies checked")) => continue,
            "osv-scanner" if report.osv_partial() => "partial dependency coverage; only extracted packages checked against the local offline advisory database",
            "osv-scanner" => "lockfile packages against the local offline advisory database; stale or missing advisories, unlisted dependencies and application logic are outside coverage",
            _ => "coverage not recorded; no inference of safety is supported",
        };
        lines.push(format!("{tool} coverage: {coverage}"));
        if tool == "semgrep" {
            lines.push("Large inputs are scanned in batches. Rules that join files across batches can miss matches.".into());
        }
    }
    if let Some(note) = report.opaque_semgrep_note() {
        lines.push(note);
    }
    for hit in &report.hits {
        if hit.tool == "osv-scanner" && hit.package.is_some() {
            continue;
        }
        lines.push(format!(
            "{}: {} at {}{}{} (class {:?}, fingerprint {})",
            hit.tool,
            hit.rule,
            hit.file,
            hit.line.map(|n| format!(":{n}")).unwrap_or_default(),
            hit.package
                .as_ref()
                .map(|p| format!(
                    " (package {}, version {}, ecosystem {})",
                    p.name, p.version, p.ecosystem
                ))
                .unwrap_or_default(),
            hit.class,
            hit.fingerprint
        ));
    }
    // Ledger dispositions can replace the original note. Preserve the scanner's
    // input details here without implying that review is complete.
    let mut shown = std::collections::BTreeSet::new();
    for (gap, manifest) in crate::sensors::gap_rows(report) {
        if manifest {
            lines.push(gap.to_owned());
        } else if crate::sensors::ledger_gap(gap) && shown.insert(gap) {
            lines.push(format!("Original scanner gap (see coverage ledger): {gap}"));
        }
    }
    let mut section = if html {
        format!("<section class=\"wrap\" id=\"sensor-hits\"><h2>Sensor hits and input manifest</h2><p>Scanner leads require review.</p><ul>{}</ul></section>",
            lines.iter().map(|l| format!("<li>{}</li>", html_escape(l))).collect::<String>())
    } else {
        format!(
            "\n## Sensor hits and input manifest\n\nScanner leads require review.\n\n{}\n",
            lines
                .iter()
                .map(|l| {
                    let literal = crate::platform::escape_controls(l);
                    // A longer delimiter prevents any metadata backtick run
                    // from closing the code span. Padding preserves edge ticks.
                    let ticks = "`"
                        .repeat(literal.split(|c| c != '`').map(str::len).max().unwrap_or(0) + 1);
                    format!("- {ticks} {literal} {ticks}\n")
                })
                .collect::<String>()
        )
    };
    section.push_str(&crate::dependencies::table(report, html));
    section
}

fn tier_label(f: &Finding) -> String {
    if f.verdict == Verdict::NeedsValidation {
        format!(
            "{} (behavior only; pending validation)",
            f.proof_tier.label()
        )
    } else {
        f.proof_tier.label().into()
    }
}

/// Values rendered by a completed report. Counter usage is deliberately not
/// copied back from that snapshot: concurrent charges remain authoritative.
pub struct Completion {
    pub hunters: Option<u32>,
    pub verifier: Option<String>,
    pub complete: bool,
}

/// Render artifacts and save completion while holding the same family/run lock.
/// The callback must use lock-aware readers and writers throughout publication.
pub fn publish(
    run: Option<&std::path::Path>,
    calls: Option<u32>,
    models: &std::collections::BTreeMap<String, String>,
    publication: &std::collections::BTreeMap<&str, String>,
    render: impl FnOnce(&mut serde_json::Map<String, serde_json::Value>) -> Result<Completion, String>,
) -> Result<(), String> {
    publish_prepared(run, calls, models, publication, |meta, _| render(meta))
}

pub fn publish_prepared(
    run: Option<&std::path::Path>,
    calls: Option<u32>,
    models: &std::collections::BTreeMap<String, String>,
    publication: &std::collections::BTreeMap<&str, String>,
    render: impl FnOnce(
        &mut serde_json::Map<String, serde_json::Value>,
        &mut crate::runmeta::Transaction,
    ) -> Result<Completion, String>,
) -> Result<(), String> {
    let transaction = |m: &mut serde_json::Map<String, serde_json::Value>| {
        let mut writes = crate::runmeta::Transaction::default();
        if let Some(n) = calls {
            let receipts = crate::attempts::dispatch_count(m)?;
            let old = m
                .get("agent_calls_used")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            if (old > 0 || receipts > 0) && u64::from(n) != old {
                crate::out::err(&format!("warning: --agent-calls {n} differs from recorded usage for this run ({old} calls, {receipts} dispatch receipts)"));
            }
            if u64::from(n) < old {
                return Err("--agent-calls cannot decrease recorded usage".into());
            }
            m.insert("agent_calls_used".into(), serde_json::json!(n));
        }
        for (role, model) in models {
            crate::contract::check_model(m, role, model)?;
        }
        let saved = m
            .entry("models")
            .or_insert_with(|| serde_json::json!({}))
            .as_object_mut()
            .ok_or("models must be an object")?;
        for (role, model) in models {
            saved.insert(role.clone(), serde_json::json!(model));
        }
        let labels = m
            .entry("publication")
            .or_insert_with(|| serde_json::json!({}))
            .as_object_mut()
            .ok_or("publication must be an object")?;
        for (key, value) in publication {
            if !["repo", "source_ref", "sandbox"].contains(key)
                || value.trim().is_empty()
                || value.chars().any(char::is_control)
            {
                return Err("invalid publication label".into());
            }
            labels.insert((*key).into(), serde_json::json!(value));
        }
        crate::contract::check_publication(m)?;
        crate::runmeta::check_numeric_fields(m)?;
        let completion = render(m, &mut writes)?;
        if let Some(n) = completion.hunters {
            m.insert("hunters".into(), serde_json::json!(n));
        }
        if let Some(v) = &completion.verifier {
            m.insert("verifier".into(), serde_json::json!(v));
        }
        m.insert(
            "run_status".into(),
            serde_json::json!(if completion.complete {
                "complete"
            } else {
                "partial"
            }),
        );
        m.insert(
            "completed_unix".into(),
            serde_json::json!(crate::runmeta::now_unix()),
        );
        crate::runmeta::check_numeric_fields(m)?;
        if let Some(run) = run {
            if crate::runmeta::read_optional(run)?.is_some() {
                writes.metadata(run, m)?;
            }
        }
        writes.commit()
    };
    if let Some(run) = run {
        if crate::runmeta::read_optional(run)?.is_some() {
            crate::budget::with_family_lock(run, || transaction(&mut crate::runmeta::read(run)?))
        } else {
            crate::runmeta::with_lock(run, || {
                if crate::runmeta::read_optional(run)?.is_some() {
                    return Err("run metadata appeared before report publication; retry".into());
                }
                transaction(&mut Default::default())
            })
        }
    } else {
        transaction(&mut Default::default())
    }
}

#[cfg(test)]
mod publication_tests {
    #[test]
    fn report_cannot_restore_allowance_after_concurrent_call_charge() {
        let root = crate::platform::temp_root().unwrap().join(format!(
            "omgs-report-publication-{}",
            crate::platform::random_nonce().unwrap()
        ));
        let run = root.join("run");
        crate::platform::create_private_tree(&run).unwrap();
        crate::runmeta::write_atomic(
            &run.join(crate::runmeta::FILE),
            r#"{"run_id":"publication-test","budget_agent_calls":12,"agent_calls_used":0}"#,
        )
        .unwrap();
        let mut charge = None;
        super::publish(
            Some(&run),
            Some(5),
            &Default::default(),
            &Default::default(),
            |m| {
                assert_eq!(m["agent_calls_used"], 5);
                let path = run.clone();
                let ready = std::sync::Arc::new(std::sync::Barrier::new(2));
                let writer_ready = ready.clone();
                charge = Some(std::thread::spawn(move || {
                    writer_ready.wait();
                    crate::budget::charge_calls(&path, 1)
                }));
                ready.wait();
                assert_eq!(m["agent_calls_used"], 5);
                Ok(super::Completion {
                    hunters: None,
                    verifier: None,
                    complete: false,
                })
            },
        )
        .unwrap();
        charge.unwrap().join().unwrap().unwrap();
        let meta = crate::runmeta::read(&run).unwrap();
        assert_eq!(meta["run_status"], "partial");
        assert_eq!(meta["agent_calls_used"], 6);
        assert!(crate::budget::summary(&run)
            .unwrap()
            .contains("6 used of 12; 6 remaining"));
        std::fs::remove_dir_all(root).unwrap();
    }
}
