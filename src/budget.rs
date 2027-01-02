//! One cumulative allowance from disjoint per-run counters. Child usage is
//! never copied into its parent's counters.
use crate::runmeta;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Serialize)]
pub struct Allowance {
    pub budget_agent_calls: Option<u64>,
    pub budget_semantics: &'static str,
    pub calls_and_proofs_used: u64,
    pub remaining: Option<u64>,
    pub run_count: usize,
}

/// Resolve only the parent as the trusted runs directory. The run entry
/// itself is never canonicalized through a symlink or reparse point.
fn run_path(path: &Path) -> Result<PathBuf, String> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| e.to_string())?
            .join(path)
    };
    let name = absolute
        .file_name()
        .ok_or("run path needs a directory name")?;
    if absolute
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("run path must not contain parent traversal".into());
    }
    crate::platform::safe_path(&absolute)
        .map_err(|e| format!("owner-private run storage {}: {e}", absolute.display()))?;
    let parent = std::fs::canonicalize(absolute.parent().ok_or("run path needs a parent")?)
        .map_err(|e| format!("runs directory {}: {e}", path.display()))?;
    let run = parent.join(name);
    let meta =
        std::fs::symlink_metadata(&run).map_err(|e| format!("run {}: {e}", run.display()))?;
    if crate::platform::is_link(&meta) || !meta.is_dir() {
        return Err(format!(
            "run {} must be a directory without symlinks or reparse points",
            run.display()
        ));
    }
    for dir in [&parent, &run] {
        crate::platform::check_private_dir(dir)
            .map_err(|e| format!("owner-private run storage {}: {e}", dir.display()))?;
    }
    Ok(run)
}

/// Open every component below the trusted directory without following links.
/// Unix uses openat(O_NOFOLLOW); Windows pins ancestors and rejects reparse
/// points on the opened handles, including run-metadata.json itself.
fn read_run(run: &Path) -> Result<Map<String, Value>, String> {
    let boundary = run.parent().ok_or("run path needs a parent")?;
    let relative = Path::new(run.file_name().ok_or("run path needs a name")?).join(runmeta::FILE);
    let bytes = crate::run_artifact::read(boundary, &relative, crate::run_artifact::METADATA_BYTES)
        .map_err(|e| {
            format!(
                "linked run {}: no-follow metadata read failed: {e}",
                run.display()
            )
        })?;
    let text = std::str::from_utf8(&bytes).map_err(|e| e.to_string())?;
    let Value::Object(meta) = crate::shape::strict_json(text)? else {
        return Err("run metadata must be an object".into());
    };
    runmeta::check_numeric_fields(&meta)?;
    Ok(meta)
}

/// Proof setup must use the same no-follow reads as budget accounting.
pub fn metadata(run: &Path) -> Result<Map<String, Value>, String> {
    read_run(&run_path(run)?)
}

/// Refund only a validated family member. Broken links never redirect a
/// refund to external metadata or silently alter the remaining allowance.
pub fn release_proof(run: &Path) -> Result<(), String> {
    let run = run_path(run)?;
    let root = original(&run)?;
    runmeta::with_lock(&root, || {
        let update = || {
            allowance(&root)?;
            let mut meta = read_run(&run)?;
            if original(&run)? != root {
                return Err("linked run identity changed before refund".into());
            }
            let used = meta
                .get("proof_runs_used")
                .and_then(Value::as_u64)
                .unwrap_or(1);
            meta.insert(
                "proof_runs_used".into(),
                Value::from(used.saturating_sub(1)),
            );
            runmeta::write_atomic(
                &run.join(runmeta::FILE),
                &serde_json::to_string_pretty(&meta).map_err(|e| e.to_string())?,
            )
        };
        if run == root {
            update()
        } else {
            runmeta::with_lock(&run, update)
        }
    })
}

fn run_id(meta: &Map<String, Value>) -> Result<&str, String> {
    meta.get("run_id")
        .and_then(Value::as_str)
        .filter(|id| !id.trim().is_empty())
        .ok_or_else(|| "linked run identity missing: run_id is required".into())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RegisteredRun {
    path: PathBuf,
    run_id: String,
}

fn fix_runs(meta: &Map<String, Value>, boundary: &Path) -> Result<Vec<RegisteredRun>, String> {
    let Some(value) = meta.get("fix_runs") else {
        return Ok(Vec::new());
    };
    let runs: Vec<RegisteredRun> = serde_json::from_value(value.clone())
        .map_err(|e| format!("fix_runs must register paths and run identities: {e}"))?;
    for run in &runs {
        // Registration stores physical sibling paths. Reject alternate roots,
        // nested ancestors and traversal before any filesystem resolution.
        if run.path.parent() != Some(boundary)
            || !run.path.is_absolute()
            || run
                .path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err("linked run is outside the trusted runs directory".into());
        }
        run_path(&run.path)?;
        if run.run_id.trim().is_empty() {
            return Err("registered run identity is empty".into());
        }
    }
    Ok(runs)
}

/// Resolve either the original run or a registered fix run to the same root.
pub fn original(run: &Path) -> Result<PathBuf, String> {
    let run = run_path(run)?;
    let meta = read_run(&run)?;
    let Some(parent) = meta.get("budget_parent") else {
        return Ok(run);
    };
    let parent = Path::new(parent.as_str().ok_or("budget_parent must be a path")?);
    if parent.parent() != run.parent() {
        return Err("budget_parent is outside the trusted runs directory".into());
    }
    let parent = run_path(parent)?;
    let root = read_run(&parent)?;
    if root.contains_key("budget_parent")
        || meta.get("budget_parent_id").and_then(Value::as_str) != Some(run_id(&root)?)
        || !fix_runs(&root, parent.parent().unwrap())?.iter().any(|r| {
            r.path == run && Some(r.run_id.as_str()) == meta.get("run_id").and_then(Value::as_str)
        })
    {
        return Err(
            "budget_parent must name the original run with this fix identity registered".into(),
        );
    }
    Ok(parent)
}

/// Caller holds the original run's lock. Missing or inconsistent links fail
/// closed instead of silently understating spent allowance.
pub fn allowance(root: &Path) -> Result<Allowance, String> {
    let root = run_path(root)?;
    let meta = read_run(&root)?;
    if meta.contains_key("budget_parent") {
        return Err("use the original run for cumulative accounting".into());
    }
    let cap = meta.get("budget_agent_calls").and_then(Value::as_u64);
    let linked = fix_runs(&meta, root.parent().unwrap())?;
    // Legacy standalone runs remain chargeable. Linked families require ids;
    // never infer an identity for an old registration that lacks one.
    let root_id = if linked.is_empty() {
        meta.get("run_id").and_then(Value::as_str).unwrap_or("")
    } else {
        run_id(&meta)?
    };
    let mut runs = vec![RegisteredRun {
        path: root.clone(),
        run_id: root_id.into(),
    }];
    runs.extend(linked);
    let mut seen = BTreeSet::new();
    let mut used = 0u64;
    for registered in &runs {
        let run = &registered.path;
        if !seen.insert(run) {
            return Err("duplicate run in cumulative budget".into());
        }
        let m = read_run(run)?;
        if m.get("run_id").and_then(Value::as_str).unwrap_or("") != registered.run_id {
            return Err(format!("linked run identity mismatch: {}", run.display()));
        }
        if run != &root {
            let parent = m
                .get("budget_parent")
                .and_then(Value::as_str)
                .ok_or("linked fix run has no budget_parent")?;
            if Path::new(parent) != root
                || m.get("budget_parent_id").and_then(Value::as_str) != Some(run_id(&meta)?)
                || !fix_runs(&m, root.parent().unwrap())?.is_empty()
            {
                return Err("fix run must link directly to its original run".into());
            }
        }
        for key in ["agent_calls_used", "proof_runs_used"] {
            used = used
                .checked_add(m.get(key).and_then(Value::as_u64).unwrap_or(0))
                .ok_or("cumulative budget usage overflow")?;
        }
    }
    Ok(Allowance {
        budget_agent_calls: cap,
        budget_semantics: "combined_calls_proofs_replays",
        calls_and_proofs_used: used,
        remaining: cap.map(|cap| cap.saturating_sub(used)),
        run_count: runs.len(),
    })
}

/// Serialize proof charging with fix registration and all other family proofs.
pub fn charge_proof(run: &Path) -> Result<(), String> {
    charge_proof_checked(run, || {})
}

fn charge_proof_checked(run: &Path, after_check: impl FnOnce()) -> Result<(), String> {
    charge_proof_admitted(run, after_check, None).map(|_| ())
}
fn charge_proof_admitted(
    run: &Path,
    after_check: impl FnOnce(),
    admission: Option<(&str, Option<&Path>, &ProofSource)>,
) -> Result<Option<crate::policy::Scope>, String> {
    let run = run_path(run)?;
    let root = original(&run)?;
    runmeta::with_lock(&root, || {
        let total = allowance(&root)?;
        if total.remaining == Some(0) {
            return Err(
                "run budget exhausted: cumulative original and fix allowance consumed".into(),
            );
        }
        after_check();
        let charge = |m: &mut Map<String, Value>| -> Result<(), String> {
            let calls = m
                .get("agent_calls_used")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let proofs = m
                .get("proof_runs_used")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if m.get("budget_agent_calls")
                .and_then(Value::as_u64)
                .is_some_and(|cap| u128::from(calls) + u128::from(proofs) >= u128::from(cap))
            {
                return Err("run budget exhausted: local run allowance consumed".into());
            }
            let next = proofs.checked_add(1).ok_or("proof_runs_used exhausted")?;
            m.insert("proof_runs_used".into(), Value::from(next));
            Ok(())
        };
        let expected_id = read_run(&run)?.get("run_id").cloned();
        let update = || {
            let mut meta = read_run(&run)?;
            if meta.get("run_id") != expected_id.as_ref() || original(&run)? != root {
                return Err("linked run identity changed before charging".into());
            }
            // Revalidate the whole family immediately before charging.
            if allowance(&root)?.remaining == Some(0) {
                return Err(
                    "run budget exhausted: cumulative original and fix allowance consumed".into(),
                );
            }
            check_fix_parent_locked(&run, &meta, true)?;
            crate::contract::check_proof(&meta)?;
            let mut scope = None;
            if let Some((token, target, source)) = admission {
                scope = source.scope(&meta, target)?;
                let slots = meta
                    .entry("active_proofs")
                    .or_insert_with(|| serde_json::json!({}))
                    .as_object_mut()
                    .ok_or("active_proofs must be an object")?;
                if slots.contains_key(token) {
                    return Err("proof admission token already used".into());
                }
                slots.insert(token.into(),serde_json::json!({"state":"preparing","admitted_at":runmeta::timestamp(runmeta::now_ms())}));
            }
            charge(&mut meta)?;
            runmeta::write_atomic(
                &run.join(runmeta::FILE),
                &serde_json::to_string_pretty(&meta).map_err(|e| e.to_string())?,
            )?;
            Ok(scope)
        };
        if run == root {
            update()
        } else {
            runmeta::with_lock(&run, update)
        }
    })
}

/// Initialize a fix with a computed cap and register it before returning it to
/// the caller. The original lock spans calculation, creation and registration.
pub fn init_fix(
    parent: &Path,
    family_cap: impl FnOnce(&Path) -> Result<Option<u64>, String>,
    init: impl FnOnce(&Path, &Map<String, Value>, Option<u64>) -> Result<PathBuf, String>,
) -> Result<PathBuf, String> {
    let root = original(parent)?;
    with_family_lock(parent, || {
        let mut meta = read_run(&root)?;
        let root_requires = crate::contract::fix_parent(&meta)?;
        let parent_meta = read_run(&run_path(parent)?)?;
        check_fix_parent_locked(parent, &parent_meta, false)?;
        let parent_requires = crate::contract::fix_parent(&parent_meta)?;
        let fix_parent_id = run_id(&parent_meta)?.to_owned();
        let require_contract = root_requires || parent_requires;
        let cap = family_cap(&root)?;
        let used = allowance(&root)?.calls_and_proofs_used;
        let remaining = cap.map(|cap| cap.saturating_sub(used));
        run_id(&meta)?;
        let child = run_path(&init(&root, &meta, remaining)?)?;
        if child.parent() != root.parent() || child == root {
            return Err("fix run must be a distinct sibling in the trusted runs directory".into());
        }
        let registration = (|| {
            let child_id = run_id(&read_run(&child)?)?.to_string();
            runmeta::with_lock(&child, || {
                let mut m = read_run(&child)?;
                if run_id(&m)? != child_id {
                    return Err("linked run identity changed during registration".into());
                }
                if parent_meta.contains_key("target") {
                    let inherited = crate::policy::Scope::for_run(&parent_meta)?;
                    if crate::policy::Scope::for_run(&m)?.spec() != inherited.spec() {
                        return Err("fix run must inherit its parent's target scope".into());
                    }
                    m.entry("target_scope")
                        .or_insert_with(|| serde_json::json!(inherited.spec()));
                }
                m.insert("fix_parent_id".into(), Value::from(fix_parent_id.clone()));
                if require_contract {
                    m.insert("contract_required".into(), Value::Bool(true));
                }
                m.insert(
                    "budget_parent".into(),
                    Value::from(root.to_string_lossy().as_ref()),
                );
                m.insert("budget_parent_id".into(), Value::from(run_id(&meta)?));
                let mut runs = fix_runs(&meta, root.parent().unwrap())?;
                runs.push(RegisteredRun {
                    path: child.clone(),
                    run_id: child_id,
                });
                meta.insert(
                    "fix_runs".into(),
                    serde_json::to_value(runs).map_err(|e| e.to_string())?,
                );
                let mut writes = runmeta::Transaction::default();
                writes.metadata(&child, &m)?;
                writes.metadata(&root, &meta)?;
                writes.commit()
            })
        })();
        if let Err(error) = registration {
            std::fs::remove_dir_all(&child).map_err(|cleanup| {
                format!(
                    "{error}; remove unsuccessful fix {}: {cleanup}",
                    child.display()
                )
            })?;
            return Err(error);
        }
        Ok(child)
    })
}

/// Serialize metadata publications, including reported call counters, with
/// every proof and fix registration. Never acquire a parent after its child.
pub fn with_family_lock<T>(
    run: &Path,
    update: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    let run = run_path(run)?;
    let root = original(&run)?;
    runmeta::with_lock(&root, || {
        if original(&run)? != root {
            return Err("linked run identity changed before publication".into());
        }
        if run == root {
            update()
        } else {
            runmeta::with_lock(&run, update)
        }
    })
}

/// Charge host-reported calls before dispatch, using the same family lock as proofs.
pub fn charge_calls(run: &Path, calls: u64) -> Result<(), String> {
    runmeta::update(run, |m| charge_calls_locked(run, m, calls))
}

/// Caller holds the family lock through the metadata transaction.
pub(crate) fn charge_calls_locked(
    run: &Path,
    m: &mut Map<String, Value>,
    calls: u64,
) -> Result<(), String> {
    let root = original(run)?;
    let total = allowance(&root)?;
    if total.remaining.is_some_and(|remaining| calls > remaining) {
        return Err("run budget exhausted: call charge exceeds remaining allowance".into());
    }
    let used = m
        .get("agent_calls_used")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    m.insert(
        "agent_calls_used".into(),
        Value::from(used.checked_add(calls).ok_or("call count overflow")?),
    );
    Ok(())
}

pub fn summary(run: &Path) -> Result<String, String> {
    let root = original(run)?;
    runmeta::with_lock(&root, || summary_locked(run))
}

/// Caller holds the family lock, or is reading a frozen archive snapshot.
pub fn summary_locked(run: &Path) -> Result<String, String> {
    summary_proposed_locked(run, &read_run(&run_path(run)?)?)
}

/// Account for the proposed run counters without persisting them during rendering.
pub fn summary_proposed_locked(
    run: &Path,
    proposed: &Map<String, Value>,
) -> Result<String, String> {
    let mut a = allowance(&original(run)?)?;
    let saved = read_run(&run_path(run)?)?;
    for key in ["agent_calls_used", "proof_runs_used"] {
        a.calls_and_proofs_used = a
            .calls_and_proofs_used
            .checked_sub(saved.get(key).and_then(Value::as_u64).unwrap_or(0))
            .and_then(|used| {
                used.checked_add(proposed.get(key).and_then(Value::as_u64).unwrap_or(0))
            })
            .ok_or("cumulative budget usage overflow")?;
    }
    a.remaining = a
        .budget_agent_calls
        .map(|cap| cap.saturating_sub(a.calls_and_proofs_used));
    Ok(format!(
        "Cumulative budget: {} used of {}; {} remaining across {} run(s)",
        a.calls_and_proofs_used,
        a.budget_agent_calls
            .map_or("unlimited".into(), |n| n.to_string()),
        a.remaining.map_or("unlimited".into(), |n| n.to_string()),
        a.run_count
    ))
}

/// Called under the family lock, including at workload launch after preparation.
pub fn check_fix_parent_locked(
    run: &Path,
    m: &Map<String, Value>,
    require_locked: bool,
) -> Result<(), String> {
    check_family_open_locked(run, m)?;
    let root = original(run)?;
    if root == run_path(run)? {
        return Ok(());
    }
    let root_meta = read_run(&root)?;
    let root_id = run_id(&root_meta)?;
    let mut protected = crate::contract::fix_parent(&root_meta)?;
    let registered = fix_runs(&root_meta, root.parent().ok_or("root needs parent")?)?;
    let mut seen = std::collections::BTreeSet::new();
    seen.insert(run_id(m)?.to_owned());
    let mut ancestor = m.clone();
    while let Some(value) = ancestor.get("fix_parent_id") {
        let id = value
            .as_str()
            .ok_or("fix_parent_id must be a string")?
            .to_owned();
        if id == root_id {
            break;
        }
        if !seen.insert(id.clone()) {
            return Err("fix parent lineage contains a cycle".into());
        }
        let registered_parent = registered
            .iter()
            .find(|r| r.run_id == id)
            .ok_or("fix parent identity is not registered")?;
        ancestor = read_run(&registered_parent.path)?;
        if run_id(&ancestor)? != id {
            return Err("fix parent identity changed".into());
        }
        protected |= crate::contract::fix_parent(&ancestor)?;
    }
    if protected && require_locked && crate::contract::load(m)?.is_none() {
        return Err("fix run requires its own locked execution contract".into());
    }
    Ok(())
}

/// Caller holds the family lock. Include both proofs and calls, plus linked runs.
pub(crate) fn remaining_locked(run: &Path, m: &Map<String, Value>) -> Result<Option<u64>, String> {
    let family = allowance(&original(run)?)?.remaining;
    let local = m
        .get("budget_agent_calls")
        .and_then(Value::as_u64)
        .map(|cap| {
            cap.saturating_sub(
                m.get("agent_calls_used")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    .saturating_add(
                        m.get("proof_runs_used")
                            .and_then(Value::as_u64)
                            .unwrap_or(0),
                    ),
            )
        });
    Ok(match (family, local) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    })
}

pub(crate) fn check_copy_source(meta: &Map<String, Value>, target: &Path) -> Result<(), String> {
    crate::contract::require_if_marked(meta)?;
    if !meta.contains_key("target") {
        return Err("isolated proof requires a recorded target".into());
    }
    let scope = crate::policy::Scope::proof(meta, Some(target))?.ok_or("missing run scope")?;
    if scope.contracted() || !scope.spec().whole_repo() {
        return Err("contracted or restricted target scope requires manual review".into());
    }
    Ok(())
}

enum ProofSource {
    Direct(Option<String>),
    IsolatedCopy(PathBuf),
}
impl ProofSource {
    fn scope(
        &self,
        meta: &Map<String, Value>,
        target: Option<&Path>,
    ) -> Result<Option<crate::policy::Scope>, String> {
        match self {
            Self::Direct(head) => {
                crate::contract::check_proof_target(meta, target, head.as_deref())
            }
            Self::IsolatedCopy(original) => {
                crate::contract::check_proof(meta)?;
                check_copy_source(meta, original)?;
                crate::policy::Scope::whole(target.ok_or("missing isolated checkout")?).map(Some)
            }
        }
    }
}

/// An admitted proof holds cleanup closed through preparation, execution and publication.
/// A process crash or uncertain execution leaves its record active for host investigation.
pub struct ProofAdmission {
    pub(crate) scope: Option<crate::policy::Scope>,
    run: std::path::PathBuf,
    token: String,
    source: ProofSource,
    started: std::cell::Cell<bool>,
    finished: std::cell::Cell<bool>,
}
impl ProofAdmission {
    pub fn admit(
        run: &Path,
        target: Option<&Path>,
        expected_head: Option<&str>,
    ) -> Result<Self, String> {
        Self::reserve(
            run,
            target,
            ProofSource::Direct(expected_head.map(str::to_owned)),
        )
    }
    pub(crate) fn admit_isolated_copy(
        run: &Path,
        original: &Path,
        workspace: &Path,
    ) -> Result<Self, String> {
        Self::reserve(
            run,
            Some(workspace),
            ProofSource::IsolatedCopy(original.to_owned()),
        )
    }
    fn reserve(run: &Path, target: Option<&Path>, source: ProofSource) -> Result<Self, String> {
        let token = crate::platform::random_nonce().map_err(|e| e.to_string())?;
        let scope = charge_proof_admitted(run, || {}, Some((&token, target, &source)))?;
        Ok(Self {
            scope,
            run: run.to_path_buf(),
            token,
            source,
            started: std::cell::Cell::new(false),
            finished: std::cell::Cell::new(false),
        })
    }
    /// Called after sandbox preparation and before each workload launch, including fallback.
    pub fn start(&self, target: Option<&Path>) -> Result<(), String> {
        runmeta::update(&self.run, |m| {
            check_fix_parent_locked(&self.run, m, true)?;
            if self.scope != self.source.scope(m, target)? {
                return Err("proof target scope changed after admission".into());
            }
            let slot = m
                .get_mut("active_proofs")
                .and_then(Value::as_object_mut)
                .and_then(|v| v.get_mut(&self.token))
                .ok_or("proof admission disappeared")?;
            *slot = serde_json::json!({"state":"running","started_at":runmeta::timestamp(runmeta::now_ms())});
            Ok(())
        })?;
        self.started.set(true);
        Ok(())
    }
    /// Call only after the runner reports no execution or certified complete cleanup.
    pub fn finish(&self) -> Result<(), String> {
        runmeta::update(&self.run, |m| {
            let slots = m
                .get_mut("active_proofs")
                .and_then(Value::as_object_mut)
                .ok_or("proof admissions missing")?;
            slots
                .remove(&self.token)
                .ok_or("proof admission disappeared")?;
            Ok(())
        })?;
        self.finished.set(true);
        Ok(())
    }
}
impl Drop for ProofAdmission {
    fn drop(&mut self) {
        if !self.started.get() && !self.finished.get() {
            let _ = self.finish();
        }
    }
}
/// A cleanup marker on any member is the family admission barrier. All writers
/// and callers hold the root lock, so checking and admitting cannot race begin.
pub(crate) fn check_family_open_locked(
    run: &Path,
    current: &Map<String, Value>,
) -> Result<(), String> {
    let root = original(run)?;
    let current_path = run_path(run)?;
    let root_meta = read_run(&root)?;
    allowance(&root)?;
    let mut paths = vec![root.clone()];
    paths.extend(
        fix_runs(&root_meta, root.parent().ok_or("root needs parent")?)?
            .into_iter()
            .map(|r| r.path),
    );
    for path in paths {
        let stored;
        let meta = if path == current_path {
            current
        } else {
            stored = read_run(&path)?;
            &stored
        };
        if meta.contains_key("cleanup_started_at") || meta.contains_key("cleanup_receipt") {
            return Err("family cleanup is closing; new work refused".into());
        }
    }
    Ok(())
}

/// Caller holds the family lock. Nested fixes are registered directly at the root.
/// Active agent attempts return an error; active proofs return true.
pub(crate) fn family_active_proofs_locked(
    run: &Path,
    current: &Map<String, Value>,
) -> Result<bool, String> {
    let root = original(run)?;
    let current_path = run_path(run)?;
    let root_meta = read_run(&root)?;
    // Validate every identity/link before relying on the family inventory.
    allowance(&root)?;
    let mut paths = vec![root.clone()];
    paths.extend(
        fix_runs(&root_meta, root.parent().ok_or("root needs parent")?)?
            .into_iter()
            .map(|r| r.path),
    );
    for path in paths {
        let stored;
        let meta = if path == current_path {
            current
        } else {
            stored = read_run(&path)?;
            &stored
        };
        if crate::attempts::states(&crate::attempts::history(meta)?)?
            .values()
            .any(|a| a.state == "active")
        {
            return Err("stop or complete active attempts across the family before cleanup".into());
        }
        let active = active_proofs(meta)?;
        if active {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn active_proofs(m: &Map<String, Value>) -> Result<bool, String> {
    match m.get("active_proofs") {
        None => Ok(false),
        Some(v) => Ok(!v
            .as_object()
            .ok_or("active_proofs must be an object")?
            .is_empty()),
    }
}

#[cfg(test)]
mod regressions {
    use super::*;
    use serde_json::json;
    use std::sync::mpsc;
    use std::time::Duration;

    fn family(name: &str) -> (PathBuf, PathBuf, PathBuf) {
        let dir = crate::platform::temp_root().unwrap().join(format!(
            "omgs-budget-{name}-{}",
            crate::platform::fixture_suffix()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        crate::platform::create_private_dir(&dir).unwrap();
        let dir = std::fs::canonicalize(dir).unwrap();
        let root = dir.join("original");
        let child = dir.join("child");
        for run in [&root, &child] {
            crate::platform::create_private_dir(run).unwrap();
        }
        runmeta::write_atomic(
            &root.join(runmeta::FILE),
            &json!({
                "run_id": "original", "budget_agent_calls": 2, "agent_calls_used": 1,
                "fix_runs": [{"path": child, "run_id": "child"}]
            })
            .to_string(),
        )
        .unwrap();
        runmeta::write_atomic(
            &child.join(runmeta::FILE),
            &json!({
                "run_id": "child", "budget_parent": root, "budget_parent_id": "original",
                "budget_agent_calls": 2, "agent_calls_used": 0
            })
            .to_string(),
        )
        .unwrap();
        (dir, root, child)
    }

    #[test]
    fn isolated_copy_rechecks_scope_before_start() {
        let (dir, root, child) = family("isolated-copy");
        let mut spec = crate::policy::Scope::whole(&root).unwrap().spec().clone();
        runmeta::update(&root, |m| {
            m.insert("target".into(), json!(root));
            m.insert("target_scope".into(), json!(spec));
            Ok(())
        })
        .unwrap();
        assert!(ProofAdmission::admit(&root, Some(&child), None).is_err());
        let guard = ProofAdmission::admit_isolated_copy(&root, &root, &child).unwrap();
        spec.exclude.push(crate::contract::Rule::File {
            path: runmeta::FILE.into(),
        });
        runmeta::update(&root, |m| {
            m.insert("target_scope".into(), json!(spec));
            Ok(())
        })
        .unwrap();
        assert!(guard
            .start(Some(&child))
            .unwrap_err()
            .contains("restricted"));
        guard.finish().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reserve_uses_family_proofs_and_local_cap() {
        let (dir, root, child) = family("contract-reserve");
        runmeta::update(&root, |m| {
            m.insert("budget_agent_calls".into(), json!(12));
            m.insert("agent_calls_used".into(), json!(3));
            m.insert("proof_runs_used".into(), json!(3));
            Ok(())
        })
        .unwrap();
        runmeta::update(&child, |m| {
            m.insert("budget_agent_calls".into(), json!(12));
            m.insert("proof_runs_used".into(), json!(3));
            Ok(())
        })
        .unwrap();
        with_family_lock(&root, || {
            assert_eq!(remaining_locked(&root, &read_run(&root)?)?, Some(3));
            Ok(())
        })
        .unwrap();
        runmeta::update(&child, |m| {
            m.insert("budget_agent_calls".into(), json!(4));
            Ok(())
        })
        .unwrap();
        with_family_lock(&child, || {
            assert_eq!(remaining_locked(&child, &read_run(&child)?)?, Some(1));
            Ok(())
        })
        .unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_parent_registration_removes_unregistered_child() {
        let (dir, root, child) = family("registration-parent-failure");
        std::fs::remove_dir_all(&child).unwrap();
        runmeta::write_atomic(
            &root.join(runmeta::FILE),
            &json!({
                "run_id":"original", "budget_agent_calls":2, "agent_calls_used":1
            })
            .to_string(),
        )
        .unwrap();
        let original = std::fs::read(root.join(runmeta::FILE)).unwrap();
        let result = init_fix(
            &root,
            |_| Ok(Some(2)),
            |_, _, remaining| {
                assert_eq!(remaining, Some(1));
                crate::platform::create_private_dir(&child).unwrap();
                runmeta::write_atomic(
                    &child.join(runmeta::FILE),
                    &json!({"run_id":"new-child"}).to_string(),
                )?;
                // Fail only the parent publication after initialization has succeeded.
                std::fs::rename(root.join(runmeta::FILE), root.join("saved-metadata.json"))
                    .unwrap();
                crate::platform::create_private_dir(&root.join(runmeta::FILE)).unwrap();
                Ok(child.clone())
            },
        );
        assert!(result.unwrap_err().contains("destination is a directory"));
        assert!(!child.exists());
        assert!(root.join(runmeta::FILE).is_dir());
        assert_eq!(
            std::fs::read(root.join("saved-metadata.json")).unwrap(),
            original
        );
        std::fs::remove_dir(root.join(runmeta::FILE)).unwrap();
        std::fs::rename(root.join("saved-metadata.json"), root.join(runmeta::FILE)).unwrap();
        assert_eq!(allowance(&root).unwrap().run_count, 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn charge_rechecks_remaining_after_waiting_for_child_lock() {
        let (dir, root, child) = family("final-allowance");
        let (checked, observed) = mpsc::channel();
        let charging = runmeta::with_lock(&child, || {
            let run = child.clone();
            let charging = std::thread::spawn(move || {
                charge_proof_checked(&run, || {
                    checked.send(()).unwrap();
                })
            });
            // The first allowance check saw original usage 1 against cap 2.
            // Publish child usage 1 while charging waits for this child lock.
            observed.recv_timeout(Duration::from_secs(10)).unwrap();
            let mut meta = read_run(&child).unwrap();
            meta.insert("agent_calls_used".into(), json!(1));
            runmeta::write_atomic(
                &child.join(runmeta::FILE),
                &serde_json::to_string(&meta).unwrap(),
            )?;
            Ok(charging)
        })
        .unwrap();
        assert!(charging
            .join()
            .unwrap()
            .unwrap_err()
            .contains("budget exhausted"));
        assert_eq!(allowance(&root).unwrap().calls_and_proofs_used, 2);
        assert!(!read_run(&child).unwrap().contains_key("proof_runs_used"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn counter_publication_waits_for_root_before_child() {
        let (dir, root, child) = family("counter-lock-order");
        let (entered, observed) = mpsc::channel();
        let publishing = runmeta::with_lock(&root, || {
            let run = child.clone();
            let publishing = std::thread::spawn(move || {
                runmeta::update(&run, |m| {
                    entered.send(()).unwrap();
                    m.insert("agent_calls_used".into(), json!(1));
                    Ok(())
                })
            });
            assert!(observed.recv_timeout(Duration::from_millis(100)).is_err());
            // No child lock can be held while waiting for the root.
            runmeta::with_lock(&child, || Ok(()))?;
            Ok(publishing)
        })
        .unwrap();
        publishing.join().unwrap().unwrap();
        observed.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(allowance(&root).unwrap().calls_and_proofs_used, 2);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
