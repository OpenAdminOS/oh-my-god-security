//! Coverage ledger: the record of which units of the target were examined,
//! with evidence links, and the transition rules that keep it honest.

use serde::{Deserialize, Serialize};

/// Every status a unit can hold.
pub const STATUSES: [&str; 6] = [
    "planned",
    "candidate",
    "covered",
    "deferred",
    "blocked",
    "out_of_scope",
];

/// Statuses that close a unit without examining it, so each needs a reason.
const NEEDS_NOTE: [&str; 3] = ["deferred", "blocked", "out_of_scope"];

/// Stable prefixes persisted by audit init in run-metadata.json.
pub mod inventory_prefix {
    pub const SCOPE: &str = "outside target scope;";
    pub const DEPTH: &str = "depth limit of ";
    pub const SYMLINK: &str = "symlinks or reparse points skipped;";
    pub const READ: &str = "directory or entry read failed;";
    pub const AZURE: &str = "Azure document inspection incomplete";
    pub const LEGACY_AZURE: &str = "Azure document inspection budget exhausted;";
    pub const LIMIT: &str = "inventory size limit of ";
}

/// `units` is required, so a misspelled key fails to parse instead of reading
/// as an empty ledger that would pass every coverage check.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Ledger {
    /// Bound from trusted run context, never from ledger JSON.
    #[serde(skip)]
    pub scope: Option<crate::policy::Scope>,
    pub units: Vec<Unit>,
    /// Fields this version does not know, kept so a rewrite never drops data.
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// `id`, `surface`, `attack_classes`, and `status` are required, matching the
/// ledger schema, so a unit with a dropped or misspelled field fails to parse
/// instead of passing with a default.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Unit {
    pub id: String,
    pub surface: String,
    pub attack_classes: Vec<String>,
    pub status: String,
    /// What shows the unit was examined: finding fingerprints, candidate
    /// files, or repo paths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<String>,
    /// Scanner-provided context, separate from the reviewer's reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Why a unit was deferred, blocked, or put out of scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// Priority exclusions can close only through hunting or explicit review.
pub fn is_exclusion(u: &Unit) -> bool {
    [
        "tests:excluded",
        "docs:excluded",
        "data:excluded",
        "assets:excluded",
        "vendored:excluded",
    ]
    .contains(&u.id.as_str())
        || u.extra.contains_key("excluded_count")
}

/// Inventory omissions must be explicitly resolved just like exclusions.
pub fn is_inventory_gap(u: &Unit) -> bool {
    u.id.starts_with("inventory:") || u.extra.contains_key("inventory_gap_reason")
}

impl Unit {
    pub fn new(id: &str, surface: &str, attack_classes: &[&str], status: &str) -> Unit {
        Unit {
            id: id.into(),
            surface: surface.into(),
            attack_classes: attack_classes.iter().map(|s| s.to_string()).collect(),
            status: status.into(),
            ..Unit::default()
        }
    }

    fn has_note(&self) -> bool {
        fn normalized(s: &str) -> impl Iterator<Item = char> + '_ {
            s.chars()
                .filter(|c| !c.is_whitespace())
                .flat_map(char::to_lowercase)
        }
        self.note.as_deref().is_some_and(|note| {
            !note.trim().is_empty()
                && self
                    .description
                    .as_deref()
                    .is_none_or(|description| !normalized(note).eq(normalized(description)))
        })
    }
}

/// Evidence cites a path when it is the path alone or the path followed by a
/// line reference or explanation, as in `docs/a.md:3-9 sample only`.
fn cites(evidence: &str, path: &str) -> bool {
    let (evidence, path) = (evidence.trim(), path.trim());
    evidence.strip_prefix(path).is_some_and(|rest| {
        rest.is_empty() || rest.starts_with(':') || rest.starts_with(char::is_whitespace)
    })
}

/// Rule violations for one unit, without the "units[i]" prefix.
fn unit_errors(u: &Unit) -> Vec<String> {
    let mut errors = Vec::new();
    if u.surface.trim().is_empty() {
        errors.push("surface is empty".into());
    }
    if !STATUSES.contains(&u.status.as_str()) {
        errors.push(format!(
            "status '{}' is not one of {}",
            u.status,
            STATUSES.join(", ")
        ));
    }
    if u.status == "covered" && u.evidence.iter().all(|e| e.trim().is_empty()) {
        errors.push("covered requires at least one evidence reference".into());
    }
    if is_exclusion(u) && u.status == "out_of_scope" {
        let reason = u
            .note
            .as_deref()
            .unwrap_or("")
            .trim()
            .strip_prefix("reviewed, not security relevant:");
        if reason.is_none_or(|r| r.trim().is_empty()) {
            errors
                .push("excluded files require 'reviewed, not security relevant: <reason>'".into());
        }
        let sampled = u.extra.get("excluded_paths").and_then(|v| v.as_array());
        if !sampled.is_some_and(|paths| {
            paths
                .iter()
                .filter_map(|v| v.as_str())
                .any(|path| !path.trim().is_empty() && u.evidence.iter().any(|e| cites(e, path)))
        }) {
            errors.push(
                "excluded files require evidence citing at least one sampled excluded_paths path"
                    .into(),
            );
        }
    }
    if NEEDS_NOTE.contains(&u.status.as_str()) && !u.has_note() {
        errors.push(format!("{} requires a note giving the reason", u.status));
    }
    errors.extend(crate::mapping::unit_errors(u));
    errors
}

/// Every structural and transition rule violation in the ledger.
pub fn validate_ledger(ledger: &Ledger) -> Vec<String> {
    let mut errors = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (i, u) in ledger.units.iter().enumerate() {
        if u.id.trim().is_empty() {
            errors.push(format!("units[{i}]: id is empty"));
            continue;
        }
        if !seen.insert(u.id.as_str()) {
            errors.push(format!("units[{i}] '{}': duplicate unit id", u.id));
        }
        for e in unit_errors(u) {
            errors.push(format!("units[{i}] '{}': {e}", u.id));
        }
    }
    errors.extend(crate::mapping::partition_errors(ledger));
    errors
}

/// Add a unit. Fails on a duplicate id or an unknown status.
pub fn add_unit(ledger: &mut Ledger, unit: Unit) -> Result<(), String> {
    if unit.id.trim().is_empty() {
        return Err("unit id is empty".into());
    }
    if ledger.units.iter().any(|u| u.id == unit.id) {
        return Err(format!("ledger unit already exists: {}", unit.id));
    }
    let errors = unit_errors(&unit);
    if !errors.is_empty() {
        return Err(format!("{}: {}", unit.id, errors.join("; ")));
    }
    let mut trial = ledger.clone();
    trial.units.push(unit);
    let errors = crate::mapping::partition_errors(&trial);
    if !errors.is_empty() {
        return Err(errors.join("; "));
    }
    *ledger = trial;
    Ok(())
}

/// Move a unit to `status`, appending evidence and replacing the note when
/// given. The change is applied only if the resulting unit obeys the rules.
pub fn set_status(
    ledger: &mut Ledger,
    id: &str,
    status: &str,
    evidence: &[String],
    note: Option<&str>,
) -> Result<(), String> {
    let position = ledger
        .units
        .iter()
        .position(|u| u.id == id)
        .ok_or_else(|| format!("ledger unit not found: {id}"))?;
    let unit = &ledger.units[position];
    let mut next = unit.clone();
    next.status = status.into();
    for e in evidence {
        let e = e.trim();
        if !e.is_empty() && !next.evidence.iter().any(|x| x == e) {
            next.evidence.push(e.to_string());
        }
    }
    if let Some(n) = note {
        next.note = Some(n.trim().to_string()).filter(|n| !n.is_empty());
    }
    let errors = unit_errors(&next);
    if !errors.is_empty() {
        return Err(format!("{id}: {}", errors.join("; ")));
    }
    let mut trial = ledger.clone();
    trial.units[position] = next;
    let errors = crate::mapping::partition_errors(&trial);
    if !errors.is_empty() {
        return Err(errors.join("; "));
    }
    *ledger = trial;
    Ok(())
}

impl Unit {
    pub(crate) fn blocked_reason(&self) -> Option<String> {
        let reason = self.note.as_deref()?;
        let label = self
            .description
            .as_ref()
            .map(|d| format!(" ({d})"))
            .unwrap_or_default();
        Some(format!("blocked unit {}{label}: {reason}", self.id))
    }

    pub fn coverage_label(&self) -> String {
        let mut line = format!("{}: {}", self.status, self.id);
        if let Some(count) = self.extra.get("excluded_count") {
            line.push_str(&format!(" ({count} excluded files)"));
            if let Some(paths) = self.extra.get("excluded_paths").and_then(|v| v.as_array()) {
                let paths: Vec<_> = paths.iter().filter_map(|v| v.as_str()).collect();
                line.push_str(&format!(
                    ", first {} sorted paths: {}",
                    paths.len(),
                    paths.join(", ")
                ));
            }
        }
        if !self.evidence.is_empty() {
            line.push_str(&format!(" ({} evidence)", self.evidence.len()));
        }
        if let Some(description) = &self.description {
            line.push_str(&format!(" ({description})"));
        }
        line
    }

    pub fn coverage_line(&self) -> String {
        let mut line = self.coverage_label();
        if let Some(n) = self
            .note
            .as_deref()
            .map(str::trim)
            .filter(|n| !n.is_empty())
        {
            line.push_str(&format!(", note: {n}"));
        }
        line
    }
}
