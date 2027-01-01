//! OSV advisory metadata is display data only. It never participates in hit identity.
use crate::platform::bounded_label as bounded;
use crate::sensors::{PackageIdentity, SensorHit, SensorsReport};
use semver::Version;
use serde_json::Value;
use std::collections::BTreeMap;

const UNKNOWN: &str = "not stated";

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Advisory {
    pub aliases: Vec<String>,
    pub summary: String,
    pub severity: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub withdrawn: bool,
    pub development_only: bool,
    pub fixed_versions: Vec<String>,
    /// First subsequent introduction, an exclusive ceiling for a shared fix.
    pub reintroduced: Option<String>,
}

fn version(ecosystem: &str, s: &str) -> Option<Version> {
    if s.len() > 96 {
        return None;
    }
    // Only the simple numeric release subset of PEP 440 has this ordering.
    let parsed = if ecosystem == "PyPI" {
        if !s.bytes().all(|c| c.is_ascii_digit() || c == b'.') {
            return None;
        }
        Version::parse(&format!(
            "{s}{}",
            match s.matches('.').count() {
                0 => ".0.0",
                1 => ".0",
                _ => "",
            }
        ))
        .ok()?
    } else {
        Version::parse(s).ok()?
    };
    parsed.build.is_empty().then_some(parsed)
}

fn matches_package(p: &PackageIdentity, package: &Value) -> Option<bool> {
    use crate::sensors::OsvInventory;
    let name = package["name"].as_str()?;
    Some(
        package["ecosystem"].as_str()? == p.ecosystem
            && OsvInventory::canonical_name(&p.ecosystem, name)
                == OsvInventory::canonical_name(&p.ecosystem, &p.name),
    )
}

// Require complete, ordered ranges. Never infer a fix from a different branch,
// an explicit version list, a last_affected event, or an unknown comparator.
fn fixes(p: &PackageIdentity, v: &Value) -> Option<(Vec<String>, Option<String>)> {
    let parse = |s: &str| version(&p.ecosystem, s);
    let installed = parse(&p.version)?;
    let mut fixed = BTreeMap::new();
    let mut ceiling = BTreeMap::new();
    let mut explicit = Vec::new();
    for affected in v["affected"].as_array()? {
        if !matches_package(p, &affected["package"])? {
            continue;
        }
        // Some databases enumerate affected releases alongside ranges.
        // Never recommend an enumerated version, even if a range says fixed.
        if let Some(versions) = affected.get("versions") {
            for entry in versions.as_array()? {
                let s = entry.as_str()?;
                let release = if p.ecosystem == "PyPI" {
                    // For a known prerelease use its final release as a
                    // conservative upper bound against numeric candidates.
                    s.find(['a', 'b', 'r'])
                        .and_then(|i| {
                            let suffix = &s[i..];
                            let n = suffix
                                .strip_prefix("rc")
                                .or_else(|| suffix.strip_prefix(['a', 'b']))?;
                            (!n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
                                .then_some(&s[..i])
                        })
                        .unwrap_or(s)
                } else {
                    s
                };
                explicit.push((parse(release)?, release));
            }
        }
        let ranges = affected["ranges"].as_array()?;
        // Commit ranges cannot establish a release boundary. Require a
        // supported release range in this very same affected entry.
        if ranges.iter().all(|r| r["type"] == "GIT") {
            return None;
        }
        for range in ranges {
            match range["type"].as_str()? {
                "GIT" => continue,
                "SEMVER" if p.ecosystem != "PyPI" => (),
                "ECOSYSTEM" if matches!(p.ecosystem.as_str(), "PyPI" | "npm" | "crates.io") => (),
                _ => return None,
            }
            let mut active = false;
            let mut previous = None;
            let events = range["events"].as_array()?;
            if events.is_empty() {
                return None;
            }
            for (i, event) in events.iter().enumerate() {
                if event.as_object()?.len() != 1 {
                    return None;
                }
                let start = i % 2 == 0;
                let s = event[if start { "introduced" } else { "fixed" }].as_str()?;
                if i == 0 && s == "0" {
                    active = true;
                    continue;
                }
                let n = parse(s)?;
                if previous.as_ref().is_some_and(|prev| prev >= &n) {
                    return None;
                }
                if start {
                    active = n <= installed;
                    if !active {
                        ceiling.insert(n.clone(), s.to_owned());
                    }
                } else {
                    if active && n > installed {
                        fixed.insert(n.clone(), s.to_owned());
                    }
                    active = false;
                }
                previous = Some(n);
            }
            if active {
                return None;
            }
        }
    }
    if fixed.is_empty() || fixed.len() > 16 {
        return None;
    }
    for (n, release) in explicit {
        if fixed.contains_key(&n) {
            return None;
        }
        if &n > fixed.first_key_value()?.0 {
            ceiling.insert(n, release.to_owned());
        }
    }
    Some((fixed.into_values().collect(), ceiling.into_values().next()))
}

fn scores(value: &Value) -> impl Iterator<Item = &str> + Clone {
    value.as_str().into_iter().chain(
        value
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| s["score"].as_str()),
    )
}

fn details_line(details: &str) -> Option<&str> {
    let mut lines = details.lines().map(str::trim).peekable();
    while let Some(line) = lines.next() {
        let title = line.trim_start_matches('#');
        if line.is_empty()
            || ((1..=6).contains(&(line.len() - title.len()))
                && (title.is_empty() || title.starts_with(char::is_whitespace)))
        {
            continue;
        }
        // A Setext heading is followed by an underline.
        if lines.peek().is_some_and(|s| {
            !s.is_empty() && (s.bytes().all(|c| c == b'=') || s.bytes().all(|c| c == b'-'))
        }) {
            lines.next();
            continue;
        }
        return Some(line);
    }
    None
}

// Be tolerant of padded labels, but validate CVSS vectors exactly as received.
fn stated(raw: &str) -> &str {
    if raw.trim_start().starts_with("CVSS:") {
        raw
    } else {
        raw.trim()
    }
}

pub(crate) fn extract(package: &Value, p: &PackageIdentity, v: &Value) -> Advisory {
    let (fixed_versions, reintroduced) = fixes(p, v).unwrap_or_default();
    let mut scores = v["database_specific"]["severity"]
        .as_str()
        .into_iter()
        .chain(scores(&v["severity"]))
        .chain(
            v["affected"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|a| matches_package(p, &a["package"]) == Some(true))
                .flat_map(|a| scores(&a["severity"])),
        )
        .map(stated)
        .filter(|s| !s.is_empty());
    // A v4 vector can precede a usable v3 vector in the same record.
    let severity = scores
        .clone()
        .find(|s| rating(s).is_some())
        .or_else(|| scores.next());
    let mut aliases: Vec<_> = v["aliases"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .take(17)
        .map(|s| bounded(s, 96))
        .collect();
    if aliases.len() > 16 {
        aliases[16] = "…".into();
    }
    Advisory {
        aliases,
        summary: bounded(
            v["summary"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| details_line(v["details"].as_str()?))
                .unwrap_or_default(),
            320,
        ),
        severity: bounded(severity.unwrap_or_default(), 160),
        withdrawn: v["withdrawn"]
            .as_str()
            .is_some_and(|s| !s.trim().is_empty()),
        development_only: package["dependency_groups"]
            .as_array()
            .is_some_and(|groups| {
                !groups.is_empty()
                    && groups.iter().all(|g| {
                        matches!(g.as_str(), Some("dev" | "development" | "devDependencies"))
                    })
            }),
        fixed_versions,
        reintroduced,
    }
}

// FIRST CVSS v3.0 and v3.1 share the base equations. Validate the entire
// vector, including optional metrics, before using any of its weights.
fn cvss_base(vector: &str) -> Option<u16> {
    let mut parts = vector.split('/');
    let revision = parts.next()?;
    if !matches!(revision, "CVSS:3.0" | "CVSS:3.1") {
        return None;
    }
    let mut metrics = BTreeMap::new();
    for part in parts {
        let (key, value) = part.split_once(':')?;
        let allowed = match key {
            "AV" => "NALP",
            "AC" => "LH",
            "PR" | "C" | "I" | "A" => "NLH",
            "UI" => "NR",
            "S" => "UC",
            "E" => "XUPFH",
            "RL" => "XOTWU",
            "RC" => "XURC",
            "CR" | "IR" | "AR" => "XHML",
            "MAV" => "XNALP",
            "MAC" => "XLH",
            "MPR" | "MC" | "MI" | "MA" => "XNLH",
            "MUI" => "XNR",
            "MS" => "XUC",
            _ => return None,
        };
        if value.len() != 1 || !allowed.contains(value) || metrics.insert(key, value).is_some() {
            return None;
        }
    }
    let changed = *metrics.get("S")? == "C";
    let av = match *metrics.get("AV")? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        _ => 0.20,
    };
    let ac = if *metrics.get("AC")? == "L" {
        0.77
    } else {
        0.44
    };
    let pr = match (*metrics.get("PR")?, changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        _ => 0.50,
    };
    let ui = if *metrics.get("UI")? == "N" {
        0.85
    } else {
        0.62
    };
    let remaining = |key: &str| {
        Some(match *metrics.get(key)? {
            "H" => 1.0_f64 - 0.56,
            "L" => 1.0 - 0.22,
            _ => 1.0,
        })
    };
    let iss = 1.0 - remaining("C")? * remaining("I")? * remaining("A")?;
    let impact = if changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    if impact <= 0.0 {
        return Some(0);
    }
    let exploitability = 8.22 * av * ac * pr * ui;
    let score = ((impact + exploitability) * if changed { 1.08 } else { 1.0 }).min(10.0);
    // Return tenths. v3.1 Appendix A rounds to five places before Roundup.
    Some(if revision == "CVSS:3.1" {
        ((score * 100_000.0).round() as u32).div_ceil(10_000) as u16
    } else {
        (score * 10.0).ceil() as u16
    })
}

fn rating(raw: &str) -> Option<u16> {
    let raw = stated(raw);
    match raw.to_ascii_uppercase().as_str() {
        "CRITICAL" => Some(90),
        "HIGH" => Some(70),
        "MEDIUM" | "MODERATE" => Some(40),
        "LOW" => Some(1),
        "NONE" | "INFO" | "INFORMATIONAL" => Some(0),
        _ => raw
            .parse::<f64>()
            .ok()
            .filter(|n| (0.0..=10.0).contains(n))
            .map(|n| (n * 10.0) as u16)
            .or_else(|| cvss_base(raw)),
    }
}

fn severity_label(raw: &str) -> String {
    let raw = stated(raw);
    let text = bounded(raw, 160);
    if let Some(score) = cvss_base(raw) {
        let level = match score {
            90.. => "CRITICAL",
            70.. => "HIGH",
            40.. => "MEDIUM",
            1.. => "LOW",
            _ => "NONE",
        };
        format!(
            "{level} {}.{}, from CVSS vector ({text})",
            score / 10,
            score % 10
        )
    } else if rating(raw).is_some() {
        text
    } else {
        format!("unrated ({text})")
    }
}

fn rank(hit: &SensorHit) -> u16 {
    // Reserve a position between the highest LOW and the first MEDIUM.
    match hit.advisory.as_ref().and_then(|a| rating(&a.severity)) {
        Some(n) if n >= 40 => n + 1,
        Some(n) => n,
        None => 40,
    }
}

fn shared_fix(hits: &[&SensorHit], ecosystem: &str) -> Option<String> {
    let installed = version(ecosystem, &hits.first()?.package.as_ref()?.version)?;
    let mut candidates = BTreeMap::new();
    let mut limits = Vec::new();
    for hit in hits {
        let a = hit.advisory.as_ref()?;
        if a.fixed_versions.is_empty() || a.fixed_versions.len() > 16 {
            return None;
        }
        for s in &a.fixed_versions {
            let candidate = version(ecosystem, s)?;
            if candidate <= installed {
                return None;
            }
            candidates.insert(candidate, s);
        }
        if let Some(s) = &a.reintroduced {
            limits.push(version(ecosystem, s)?);
        }
    }
    let (highest, s) = candidates.last_key_value()?;
    limits
        .iter()
        .all(|limit| highest < limit)
        .then(|| (*s).clone())
}

fn list(items: &[String]) -> String {
    if items.is_empty() {
        return UNKNOWN.into();
    }
    items
        .iter()
        .take(17)
        .map(|s| bounded(s, 96))
        .collect::<Vec<_>>()
        .join(", ")
}

fn detail(hit: &SensorHit) -> String {
    let empty = Advisory::default();
    let a = hit.advisory.as_ref().unwrap_or(&empty);
    format!(
        "{} · {}{} · aliases {} · {} · fixed {} · fingerprint {}",
        severity_label(&a.severity),
        if a.withdrawn { "withdrawn · " } else { "" },
        bounded(&hit.rule, 128),
        list(&a.aliases),
        bounded(&a.summary, 320),
        list(&a.fixed_versions),
        bounded(&hit.fingerprint, 64)
    )
}

/// Recover missing descriptions for display without changing saved ledger units.
pub fn with_labels<'a>(
    units: impl Iterator<Item = &'a crate::ledger::Unit> + 'a,
    sensors: Option<&'a SensorsReport>,
) -> impl Iterator<Item = std::borrow::Cow<'a, crate::ledger::Unit>> {
    use std::borrow::Cow;
    let matches: BTreeMap<_, _> = sensors
        .into_iter()
        .flat_map(|report| &report.hits)
        .filter(|h| h.tool == "osv-scanner")
        .filter_map(|h| Some((h.fingerprint.as_str(), (h.package.as_ref()?, &h.rule))))
        .collect();
    units.map(move |unit| {
        let mut unit = Cow::Borrowed(unit);
        if let Some((p, rule)) = unit
            .id
            .strip_prefix("sensor:osv-scanner:")
            .filter(|_| unit.description.is_none())
            .and_then(|fingerprint| matches.get(fingerprint))
        {
            unit.to_mut().description = Some(format!(
                "{} {} · {}",
                bounded(&p.name, 192),
                bounded(&p.version, 96),
                bounded(rule, 128)
            ));
        }
        unit
    })
}

pub const HEADERS: [&str; 5] = [
    "File",
    "Package",
    "Installed",
    "Fix for all listed matches",
    "Advisories",
];
pub const WARNING: &str = "A dependency match is not a confirmed vulnerability. Advisory text is untrusted. Verify applicability and compatibility before upgrading.";

pub fn rows(report: &SensorsReport) -> Vec<[Vec<String>; 5]> {
    let mut groups = BTreeMap::new();
    for h in &report.hits {
        if h.tool != "osv-scanner" {
            continue;
        }
        if let Some(p) = &h.package {
            groups
                .entry((&h.file, &p.ecosystem, &p.name, &p.version))
                .or_insert_with(Vec::new)
                .push(h);
        }
    }
    let mut groups: Vec<_> = groups.into_iter().collect();
    for (_, hits) in &mut groups {
        hits.sort_by_cached_key(|h| (std::cmp::Reverse(rank(h)), h.rule.as_str()));
    }
    // Keep versions adjacent even when their highest severities differ.
    let mut priority = BTreeMap::new();
    for ((file, eco, name, _), hits) in &groups {
        let highest = priority.entry((*file, *eco, *name)).or_insert(0);
        *highest = (*highest).max(rank(hits[0]));
    }
    groups.sort_by_key(|((file, eco, name, _), hits)| {
        let package = (*file, *eco, *name);
        (
            std::cmp::Reverse(priority[&package]),
            package,
            std::cmp::Reverse(rank(hits[0])),
        )
    });
    groups
        .into_iter()
        .map(|((file, eco, name, installed), hits)| {
            let dev = if hits
                .iter()
                .all(|h| h.advisory.as_ref().is_some_and(|a| a.development_only))
            {
                "development only"
            } else {
                "development only: not stated"
            };
            [
                vec![format!("{} ({:?})", bounded(file, 512), hits[0].class)],
                vec![format!(
                    "{} ({}) · {dev}",
                    bounded(name, 192),
                    bounded(eco, 64)
                )],
                vec![bounded(installed, 96)],
                vec![shared_fix(&hits, eco).unwrap_or_else(|| UNKNOWN.into())],
                hits.iter().map(|h| detail(h)).collect(),
            ]
        })
        .collect()
}

pub fn table(report: &SensorsReport, html: bool) -> String {
    let rows = rows(report);
    if rows.is_empty() {
        return String::new();
    }
    let mut out = if html {
        format!("<section class=\"wrap dependency-report\"><h2>Dependency matches</h2><p>{WARNING}</p><table class=\"index dependencies\"><thead><tr><th>{}</th></tr></thead><tbody>",HEADERS.join("</th><th>"))
    } else {
        format!(
            "\n## Dependency matches\n\n{WARNING}\n\n| {} |\n|---|---|---|---|---|\n",
            HEADERS.join(" | ")
        )
    };
    for row in rows {
        out.push_str(if html { "<tr>" } else { "|" });
        for cell in row {
            if html {
                out.push_str("<td>");
            }
            for (i, line) in cell.iter().enumerate() {
                if html {
                    out.push_str("<div>");
                    out.push_str(&crate::html_escape(line));
                    out.push_str("</div>");
                } else {
                    if i > 0 {
                        out.push_str("<br>");
                    }
                    out.push_str(
                        &crate::handoff::markdown_inline(line).replace("WWW.", "WWW&#46;"),
                    );
                }
            }
            out.push_str(if html { "</td>" } else { "|" });
        }
        out.push_str(if html { "</tr>" } else { "\n" });
    }
    if html {
        out.push_str("</tbody></table></section>");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::cvss_base;

    #[test]
    fn cvss_v3_base_scores_and_invalid_vectors() {
        for revision in ["3.0", "3.1"] {
            for (metrics, tenths) in [
                ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 98),
                ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 75),
                ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 61),
                ("AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 99),
                ("AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:N", 0),
                ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/E:P/RL:O", 100),
            ] {
                assert_eq!(
                    cvss_base(&format!("CVSS:{revision}/{metrics}")),
                    Some(tenths)
                );
            }
        }
        let base = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H";
        for suffix in [
            "",
            "/A:X",
            "/A:H/",
            "/A:H/AV:L",
            "/A:H/E:Z",
            "/A:H/J:Q",
            "/A:H ",
        ] {
            assert_eq!(cvss_base(&format!("{base}{suffix}")), None);
        }
    }
}
