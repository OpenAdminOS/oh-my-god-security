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

// Require complete, ordered ranges. Never infer a fix from a different branch,
// an explicit version list, a last_affected event, or an unknown comparator.
fn fixes(p: &PackageIdentity, v: &Value) -> Option<(Vec<String>, Option<String>)> {
    let parse = |s: &str| version(&p.ecosystem, s);
    let installed = parse(&p.version)?;
    let mut fixed = BTreeMap::new();
    let mut ceiling = BTreeMap::new();
    let mut explicit = Vec::new();
    for affected in v["affected"].as_array()? {
        let package = &affected["package"];
        let name = package["name"].as_str()?;
        if package["ecosystem"].as_str()? != p.ecosystem
            || crate::sensors::OsvInventory::canonical_name(&p.ecosystem, name)
                != crate::sensors::OsvInventory::canonical_name(&p.ecosystem, &p.name)
        {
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
        if ranges.is_empty() {
            return None;
        }
        for range in ranges {
            match range["type"].as_str()? {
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

pub(crate) fn extract(package: &Value, p: &PackageIdentity, v: &Value) -> Advisory {
    let (fixed_versions, reintroduced) = fixes(p, v).unwrap_or_default();
    let severity = v["database_specific"]["severity"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| v["severity"].as_str())
        .or_else(|| {
            v["severity"]
                .as_array()?
                .iter()
                .find_map(|s| s["score"].as_str())
        });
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
        summary: bounded(v["summary"].as_str().unwrap_or_default(), 320),
        severity: bounded(severity.unwrap_or_default(), 160),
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

fn rank(hit: &SensorHit) -> u16 {
    let Some(a) = &hit.advisory else {
        return 0;
    };
    match bounded(&a.severity, 160).to_ascii_uppercase().as_str() {
        "CRITICAL" => 91,
        "HIGH" => 71,
        "MEDIUM" | "MODERATE" => 41,
        "LOW" => 2,
        "INFO" | "INFORMATIONAL" => 1,
        score => score
            .parse::<f32>()
            .ok()
            .filter(|n| (0.0..=10.0).contains(n))
            .map_or(0, |n| (n * 10.0) as u16 + 1),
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
        "{} · {} · aliases {} · {} · fixed {} · fingerprint {}",
        bounded(&a.severity, 160),
        bounded(&hit.rule, 128),
        list(&a.aliases),
        bounded(&a.summary, 320),
        list(&a.fixed_versions),
        bounded(&hit.fingerprint, 64)
    )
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
        hits.sort_by_key(|h| (std::cmp::Reverse(rank(h)), &h.rule));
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
