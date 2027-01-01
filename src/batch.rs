//! Batch reviews of many repositories: strict repository URL parsing for the
//! clone step, and a deterministic offline index across the runs.

use crate::html_escape;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// A repository URL that passed validation, split into its safe parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoUrl {
    pub url: String,
    pub host: String,
    pub owner: String,
    pub name: String,
}

fn safe_segment(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && !s.starts_with('-')
        && !s.starts_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

/// Accept only `https://<host>/<owner>/<name>[.git][/]`. Everything that
/// could reach git as an option, a local path, another transport, embedded
/// credentials, or a path traversal is refused.
pub fn parse_repo_url(raw: &str) -> Result<RepoUrl, String> {
    let url = raw.trim();
    let bad = |why: &str| Err(format!("refusing repository URL '{url}': {why}"));
    let Some(rest) = url.strip_prefix("https://") else {
        return bad("only https:// URLs are accepted");
    };
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return bad("whitespace or control characters");
    }
    if rest.contains(['?', '#', '@', '%', '\\']) {
        return bad("credentials, queries, fragments, and escapes are not accepted");
    }
    let mut parts = rest.trim_end_matches('/').split('/');
    let host = parts.next().unwrap_or_default().to_ascii_lowercase();
    let owner = parts.next().unwrap_or_default().to_string();
    let name = parts.next().unwrap_or_default();
    if parts.next().is_some() {
        return bad("expected https://<host>/<owner>/<name>");
    }
    // A domain name with an alphabetic top-level label: this rejects IP
    // literals (no reaching an internal address by number), bare hostnames
    // such as localhost, and ports.
    let labels: Vec<&str> = host.split('.').collect();
    let host_ok = labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && labels
            .last()
            .is_some_and(|tld| tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()));
    if !host_ok {
        return bad("host must be a domain name, not an IP address or bare hostname");
    }
    // Names that resolve locally rather than through public DNS.
    const LOCAL_NAMES: [&str; 8] = [
        "localhost",
        "local",
        "localdomain",
        "internal",
        "intranet",
        "lan",
        "home",
        "arpa",
    ];
    if labels.contains(&"localhost") || labels.last().is_some_and(|tld| LOCAL_NAMES.contains(tld)) {
        return bad("special-use and local host names are not accepted");
    }
    let name = name.strip_suffix(".git").unwrap_or(name).to_string();
    if !safe_segment(&owner) || !safe_segment(&name) {
        return bad("owner and name may use letters, digits, '.', '_', '-' only");
    }
    Ok(RepoUrl {
        url: url.to_string(),
        host,
        owner,
        name,
    })
}

/// Every address `host` resolves to for HTTPS, refusing the host if any of
/// them is not publicly routable. The clone is pinned to these addresses so a
/// second lookup cannot move it elsewhere.
pub fn public_addresses(host: &str) -> Result<Vec<std::net::IpAddr>, String> {
    use std::net::ToSocketAddrs;
    let mut addrs: Vec<std::net::IpAddr> = Vec::new();
    #[cfg(debug_assertions)]
    if let Some(fixed) = std::env::var("OMGS_TEST_RESOLVE")
        .ok()
        .and_then(|v| v.strip_prefix(&format!("{host}=")).map(str::to_string))
    {
        addrs.push(
            fixed
                .parse()
                .map_err(|_| "invalid OMGS_TEST_RESOLVE address")?,
        );
    }
    if addrs.is_empty() {
        addrs = (host, 443)
            .to_socket_addrs()
            .map_err(|e| format!("cannot resolve {host}: {e}"))?
            .map(|a| a.ip())
            .collect();
    }
    addrs.sort();
    addrs.dedup();
    if addrs.is_empty() {
        return Err(format!("cannot resolve {host}: no addresses"));
    }
    if let Some(bad) = addrs.iter().find(|ip| !is_public(ip)) {
        return Err(format!(
            "refusing {host}: it resolves to the non-public address {bad}"
        ));
    }
    Ok(addrs)
}

/// Publicly routable unicast addresses only: loopback, private, link-local,
/// shared, documentation, benchmarking, multicast and reserved ranges are
/// refused, including IPv4 addresses embedded in IPv6.
pub fn is_public(ip: &std::net::IpAddr) -> bool {
    use std::net::{IpAddr, Ipv4Addr};
    fn v4(ip: &Ipv4Addr) -> bool {
        let [a, b, c, _] = ip.octets();
        !(a == 0
            || a == 10
            || a == 127
            || (a == 100 && (64..128).contains(&b))
            || (a == 169 && b == 254)
            || (a == 172 && (16..32).contains(&b))
            || (a == 192 && b == 0 && (c == 0 || c == 2))
            || (a == 192 && b == 88 && c == 99)
            || (a == 192 && b == 168)
            || (a == 198 && (18..20).contains(&b))
            || (a == 198 && b == 51 && c == 100)
            || (a == 203 && b == 0 && c == 113)
            || a >= 224)
    }
    match ip {
        IpAddr::V4(ip) => v4(ip),
        IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return v4(&mapped);
            }
            let s = ip.segments();
            // Only global unicast (2000::/3) is public. Inside it, IETF
            // protocol assignments (2001::/23, including Teredo and
            // benchmarking), documentation (2001:db8::/32), 6to4 (2002::/16)
            // and 3ff0::/12 (documentation 3fff::/20, the retired 6bone
            // 3ffe::/16 and unallocated space) are refused. Translation
            // prefixes such as 64:ff9b::/96 lie outside 2000::/3.
            s[0] & 0xe000 == 0x2000
                && !(s[0] == 0x2001 && s[1] < 0x0200)
                && !(s[0] == 0x2001 && s[1] == 0x0db8)
                && s[0] != 0x2002
                && s[0] & 0xfff0 != 0x3ff0
        }
    }
}

/// Repository URLs from a list file: one per line, `#` starts a comment.
pub fn read_list(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| l.split('#').next().unwrap_or_default().trim())
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BatchFile {
    #[serde(default)]
    pub created_unix: u64,
    /// Required, so a misspelled key fails instead of indexing nothing.
    pub runs: Vec<BatchRun>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BatchRun {
    pub url: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub run_dir: Option<String>,
    /// `initialized` or `failed`.
    pub status: String,
    #[serde(default)]
    pub error: Option<String>,
}

/// Parse `batch.json`, requiring a JSON object with a `runs` array of
/// objects, so a positional or misshapen file is an error.
pub fn parse_batch(text: &str) -> Result<BatchFile, String> {
    let v = crate::shape::strict_json(text)?;
    let runs = v
        .as_object()
        .and_then(|o| o.get("runs"))
        .and_then(|r| r.as_array())
        .ok_or("batch.json must be an object with a runs array")?;
    if runs.iter().any(|r| !r.is_object()) {
        return Err("every batch.json run must be a JSON object".into());
    }
    serde_json::from_value(v).map_err(|e| e.to_string())
}

/// Refusals stay visible even when a configured fallback successfully routes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct RefusalEvent {
    pub role: String,
    pub from: String,
    pub to: Option<String>,
    pub reason: Option<String>,
}
impl RefusalEvent {
    fn description(&self) -> String {
        format!(
            "{}: {} refused; next {}; reason {}",
            self.role,
            self.from,
            self.to.as_deref().unwrap_or("none"),
            self.reason.as_deref().unwrap_or("not recorded")
        )
    }
}

/// What the index shows for one run, gathered from its run directory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunSummary {
    pub url: String,
    /// Link to the run's REPORT.html relative to the index, when it exists.
    pub report_href: Option<String>,
    pub state: String,
    pub confirmed: usize,
    pub needs_validation: usize,
    pub rejected: usize,
    /// Critic gaps, blocked units, init errors, and exhausted model routes.
    pub blockers: Vec<String>,
    pub agent_calls: Option<u64>,
    pub budget: Option<String>,
    pub reroutes: usize,
    pub refusal_events: Vec<RefusalEvent>,
}

/// The run metadata fields the index reads must have their documented
/// types; a wrong type is an error, never a silently empty value.
pub fn check_meta_types(meta: &serde_json::Map<String, serde_json::Value>) -> Result<(), String> {
    use serde_json::Value;
    let wrong = |k: &str| Err(format!("{k} has the wrong type"));
    match meta.get("run_status") {
        None | Some(Value::String(_)) => {}
        _ => return wrong("run_status"),
    }
    crate::runmeta::check_numeric_fields(meta)?;
    match meta.get("reroutes") {
        None => {}
        Some(Value::Array(a)) if a.iter().all(|r| r.is_object()) => {}
        _ => return wrong("reroutes"),
    }
    match meta.get("blockers") {
        None => {}
        Some(Value::Array(a)) if a.iter().all(|b| b.is_string()) => {}
        _ => return wrong("blockers"),
    }
    match meta.get("models") {
        None => {}
        Some(Value::Object(m)) if m.values().all(|v| v.is_string()) => {}
        _ => return wrong("models"),
    }
    if let Some(Value::Array(list)) = meta.get("reroutes") {
        for r in list {
            let field_ok = |k: &str, null_ok: bool| match r.get(k) {
                Some(Value::String(_)) => true,
                Some(Value::Null) | None => null_ok,
                _ => false,
            };
            if !(field_ok("role", false)
                && field_ok("from", false)
                && field_ok("to", true)
                && field_ok("reason", true))
            {
                return wrong("reroutes entry");
            }
        }
    }
    Ok(())
}

/// Summarize one run directory. A file that is absent leaves its fields
/// empty and says so in `blockers`, so a half-finished run is visible; a file
/// that exists but is malformed is an error, so the index never shows a
/// clean row for a run whose evidence could not be read.
pub fn summarize(run: &BatchRun, index_dir: &Path) -> Result<RunSummary, String> {
    match run.run_dir.as_deref() {
        Some(dir) => crate::runmeta::with_lock(Path::new(dir), || summarize_locked(run, index_dir)),
        None => summarize_locked(run, index_dir),
    }
}

/// Caller holds every input run lock until the index is written.
pub fn summarize_locked(run: &BatchRun, index_dir: &Path) -> Result<RunSummary, String> {
    let mut s = RunSummary {
        url: run.url.clone(),
        state: run.status.clone(),
        ..RunSummary::default()
    };
    if let Some(e) = &run.error {
        s.blockers.push(format!("init failed: {e}"));
    }
    let Some(dir) = run.run_dir.as_deref().map(Path::new) else {
        return Ok(s);
    };
    let at = |name: &str, e: String| format!("{}: {name}: {e}", dir.display());
    let view = crate::review::View::load_locked(dir)?;
    if !view.saved.is_empty() {
        let meta = &view.saved;
        check_meta_types(meta).map_err(|e| at(crate::runmeta::FILE, e))?;
        s.budget = view.budget.clone();
        s.agent_calls = meta.get("agent_calls_used").and_then(|v| v.as_u64());
        s.reroutes = meta
            .get("reroutes")
            .and_then(|v| v.as_array())
            .map_or(0, |a| a.len());
        if let Some(events) = meta.get("reroutes").and_then(|v| v.as_array()) {
            s.refusal_events = events
                .iter()
                .cloned()
                .map(serde_json::from_value)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("invalid refusal history: {e}"))?;
        }
    }
    if dir.join("REPORT.html").is_file() {
        s.report_href = dir
            .strip_prefix(index_dir)
            .ok()
            .map(|rel| format!("{}/REPORT.html", rel.to_string_lossy()));
    }
    s.confirmed = view.confirmed;
    s.needs_validation = view.needs_validation;
    s.rejected = view.rejected;
    s.state = if view.complete() {
        view.meta.complete_label()
    } else if s.state == "failed" {
        "failed"
    } else {
        "partial"
    }
    .into();
    s.blockers.extend(view.reasons);
    Ok(s)
}

pub fn render_index_markdown(runs: &[RunSummary]) -> String {
    let mut out = String::from("# OMGS batch index\n\n");
    let total = |f: fn(&RunSummary) -> usize| runs.iter().map(f).sum::<usize>();
    out.push_str(&format!(
        "Repositories: {}\nConfirmed: {}\nNeeds validation: {}\nRejected: {}\nAgent calls: {}\n\n",
        runs.len(),
        total(|r| r.confirmed),
        total(|r| r.needs_validation),
        total(|r| r.rejected),
        agent_total(runs)
    ));
    out.push_str("| Repository | State | Confirmed | Needs validation | Rejected | Agent calls | Cumulative budget | Reroutes | Refusals and provider blocks | Blockers |\n| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n");
    for r in runs {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
            md_cell(&r.url),
            md_cell(&r.state),
            r.confirmed,
            r.needs_validation,
            r.rejected,
            r.agent_calls
                .map_or("not recorded".into(), |n| n.to_string()),
            md_cell(r.budget.as_deref().unwrap_or("not recorded")),
            r.reroutes,
            md_cell(
                &r.refusal_events
                    .iter()
                    .map(RefusalEvent::description)
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
            if r.blockers.is_empty() {
                "none".to_string()
            } else {
                md_cell(&r.blockers.join("; "))
            }
        ));
    }
    out
}

fn agent_total(runs: &[RunSummary]) -> String {
    if runs.iter().any(|r| r.agent_calls.is_none()) {
        let known: u64 = runs.iter().filter_map(|r| r.agent_calls).sum();
        format!("{known} recorded, some runs not recorded")
    } else {
        runs.iter()
            .filter_map(|r| r.agent_calls)
            .sum::<u64>()
            .to_string()
    }
}

/// A Markdown table cell: escaped so target-derived text cannot break the
/// row or inject a link.
fn md_cell(s: &str) -> String {
    crate::architecture::md_inline(s)
}

pub fn render_index_html(runs: &[RunSummary]) -> String {
    let mut rows = String::new();
    for r in runs {
        let repo = match &r.report_href {
            Some(href) => format!(
                "<a href=\"{}\">{}</a>",
                // A relative filesystem name can contain a colon or URL syntax.
                // Encode it as a path and force relative-link interpretation.
                html_escape(&format!(
                    "./{}",
                    href.bytes()
                        .map(|b| {
                            if b.is_ascii_alphanumeric() || b"/._-~".contains(&b) {
                                (b as char).to_string()
                            } else {
                                format!("%{b:02X}")
                            }
                        })
                        .collect::<String>()
                )),
                html_escape(&r.url)
            ),
            None => html_escape(&r.url),
        };
        let refusals = r
            .refusal_events
            .iter()
            .map(|event| format!("<li>{}</li>", html_escape(&event.description())))
            .collect::<String>();
        let refusals = if refusals.is_empty() {
            "none".into()
        } else {
            format!("<ul>{refusals}</ul>")
        };
        let blockers = if r.blockers.is_empty() {
            "none".to_string()
        } else {
            let items: String = r
                .blockers
                .iter()
                .map(|b| format!("<li>{}</li>", html_escape(b)))
                .collect();
            format!("<ul>{items}</ul>")
        };
        rows.push_str(&format!(
            "<tr><td>{repo}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{refusals}</td><td>{blockers}</td></tr>",
            html_escape(&r.state),
            r.confirmed,
            r.needs_validation,
            r.rejected,
            r.agent_calls
                .map_or("not recorded".into(), |n| n.to_string()),
            html_escape(r.budget.as_deref().unwrap_or("not recorded")),
            r.reroutes,
        ));
    }
    let total = |f: fn(&RunSummary) -> usize| runs.iter().map(f).sum::<usize>();
    format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><meta name=\"color-scheme\" content=\"light dark\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\"><title>OMGS batch index</title><style>{CSS}</style></head><body><main><h1>OMGS batch index</h1><p class=\"lede\">{} repositories: {} confirmed, {} needs validation, {} rejected. Agent calls: {}.</p><table><thead><tr><th scope=\"col\">Repository</th><th scope=\"col\">State</th><th scope=\"col\">Confirmed</th><th scope=\"col\">Needs validation</th><th scope=\"col\">Rejected</th><th scope=\"col\">Agent calls</th><th scope=\"col\">Cumulative budget</th><th scope=\"col\">Reroutes</th><th scope=\"col\">Refusals and provider blocks</th><th scope=\"col\">Blockers</th></tr></thead><tbody>{rows}</tbody></table><p class=\"note\">Generated by omgs {} from each run directory. This page loads no external resources and runs no scripts.</p></main></body></html>\n",
        runs.len(),
        total(|r| r.confirmed),
        total(|r| r.needs_validation),
        total(|r| r.rejected),
        html_escape(&agent_total(runs)),
        html_escape(env!("CARGO_PKG_VERSION")),
    )
}

const CSS: &str = ":root{color-scheme:light dark;--bg:#f6f6f4;--surface:#fff;--text:#18181b;--muted:#4f4f57;--line:#deded9;--link:#1d4ed8}@media (prefers-color-scheme:dark){:root{--bg:#111113;--surface:#18181b;--text:#ececef;--muted:#b4b4bc;--line:#2e2e34;--link:#9ab8ff}}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.6 system-ui,-apple-system,\"Segoe UI\",Roboto,sans-serif}main{max-width:1100px;margin:0 auto;padding:32px 24px}h1{margin:0 0 8px;font-size:24px}a{color:var(--link)}.lede{color:var(--muted)}table{width:100%;border-collapse:collapse;background:var(--surface);border:1px solid var(--line);font-size:14px}th,td{text-align:left;vertical-align:top;padding:8px 10px;border-top:1px solid var(--line);overflow-wrap:anywhere}th{font-size:12px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted)}td ul{margin:0;padding-left:18px}.note{margin-top:16px;font-size:13px;color:var(--muted)}";
