//! Target access, committed base policy and deterministic proof gate.
use crate::contract::{Contract, Rule, Target, TargetKind, TargetScope};
use crate::model::{Severity, Verdict};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

/// The pinned authorization. A directory needed only to reach an include
/// may be traversed but cannot itself be requested as an execution input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    spec: TargetScope,
    root: PathBuf,
    contracted: bool,
}

impl Rule {
    fn path(&self) -> Option<&Path> {
        match self {
            Self::Repo {} => None,
            Self::File { path } | Self::Path { path } => Some(Path::new(path)),
        }
    }
    fn matches(&self, p: &Path) -> bool {
        match self {
            Self::Repo {} => true,
            Self::File { path } => p == Path::new(path),
            Self::Path { path } => p.starts_with(path),
        }
    }
}

impl TargetScope {
    pub(crate) fn control(&self) -> String {
        let spec = serde_json::json!(self).to_string();
        format!(
            "structured target scope enforced (SHA-256 {}) {spec}",
            crate::sha256::digest(spec.as_bytes())
        )
    }
    pub(crate) fn whole_repo(&self) -> bool {
        self.exclude.is_empty() && self.include.contains(&Rule::Repo {})
    }
    fn whole(target: &Path) -> Result<Self, String> {
        let path = target
            .to_str()
            .ok_or("scope target must be UTF-8")?
            .to_owned();
        let kind = if target.is_file() {
            TargetKind::LocalExecutable
        } else if standalone(target).is_ok() {
            TargetKind::GitRepo
        } else {
            TargetKind::LocalFolder
        };
        let rule = if kind == TargetKind::LocalExecutable {
            Rule::File {
                path: target.file_name().unwrap().to_str().unwrap().into(),
            }
        } else {
            Rule::Repo {}
        };
        Ok(Self {
            target: Target { kind, path },
            include: vec![rule],
            exclude: vec![],
        })
    }
    fn validate(&self) -> Result<(), String> {
        if self.include.is_empty() || self.exclude.iter().any(|r| r.path().is_none()) {
            return Err("scope requires includes and permits repo only in include".into());
        }
        let mut seen = std::collections::BTreeSet::new();
        for r in self.include.iter().chain(&self.exclude) {
            if !seen.insert(r) {
                return Err("duplicate scope rule".into());
            }
            if let Some(path) = r.path() {
                let s = path.to_str().unwrap();
                if !relative(s) || s.contains(['*', '?']) {
                    return Err(format!("scope requires literal relative paths: {s:?}"));
                }
            }
        }
        Ok(())
    }
}

impl Scope {
    pub fn decode(value: Value) -> Result<TargetScope, String> {
        if !value["target"].is_object() {
            return Err("scope requires a target object".into());
        }
        crate::contract::decode(value)
    }
    pub fn spec(&self) -> &TargetScope {
        &self.spec
    }
    pub fn root(&self) -> &Path {
        &self.root
    }
    pub fn target(&self) -> &Path {
        Path::new(&self.spec.target.path)
    }
    pub fn executable(&self) -> bool {
        self.spec.target.kind == TargetKind::LocalExecutable
    }
    pub(crate) fn contracted(&self) -> bool {
        self.contracted
    }
    pub fn whole(target: &Path) -> Result<Self, String> {
        let target = std::fs::canonicalize(target).map_err(|e| e.to_string())?;
        Self::pin(&target, TargetScope::whole(&target)?)
    }
    pub fn pin(target: &Path, spec: TargetScope) -> Result<Self, String> {
        Self::open(target, spec, false, false)
    }
    // Verify recorded authorization without requiring a live checkout.
    pub(crate) fn recorded(
        m: &Map<String, Value>,
    ) -> Result<(Option<Contract>, Option<TargetScope>), String> {
        let contract = m
            .get("execution_contract")
            .cloned()
            .map(crate::contract::parse)
            .transpose()?;
        let saved = m
            .get("target_scope")
            .cloned()
            .map(Self::decode)
            .transpose()?;
        if let Some(c) = &contract {
            if !saved.as_ref().map_or_else(
                || c.scope.whole_repo() && c.scope.include.len() == 1,
                |s| s == &c.scope,
            ) {
                return Err("contract scope, target_scope and run target must agree".into());
            }
        }
        let spec = saved.or_else(|| contract.as_ref().map(|c| c.scope.clone()));
        if let Some(s) = &spec {
            if !Path::new(&s.target.path).is_absolute()
                || m.get("target").and_then(Value::as_str) != Some(&s.target.path)
            {
                return Err("contract scope, target_scope and run target must agree".into());
            }
            s.validate()?;
        }
        Ok((contract, spec))
    }
    pub fn for_run(m: &Map<String, Value>) -> Result<Self, String> {
        let (contract, spec) = Self::recorded(m)?;
        let target = Path::new(
            m.get("target")
                .and_then(Value::as_str)
                .ok_or("run needs target")?,
        );
        match spec {
            Some(spec) => Self::open(target, spec, true, contract.is_some()),
            None => Self::whole(target),
        }
    }
    pub(crate) fn missing(target: &Path) -> Result<bool, String> {
        match std::fs::symlink_metadata(target) {
            Ok(_) => Ok(false),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Err(e) => Err(e.to_string()),
        }
    }
    /// Only validation of retained evidence may proceed after checkout removal.
    pub(crate) fn evidence(
        m: &Map<String, Value>,
        target: Option<&Path>,
        enforced: &[String],
    ) -> Result<Option<Self>, String> {
        let (contract, spec) = Self::recorded(m)?;
        if let Some(c) = contract {
            if !enforced.contains(&c.scope.control()) {
                return Err("missing structured target scope control".into());
            }
        }
        if let Some(path) = target {
            let run_target = m.get("target").and_then(Value::as_str);
            if Self::missing(run_target.map(Path::new).unwrap_or(path))? {
                if run_target.is_some_and(|t| path.to_str() != Some(t))
                    || spec.is_some_and(|s| s.target.kind == TargetKind::LocalExecutable)
                {
                    return Err("archived proof target differs from run scope".into());
                }
                return Ok(None);
            }
        }
        Self::proof(m, target)
    }
    pub fn proof(m: &Map<String, Value>, target: Option<&Path>) -> Result<Option<Self>, String> {
        let scope = if m.contains_key("target")
            || m.contains_key("target_scope")
            || m.contains_key("execution_contract")
        {
            Self::for_run(m)?
        } else if let Some(t) = target {
            Self::whole(t)?
        } else {
            return Ok(None);
        };
        if scope.executable() {
            return Err("proofs of local_executable targets are not supported".into());
        }
        if target != Some(scope.target())
            && (scope.contracted
                || target
                    .and_then(|t| std::fs::canonicalize(t).ok())
                    .as_deref()
                    != Some(scope.target()))
        {
            return Err("proof target must match this run's target scope".into());
        }
        Ok(Some(scope))
    }
    fn open(
        target: &Path,
        spec: TargetScope,
        reopen: bool,
        contracted: bool,
    ) -> Result<Self, String> {
        spec.validate()?;
        #[cfg(windows)]
        if !matches!(target.components().next(),Some(std::path::Component::Prefix(p)) if matches!(p.kind(),std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)))
        {
            return Err("scope requires a local disk path".into());
        }
        if !target.is_absolute()
            || target.to_str() != Some(&spec.target.path)
            || std::fs::canonicalize(target)
                .map_err(|e| e.to_string())?
                .as_os_str()
                != target.as_os_str()
        {
            return Err("scope target must equal the canonical absolute target path".into());
        }
        let mut root = target.to_owned();
        match spec.target.kind {
            TargetKind::GitRepo => {
                standalone(target)?;
            }
            TargetKind::LocalFolder if target.is_dir() => {
                if contracted
                    && !matches!(std::fs::symlink_metadata(target.join(".git")),Err(e) if e.kind()==std::io::ErrorKind::NotFound)
                {
                    standalone(target)?;
                }
            }
            TargetKind::LocalExecutable
                if crate::platform::is_executable(target)
                    && (!cfg!(windows)
                        || target
                            .extension()
                            .is_some_and(|e| e.eq_ignore_ascii_case("exe")))
                    && spec.exclude.is_empty()
                    && matches!(spec.include.as_slice(),[Rule::File{path}] if Some(path.as_ref())==target.file_name()) =>
            {
                root.pop();
            }
            _ => {
                return Err(
                    "scope target kind or executable file rule does not match target".into(),
                )
            }
        }
        let scope = Self {
            spec,
            root,
            contracted,
        };
        for (rules, exclude) in [(&scope.spec.exclude, true), (&scope.spec.include, false)] {
            for rule in rules {
                let Some(path) = rule.path() else { continue };
                if scope
                    .spec
                    .exclude
                    .iter()
                    .filter_map(Rule::path)
                    .any(|p| path != p && path.starts_with(p))
                {
                    return Err("scope rule below excluded directory cannot be verified".into());
                }
                let meta = match crate::mapping::exact_entry(&scope.root, path, exclude, reopen)? {
                    Some(m) => m,
                    None => continue,
                };
                if !(exclude && crate::platform::is_link(&meta)
                    || matches!(rule, Rule::Path { .. }) && meta.is_dir()
                    || matches!(rule, Rule::File { .. }) && meta.is_file())
                {
                    return Err(format!("scope rule kind mismatch: {}", path.display()));
                }
            }
        }
        Ok(scope)
    }
    fn excluded(&self, p: &Path) -> bool {
        self.spec
            .exclude
            .iter()
            .filter_map(Rule::path)
            .any(|x| p.starts_with(x))
    }
    fn git_path(p: &Path) -> bool {
        p.iter().any(|part| part.eq_ignore_ascii_case(".git"))
    }
    pub fn permits(&self, p: &Path) -> bool {
        crate::paths::safe_relative(p)
            && !self.excluded(p)
            && (self.spec.whole_repo()
                || self.spec.include.iter().any(|r| {
                    r.matches(p) && (!Self::git_path(p) || r.path().is_some_and(Self::git_path))
                }))
    }
    pub fn visits(&self, p: &Path) -> bool {
        p.as_os_str().is_empty()
            || self.permits(p)
            || (crate::paths::safe_relative(p)
                && !self.excluded(p)
                && self
                    .spec
                    .include
                    .iter()
                    .filter_map(Rule::path)
                    .any(|x| x.starts_with(p)))
    }
    pub fn require(&self, path: &str) -> Result<(), String> {
        if !relative(path) || !self.permits(Path::new(path)) {
            return Err(format!("path outside target scope: {path:?}"));
        }
        Ok(())
    }
    pub fn head(&self) -> Option<String> {
        if self.executable() {
            return None;
        }
        crate::proof::checkout_head(&self.root, self.contracted)
    }
    pub(crate) fn metadata(&self, rel: &Path) -> Option<std::fs::Metadata> {
        if !self.permits(rel) {
            return None;
        }
        let full = self.root.join(rel);
        let parent = full.parent()?;
        if std::fs::canonicalize(parent).ok()? != parent {
            return None;
        }
        std::fs::symlink_metadata(full).ok()
    }
    pub fn directory(&self, dir: &Path) -> Result<std::fs::ReadDir, String> {
        let rel = dir.strip_prefix(&self.root).map_err(|e| e.to_string())?;
        if !self.visits(rel) || std::fs::canonicalize(dir).map_err(|e| e.to_string())? != dir {
            return Err("directory outside scope or linked".into());
        }
        std::fs::read_dir(dir).map_err(|e| e.to_string())
    }
    fn resolve(&self, p: &Path) -> Result<PathBuf, String> {
        if !self.permits(p) {
            return Err("outside target scope".into());
        }
        let resolved = std::fs::canonicalize(self.root.join(p)).map_err(|e| e.to_string())?;
        let rel = resolved
            .strip_prefix(&self.root)
            .map_err(|_| "link escapes target")?;
        if !self.permits(rel) {
            return Err("destination outside target scope".into());
        }
        Ok(rel.into())
    }
    pub(crate) fn check_link(&self, p: &Path) -> Result<bool, String> {
        if self.resolve(p).is_ok() {
            return Ok(true);
        }
        if self.contracted {
            return Err(format!(
                "unresolved or out-of-scope link {}; exclude this link from the scope",
                p.display()
            ));
        }
        Ok(false)
    }
    pub fn link_description(&self, name: &str) -> Option<String> {
        self.require(name).ok()?;
        let rel = Path::new(name);
        if !crate::platform::is_link(&self.metadata(rel)?) {
            return None;
        }
        let resolved = self.resolve(rel).ok()?;
        Some(format!(
            "{} (symlink to {})",
            self.root.join(rel).display(),
            self.root.join(resolved).display()
        ))
    }
    pub(crate) fn file(&self, rel: &Path) -> Result<crate::proof_inputs::AdmittedFile, String> {
        if !self.permits(rel) {
            return Err("file outside target scope".into());
        }
        crate::proof_inputs::admit(
            crate::platform::open_in(&self.root, rel, true).map_err(|e| e.to_string())?,
        )
    }
    pub fn hash(&self, path: &str) -> Result<String, String> {
        self.require(path)?;
        crate::proof_inputs::hash(self.file(&self.resolve(Path::new(path))?)?)
    }
    pub fn read(&self, path: &str) -> Result<Vec<u8>, String> {
        self.read_bounded(path, MAX_BYTES)
    }
    fn read_bounded(&self, path: &str, limit: u64) -> Result<Vec<u8>, String> {
        self.require(path)?;
        let rel = self.resolve(Path::new(path))?;
        let file = crate::platform::open_in(&self.root, &rel, true).map_err(|e| e.to_string())?;
        if !crate::platform::is_single_link_file(&file).map_err(|e| e.to_string())? {
            return Err("scope read requires a single-link regular file".into());
        }
        crate::platform::read_bounded_file(file, limit).map_err(|e| e.to_string())
    }
    /// External selection documents remain caller inputs. If the caller
    /// names a checkout entry, both its name and destination must be allowed.
    pub fn selection(&self, path: &Path) -> Result<crate::proof_inputs::Selection, String> {
        let absolute = std::path::absolute(path).map_err(|e| e.to_string())?;
        let resolved = std::fs::canonicalize(path).map_err(|e| e.to_string())?;
        if let Ok(rel) = absolute
            .strip_prefix(&self.root)
            .or_else(|_| resolved.strip_prefix(&self.root))
        {
            let name = rel
                .to_str()
                .ok_or("selection must be UTF-8")?
                .replace(std::path::MAIN_SEPARATOR, "/");
            return crate::proof_inputs::parse_selection(&self.read_bounded(&name, 65536)?);
        }
        crate::proof_inputs::read_selection(&resolved)
    }
    pub(crate) fn inventory(&self, p: &Path, limit: u64) -> Result<Vec<u8>, String> {
        if !self.permits(p) {
            return Err("outside target scope".into());
        }
        crate::platform::read_bounded_in(&self.root, p, limit).map_err(|e| e.to_string())
    }
    pub fn list(&self, path: &str) -> Result<Vec<String>, String> {
        let dir = if path == "." {
            self.root.clone()
        } else {
            self.require(path)?;
            self.root.join(self.resolve(Path::new(path))?)
        };
        if self.executable() {
            if path != "." {
                return Err("scope list requires a directory".into());
            }
            return Ok(vec![self
                .target()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned()]);
        }
        let mut names = Vec::new();
        let mut bytes = 0;
        for entry in self.directory(&dir)? {
            let path = entry.map_err(|e| e.to_string())?.path();
            let p = path.strip_prefix(&self.root).unwrap();
            if !self.permits(p) {
                continue;
            }
            let name = p
                .to_str()
                .ok_or("scope list requires UTF-8 paths")?
                .replace(std::path::MAIN_SEPARATOR, "/");
            self.require(&name)?;
            bytes += name.len() + 1;
            if bytes > MAX_BYTES as usize || names.len() >= 10000 {
                return Err("scope list exceeds output limit".into());
            }
            names.push(name);
        }
        names.sort();
        Ok(names)
    }
    pub fn draft(&self, path: &str) -> Result<(), String> {
        if !relative(path)
            || self.excluded(Path::new(path))
            || self.spec.exclude.iter().filter_map(Rule::path).any(|p| {
                Path::new(&path.to_ascii_lowercase())
                    .starts_with(p.as_os_str().to_ascii_lowercase())
            })
        {
            return Err(format!("excluded draft destination: {path}"));
        }
        let mut dest = self.root.clone();
        for part in path.split('/') {
            dest.push(part);
            match std::fs::symlink_metadata(&dest) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(e.to_string()),
                Ok(m) if m.is_dir() && !crate::platform::is_link(&m) => {}
                _ => break,
            }
        }
        Err(format!("harness destination collides with target entry; proposed path already exists in target: {path}"))
    }
}

pub const PATH: &str = ".omgs/policy.json";
pub const MAX_BYTES: u64 = 1 << 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub schema: String,
    pub mode: Mode,
    /// Explicit null retains the unselected persona and unbounded legacy budget.
    pub persona: Option<String>,
    pub budget: Option<u64>,
    pub severity_threshold: Severity,
    /// Literal repository-relative file or directory prefixes, not globs.
    pub excluded_paths: Vec<String>,
    pub accepted_intent: Vec<AcceptedIntent>,
    pub suppressions: Vec<Suppression>,
    pub gate_tests: Vec<GateTest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_limits: Option<GateLimits>,
}

/// Owner-selected export bounds, trusted only from the immutable base policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateLimits {
    pub bytes: u64,
    pub entries: usize,
}
impl GateLimits {
    pub const MAX_BYTES: u64 = 64 << 30;
    pub const MAX_ENTRIES: usize = 2_000_000;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Gate,
    Advisory,
}
impl Mode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Gate => "gate",
            Self::Advisory => "advisory",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptedIntent {
    pub id: String,
    pub answer: String,
    pub scope: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Suppression {
    pub fingerprint: String,
    pub reason: String,
    /// UTC Unix seconds. At this instant the suppression stops applying.
    pub expires_unix: u64,
}

/// Owner-reviewed executable contract. Commands execute only inside MXC.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateTest {
    pub id: String,
    pub test: String,
    pub command: String,
    pub expect_marker: String,
    pub severity: Severity,
    pub timeout_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}
pub const MAX_EXPIRY: u64 = 253_402_300_799; // Last second of year 9999.
pub const MAX_SUPPRESSION_SECONDS: u64 = 365 * 24 * 60 * 60;

impl Default for Policy {
    fn default() -> Self {
        Self {
            schema: "omgs-policy/1".into(),
            mode: Mode::Advisory,
            persona: None,
            budget: None,
            severity_threshold: Severity::High,
            excluded_paths: vec![],
            accepted_intent: vec![],
            suppressions: vec![],
            gate_tests: vec![],
            gate_limits: None,
        }
    }
}

fn nonempty(s: &str) -> bool {
    !s.trim().is_empty() && !s.chars().any(char::is_control)
}
fn relative(s: &str) -> bool {
    nonempty(s)
        && !s.contains(['\\', ':'])
        && !s.starts_with('/')
        && s.split('/').all(|p| !["", ".", ".."].contains(&p))
}

pub fn parse(text: &str) -> Result<Policy, String> {
    if text.len() as u64 > MAX_BYTES {
        return Err("policy exceeds 1 MiB".into());
    }
    let value = crate::shape::strict_json(text)?;
    let object = value.as_object().ok_or("policy must be an object")?;
    // Option fields are nullable but still required. Serde alone treats missing
    // Option values as None. Enforce object form at every nested level as well.
    for key in [
        "schema",
        "mode",
        "persona",
        "budget",
        "severity_threshold",
        "excluded_paths",
        "accepted_intent",
        "suppressions",
        "gate_tests",
    ] {
        if !object.contains_key(key) {
            return Err(format!("policy requires {key}"));
        }
    }
    for key in ["mode", "severity_threshold"] {
        if !object[key].is_string() {
            return Err(format!("{key} must be a string"));
        }
    }
    for key in ["accepted_intent", "suppressions", "gate_tests"] {
        if !object[key]
            .as_array()
            .is_some_and(|a| a.iter().all(|v| v.is_object()))
        {
            return Err(format!("{key} must contain objects"));
        }
    }
    for suppression in object["suppressions"].as_array().unwrap() {
        if suppression
            .get("expires_unix")
            .and_then(|v| v.as_u64())
            .is_none_or(|expiry| expiry > MAX_EXPIRY)
        {
            return Err(
                "expires_unix is required and must be UTC Unix seconds through year 9999".into(),
            );
        }
    }
    for test in object["gate_tests"].as_array().unwrap() {
        if !test.get("severity").is_some_and(|v| v.is_string())
            || test.get("fingerprint").is_some_and(|v| !v.is_string())
        {
            return Err("gate test severity and optional fingerprint must be strings".into());
        }
    }
    let p: Policy = serde_json::from_value(value).map_err(|e| e.to_string())?;
    if let Some(limits) = &p.gate_limits {
        if limits.bytes == 0
            || limits.bytes > GateLimits::MAX_BYTES
            || limits.entries == 0
            || limits.entries > GateLimits::MAX_ENTRIES
        {
            return Err(format!(
                "gate_limits requires bytes in 1..={} and entries in 1..={}",
                GateLimits::MAX_BYTES,
                GateLimits::MAX_ENTRIES
            ));
        }
    }
    if p.schema != "omgs-policy/1" {
        return Err("unsupported policy schema".into());
    }
    if let Some(name) = &p.persona {
        crate::persona::defaults(name)?;
    }
    let mut paths = std::collections::BTreeSet::new();
    for path in &p.excluded_paths {
        if !relative(path) || !paths.insert(path) {
            return Err("excluded_paths requires unique literal relative paths".into());
        }
    }
    let mut ids = std::collections::BTreeSet::new();
    for a in &p.accepted_intent {
        if crate::intent::find(&a.id).is_none()
            || !nonempty(&a.answer)
            || !nonempty(&a.source)
            || !(a.scope == "repo" || relative(&a.scope))
            || !ids.insert((&a.id, &a.scope))
        {
            return Err("invalid or duplicate accepted intent answer".into());
        }
    }
    let mut ids = std::collections::BTreeSet::new();
    for s in &p.suppressions {
        if !crate::model::is_fingerprint(&s.fingerprint)
            || !nonempty(&s.reason)
            || !ids.insert(&s.fingerprint)
        {
            return Err("invalid or duplicate suppression; a reason is required".into());
        }
    }
    let mut ids = std::collections::BTreeSet::new();
    let mut tests = std::collections::BTreeSet::new();
    for t in &p.gate_tests {
        if !nonempty(&t.id)
            || !relative(&t.test)
            || t.test.contains(['\'', '"'])
            || !crate::proof::valid_expect_marker(&t.expect_marker)
            || !crate::proof::command_names(&t.command, &t.test)
            || t.fingerprint
                .as_ref()
                .is_some_and(|f| !crate::model::is_fingerprint(f))
            || !ids.insert(&t.id)
            || !tests.insert(&t.test)
        {
            return Err("invalid or duplicate gate test contract".into());
        }
        crate::sandbox::validate_input(&t.command, t.timeout_ms)?;
    }
    Ok(p)
}

pub fn text(p: &Policy) -> Result<String, String> {
    let text = format!(
        "{}\n",
        serde_json::to_string_pretty(p).map_err(|e| e.to_string())?
    );
    if text.len() as u64 > MAX_BYTES {
        return Err("policy exceeds 1 MiB".into());
    }
    parse(&text)?;
    Ok(text)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub source: String,
    pub base_commit: Option<String>,
    /// Digest of the exact committed blob, or canonical documented defaults.
    pub sha256: String,
    pub policy: Policy,
    pub original: Option<String>,
}

pub(crate) fn standalone(target: &Path) -> Result<PathBuf, String> {
    let git_dir = target.join(".git");
    let meta = std::fs::symlink_metadata(&git_dir).map_err(|e| e.to_string())?;
    if !meta.is_dir()
        || crate::platform::is_link(&meta)
        || !matches!(std::fs::symlink_metadata(git_dir.join("commondir")),Err(e) if e.kind()==std::io::ErrorKind::NotFound)
    {
        return Err("redirected git directories are blocked; use a standalone checkout".into());
    }
    Ok(git_dir)
}

// These built-ins read objects only. No checkout, attributes, filters, diff,
// hooks, fsmonitor, pager, replace refs or lazy object fetching are involved.
// Clear inherited Git redirections/config overrides and ignore global config.
fn git(target: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    use std::process::Command;
    let target = std::fs::canonicalize(target).map_err(|e| e.to_string())?;
    let git_dir = standalone(&target)?;
    // Read without following links or opening special files. Reject every include
    // section before Git can open an included FIFO, device or external config.
    for name in ["config", "config.worktree"] {
        let config_path = std::path::PathBuf::from(".git").join(name);
        if name == "config.worktree"
            && std::fs::symlink_metadata(target.join(&config_path)).is_err()
        {
            continue;
        }
        let config = crate::platform::read_bounded_in(&target, &config_path, MAX_BYTES)
            .map_err(|e| format!("git config: {e}"))?;
        let config = std::str::from_utf8(&config).map_err(|e| e.to_string())?;
        for line in config.lines() {
            let compact: String = line
                .chars()
                .filter(|c| !c.is_whitespace())
                .flat_map(char::to_lowercase)
                .collect();
            if compact
                .trim_start_matches('\u{feff}')
                .starts_with("[include")
            {
                return Err("git config includes are blocked".into());
            }
        }
    }
    let exe = crate::platform::which("git").ok_or("git is required for --base")?;
    let mut c = Command::new(exe);
    c.env_clear();
    for key in ["PATH", "SystemRoot", "WINDIR", "SYSTEMDRIVE", "TEMP", "TMP"] {
        if let Some(v) = std::env::var_os(key) {
            c.env(key, v);
        }
    }
    c.env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args([
            "--no-pager",
            "--no-replace-objects",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "diff.external=",
            "-c",
            "core.attributesFile=/dev/null",
            "-c",
            "protocol.allow=never",
        ])
        .arg(format!("--git-dir={}", crate::platform::mxc_path(&git_dir)))
        .arg(format!(
            "--work-tree={}",
            crate::platform::mxc_path(&target)
        ))
        .current_dir(&target)
        .args(args);
    let result = crate::supervise::run(
        c,
        &crate::supervise::Limits {
            wall_ms: 3_000,
            cpu_secs: None,
            file_size_bytes: None,
            open_files: None,
            memory_bytes: None,
            tasks: None,
            output_cap_bytes: 64 << 20,
        },
        None,
    );
    crate::supervise::check_interrupted().map_err(|_| "git object read interrupted")?;
    let mut failures = Vec::new();
    if result.timed_out {
        failures.push("deadline exceeded (limit 3000 ms)".to_string());
    }
    if result.output_bytes_total > (64 << 20) {
        failures.push("output byte limit exceeded (limit 67108864 bytes)".into());
    }
    if !result.capture_complete {
        failures.push("output capture incomplete".into());
    }
    if !result.cleanup_complete {
        failures.push("child cleanup failure".into());
    }
    if !failures.is_empty() {
        return Err(format!("git {} object read: {}; verify local objects and host load, then retry; diagnostics: {}", args[0], failures.join("; "), result.notes.join("; ")));
    }
    if !result.success {
        return Err(format!(
            "git {} failed; objects must be locally available",
            args[0]
        ));
    }
    Ok(result.stdout_bytes)
}

pub fn load_base(target: &Path, base: Option<&str>) -> Result<Snapshot, String> {
    let commit = if let Some(base) = base {
        if base.trim().is_empty() {
            return Err("--base must name a commit".into());
        }
        let bytes = git(
            target,
            &[
                "rev-parse",
                "--verify",
                "--end-of-options",
                &format!("{base}^{{commit}}"),
            ],
        )?;
        let oid = String::from_utf8(bytes)
            .map_err(|e| e.to_string())?
            .trim()
            .to_string();
        if ![40, 64].contains(&oid.len()) || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("base did not resolve to a commit object id".into());
        }
        Some(oid)
    } else {
        None
    };
    if let Some(commit) = &commit {
        let entry = git(target, &["ls-tree", "-z", commit, "--", PATH])?;
        if !entry.is_empty() {
            let entry = std::str::from_utf8(&entry).map_err(|e| e.to_string())?;
            let (header, path) = entry.split_once('\t').ok_or("invalid policy tree entry")?;
            let fields: Vec<_> = header.split_whitespace().collect();
            if fields.len() != 3
                || !["100644", "100755"].contains(&fields[0])
                || fields[1] != "blob"
                || path != format!("{PATH}\0")
            {
                return Err("base policy must be a regular committed blob".into());
            }
            let bytes = git(target, &["cat-file", "blob", fields[2]])?;
            let original = String::from_utf8(bytes).map_err(|e| e.to_string())?;
            let policy = parse(&original)?;
            // Anchor expiry to the commit that last changed policy, not the base
            // commit, so unrelated later commits cannot extend a suppression.
            let stamp = git(
                target,
                &[
                    "log",
                    "--no-show-signature",
                    "--no-use-mailmap",
                    "-1",
                    "--format=%ct",
                    commit,
                    "--",
                    PATH,
                ],
            )?;
            let stamp: u64 = std::str::from_utf8(&stamp)
                .map_err(|e| e.to_string())?
                .trim()
                .parse()
                .map_err(|_| "invalid policy commit timestamp")?;
            if stamp > MAX_EXPIRY
                || policy
                    .suppressions
                    .iter()
                    .any(|s| s.expires_unix > stamp.saturating_add(MAX_SUPPRESSION_SECONDS))
            {
                return Err("suppression expiry exceeds 365 days from the policy commit".into());
            }
            return Ok(Snapshot {
                source: format!("{commit}:{PATH}"),
                base_commit: Some(commit.clone()),
                sha256: crate::sha256::digest(original.as_bytes()),
                policy,
                original: Some(original),
            });
        }
    }
    let policy = Policy::default();
    Ok(Snapshot {
        source: "defaults:no-base-policy".into(),
        base_commit: commit,
        sha256: crate::sha256::digest(text(&policy)?.as_bytes()),
        policy,
        original: None,
    })
}

/// CLI-owned provenance, stored beside the reviewer's answers, outside the run.
/// The canonical run path selects the record, never an editable metadata id.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedPolicy {
    pub target: String,
    pub run: String,
    pub generation: String,
    pub directory_identity: (u64, u64),
    pub base_commit: Option<String>,
    pub sha256: String,
    /// CLI settings are retained only when the base has no policy blob.
    pub no_base_policy: Option<Policy>,
}

impl TrustedPolicy {
    pub fn new(
        target: &Path,
        run: &Path,
        generation: &str,
        snapshot: &Snapshot,
    ) -> Result<Self, String> {
        let base = load_base(target, snapshot.base_commit.as_deref())?;
        Ok(Self {
            target: target.to_string_lossy().into(),
            run: run.to_string_lossy().into(),
            generation: generation.into(),
            directory_identity: crate::platform::directory_identity(run)
                .map_err(|e| e.to_string())?,
            base_commit: base.base_commit,
            sha256: base.sha256,
            no_base_policy: base.original.is_none().then(|| snapshot.policy.clone()),
        })
    }
}

/// Policy authenticated by a reviewer-owned record and re-read from Git.
/// Construction is private so patch generators cannot receive a raw snapshot.
pub struct AuthenticatedPolicy(Snapshot);
impl AuthenticatedPolicy {
    pub fn snapshot(&self) -> &Snapshot {
        &self.0
    }
    pub fn into_snapshot(self) -> Snapshot {
        self.0
    }
}

/// Metadata is compared for diagnostics only. Neither its commit, digest nor
/// embedded policy is used to select or reconstruct the baseline.
pub fn committed_snapshot(
    run: &Path,
    target: &Path,
    trusted: &TrustedPolicy,
) -> Result<AuthenticatedPolicy, String> {
    let run = std::fs::canonicalize(run).map_err(|e| e.to_string())?;
    let target = std::fs::canonicalize(target).map_err(|e| e.to_string())?;
    if run.starts_with(&target) {
        return Err("run must live outside target".into());
    }
    if Path::new(&trusted.target) != target || Path::new(&trusted.run) != run {
        return Err("trusted policy record belongs to another target or run".into());
    }
    let generation = crate::run_artifact::read(
        &run,
        Path::new(".omgs-claim"),
        crate::run_artifact::CLAIM_BYTES,
    )
    .map_err(|e| {
        format!("run generation unavailable: {e}; re-initialize into a new output path")
    })?;
    if trusted.generation.len() != 64
        || !trusted.generation.bytes().all(|b| b.is_ascii_hexdigit())
        || generation != trusted.generation.as_bytes()
        || crate::platform::directory_identity(&run).map_err(|e| e.to_string())?
            != trusted.directory_identity
    {
        return Err("trusted policy run generation or directory identity mismatch; re-initialize into a new output path".into());
    }
    if trusted.base_commit.as_deref().is_some_and(|b| !oid(b)) {
        return Err("trusted base must be a full immutable commit SHA".into());
    }
    let mut base = load_base(&target, trusted.base_commit.as_deref())
        .map_err(|e| format!("cannot read committed base policy: {e}"))?;
    if base.base_commit != trusted.base_commit || base.sha256 != trusted.sha256 {
        return Err("committed base policy differs from trusted record".into());
    }
    match (&base.original, &trusted.no_base_policy) {
        (None, Some(settings)) => {
            // Validate settings using the same strict policy parser as init.
            base.policy = parse(&text(settings)?)?;
            base.sha256 = crate::sha256::digest(text(&base.policy)?.as_bytes());
        }
        (Some(_), None) => {}
        _ => return Err("trusted policy settings do not match base policy presence".into()),
    }
    let meta = crate::runmeta::read(&run)?;
    if meta.get("policy") != Some(&serde_json::to_value(&base).map_err(|e| e.to_string())?) {
        crate::out::err(
            "warning: run policy snapshot differs from trusted record; ignoring snapshot",
        );
    }
    Ok(AuthenticatedPolicy(base))
}

pub fn excludes(p: &Policy, path: &str) -> bool {
    p.excluded_paths
        .iter()
        .any(|prefix| path == prefix || path.starts_with(&format!("{prefix}/")))
}
fn rank(s: Severity) -> u8 {
    match s {
        Severity::Critical => 4,
        Severity::High => 3,
        Severity::Medium => 2,
        Severity::Low => 1,
        Severity::Informational => 0,
    }
}

fn oid(s: &str) -> bool {
    [40, 64].contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Export only immutable committed regular files. No checkout hooks, filters,
/// local modifications, untracked files or run artifacts participate.
fn export_head(
    target: &Path,
    head: &str,
    out: &Path,
) -> Result<std::collections::BTreeSet<String>, String> {
    export_head_bounded(
        target,
        head,
        out,
        crate::scratch::GATE_EXPORT_BYTES,
        crate::scratch::GATE_EXPORT_ENTRIES,
    )
}
fn export_head_bounded(
    target: &Path,
    head: &str,
    out: &Path,
    byte_cap: u64,
    entry_cap: usize,
) -> Result<std::collections::BTreeSet<String>, String> {
    let mut paths = std::collections::BTreeSet::new();
    let mut folded = std::collections::BTreeSet::new();
    let tree = git(target, &["ls-tree", "-rlz", head])?;
    let mut bytes_total = 0u64;
    let mut entries = std::collections::BTreeSet::new();
    let mut manifest = Vec::new();
    for entry in tree.split(|b| *b == 0).filter(|e| !e.is_empty()) {
        crate::supervise::check_interrupted().map_err(|_| "gate export interrupted")?;
        let tab = entry
            .iter()
            .position(|b| *b == b'\t')
            .ok_or("invalid tree entry")?;
        let header = std::str::from_utf8(&entry[..tab]).map_err(|e| e.to_string())?;
        let fields: Vec<_> = header.split_whitespace().collect();
        let path = std::str::from_utf8(&entry[tab + 1..]).map_err(|e| e.to_string())?;
        if fields.len() != 4
            || !["100644", "100755"].contains(&fields[0])
            || fields[1] != "blob"
            || !oid(fields[2])
            || !relative(path)
            || path.split('/').any(|p| {
                let stem = p.split('.').next().unwrap_or("").to_ascii_uppercase();
                p.eq_ignore_ascii_case(".git")
                    || p.ends_with(['.', ' '])
                    || (cfg!(windows)
                        && (p.contains(['<', '>', '"', '|', '?', '*'])
                            || [
                                "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5",
                                "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4",
                                "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
                            ]
                            .contains(&stem.as_str())))
            })
        {
            return Err(format!(
                "blocked head tree entry: {path}; gate requires regular files"
            ));
        }
        if path.split('/').count() - 1 > crate::scratch::GATE_EXPORT_DEPTH {
            return Err(format!(
                "gate export depth cap exceeded (limit {} directories); reduce the committed tree depth",
                crate::scratch::GATE_EXPORT_DEPTH
            ));
        }
        if !folded.insert(path.to_lowercase()) {
            return Err("case-colliding head paths are blocked".into());
        }
        let mut entry_path = std::path::PathBuf::new();
        for component in Path::new(path).components() {
            entry_path.push(component);
            entries.insert(entry_path.clone());
            if entries.len() > entry_cap {
                return Err(format!(
                    "gate export entry cap exceeded (limit {entry_cap} entries); reduce the committed tree or raise gate_limits.entries in the base policy (hard maximum 2000000)"
                ));
            }
        }
        let size: u64 = fields[3].parse().map_err(|_| "invalid blob size")?;
        bytes_total = bytes_total
            .checked_add(size)
            .ok_or_else(|| format!("gate export byte cap exceeded (limit {byte_cap} bytes); reduce the committed tree or raise gate_limits.bytes in the base policy"))?;
        if bytes_total > byte_cap {
            return Err(format!("gate export byte cap exceeded (limit {byte_cap} bytes); reduce the committed tree or raise gate_limits.bytes in the base policy (hard maximum 68719476736)"));
        }
        paths.insert(path.to_string());
        manifest.push((path, fields[0], fields[2], size));
    }
    // Exact directory spellings already created by this export. A new spelling
    // must create its directory itself, so a folded alias of another spelling
    // (Checks/ versus checks/) fails instead of merging two Git directories.
    let mut created_dirs = std::collections::BTreeSet::new();
    for (path, _mode, blob, size) in manifest {
        crate::supervise::check_interrupted().map_err(|_| "gate export interrupted")?;
        let bytes = git(target, &["cat-file", "blob", blob])?;
        crate::supervise::check_interrupted().map_err(|_| "gate export interrupted")?;
        if bytes.len() as u64 != size {
            return Err("gate blob size mismatch".into());
        }
        let file = out.join(path);
        let mut dir = std::path::PathBuf::new();
        if let Some(parent) = Path::new(path).parent() {
            for component in parent.components() {
                dir.push(component);
                if created_dirs.contains(&dir) {
                    continue;
                }
                let created = out.join(&dir);
                std::fs::create_dir(&created).map_err(|e| {
                    // Windows reports a name taken by a file as access denied.
                    if e.kind() == std::io::ErrorKind::AlreadyExists
                        || std::fs::symlink_metadata(&created).is_ok()
                    {
                        format!("head paths alias the same directory on this filesystem: {}; gate export is blocked", dir.display())
                    } else {
                        e.to_string()
                    }
                })?;
                created_dirs.insert(dir.clone());
            }
        }
        // Never overwrite: a path this filesystem treats as an existing one
        // (case or Unicode folding, normalization, short names) must not
        // replace a registered test with pull request content.
        {
            use std::io::Write;
            let mut handle = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&file)
                .map_err(|e| {
                    if e.kind() == std::io::ErrorKind::AlreadyExists
                        || std::fs::symlink_metadata(&file).is_ok()
                    {
                        format!("head paths alias the same file on this filesystem: {path}; gate export is blocked")
                    } else {
                        e.to_string()
                    }
                })?;
            handle.write_all(&bytes).map_err(|e| e.to_string())?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                &file,
                std::fs::Permissions::from_mode(if _mode == "100755" { 0o755 } else { 0o644 }),
            )
            .map_err(|e| e.to_string())?;
        }
    }
    Ok(paths)
}

pub fn gate(target: &Path, base: &str, head: &str, run: Option<&Path>) -> Result<u8, String> {
    if !oid(base) || !oid(head) {
        return Err("gate requires full immutable --base and --head SHAs".into());
    }
    let s = load_base(target, Some(base))?;
    // Once advisory is established by valid base policy, even infrastructure
    // errors are display-only. Invalid policy cannot establish advisory mode.
    let outcome =
        crate::scratch::recover().and_then(|()| gate_tests(target, base, head, &s.policy));
    if let Some(run) = run {
        advisory_findings(run, &s.policy);
    }
    match outcome {
        Ok(blocked) => Ok(u8::from(blocked && s.policy.mode == Mode::Gate)),
        Err(e) if s.policy.mode == Mode::Advisory => {
            crate::out::line(&format!("advisory: would block (infrastructure): {e}"));
            Ok(0)
        }
        Err(e) => Err(e),
    }
}
fn gate_tests(target: &Path, base: &str, head: &str, p: &Policy) -> Result<bool, String> {
    let actual = git(target, &["rev-parse", "--verify", "HEAD^{commit}"])?;
    if std::str::from_utf8(&actual)
        .map_err(|e| e.to_string())?
        .trim()
        != head
    {
        return Err("checkout does not match --head".into());
    }
    let tests: Vec<_> = p
        .gate_tests
        .iter()
        .filter(|t| rank(t.severity) >= rank(p.severity_threshold))
        .filter(|t| {
            !p.suppressions.iter().any(|s| {
                (t.fingerprint.as_deref() == Some(&s.fingerprint) || t.id == s.fingerprint)
                    && crate::runmeta::now_unix() < s.expires_unix
            })
        })
        .collect();
    if tests.is_empty() {
        crate::out::line(&format!(
            "{}: no active registered gate tests",
            p.mode.label()
        ));
        return Ok(false);
    }
    // Inspect all active registrations before export or sandbox setup can fail.
    let blobs = |commit: &str| -> Result<std::collections::BTreeMap<Vec<u8>, Vec<u8>>, String> {
        let tree = git(target, &["ls-tree", "-rz", commit])?;
        tree.split(|b| *b == 0)
            .filter(|e| !e.is_empty())
            .map(|entry| {
                let tab = entry
                    .iter()
                    .position(|b| *b == b'\t')
                    .ok_or("invalid tree entry")?;
                let blob = entry[..tab]
                    .split(|b| *b == b' ')
                    .nth(2)
                    .ok_or("invalid tree entry")?;
                Ok((entry[tab + 1..].to_vec(), blob.to_vec()))
            })
            .collect()
    };
    let before = blobs(base)?;
    let after = blobs(head)?;
    for t in &tests {
        if before.get(t.test.as_bytes()) != after.get(t.test.as_bytes()) {
            crate::out::line(&format!(
                "WARNING: registered gate test modified in head: {} {}",
                t.id, t.test
            ));
        }
    }
    let _signals = crate::supervise::interruption::Guard::install().map_err(|e| e.to_string())?;
    let mut dir = crate::scratch::Scratch::create("gate")?;
    let checkout = dir.path().join("head");
    std::fs::create_dir(&checkout).map_err(|e| e.to_string())?;
    let paths = if let Some(limits) = &p.gate_limits {
        export_head_bounded(target, head, &checkout, limits.bytes, limits.entries)?
    } else {
        export_head(target, head, &checkout)?
    };
    let mut blocked = false;
    for (n, t) in tests.iter().enumerate() {
        if !paths.contains(&t.test) {
            return Err(format!("registered test missing from head: {}", t.test));
        }
        let result = crate::sandbox::prove(&crate::sandbox::ProveRequest {
            expect_marker: Some(t.expect_marker.clone()),
            command: t.command.clone(),
            test: Some(t.test.clone()),
            timeout_ms: t.timeout_ms,
            target: Some(checkout.clone()),
            run_dir: dir.path().join(format!("proof-{n}")),
            screenshots: false,
            tier: crate::sandbox::Tier::Test,
            stage: None,
            expected_tree_sha256: None,
            inputs: None,
            expected_inputs: None,
            harness: vec![],
        });
        let r = match result {
            crate::sandbox::ProveOutcome::Blocked { reason } => {
                return Err(format!("{}: {reason}", t.id))
            }
            crate::sandbox::ProveOutcome::Ran(r) => r,
        };
        let r = &r.run;
        if !r.command_started
            || !r.command_finished
            || r.test_reachable != Some(true)
            || r.timed_out
            || r.killed
            || r.interrupted
            || r.executor_error
            || !r.capture_complete
            || !r.cleanup_complete
            || !r.survivors.is_empty()
        {
            return Err(format!("{}: blocked or unclean gate execution (started={}, finished={}, timeout={}, killed={}, executor_error={}, capture={}, cleanup={}, survivors={}): {}", t.id, r.command_started, r.command_finished, r.timed_out, r.killed, r.executor_error, r.capture_complete, r.cleanup_complete, r.survivors.len(), r.notes.join("; ")));
        }
        match r.exit_code {
            Some(0) => crate::out::line(&format!("passes {}", t.id)),
            Some(1) if r.boundary_marker_seen && r.authorized_control_seen => {
                blocked = true;
                crate::out::line(&format!(
                    "{} {}",
                    if p.mode == Mode::Advisory {
                        "would block"
                    } else {
                        "blocks"
                    },
                    t.id
                ));
            }
            _ => return Err(format!("{}: test failed outside its recipe contract", t.id)),
        }
    }
    dir.cleanup()?;
    Ok(blocked)
}
pub fn advisory_lines(run: &Path, p: &Policy) -> Result<Vec<String>, String> {
    crate::runmeta::with_lock(run, || advisory_lines_locked(run, p))
}

fn advisory_lines_locked(run: &Path, p: &Policy) -> Result<Vec<String>, String> {
    let view = crate::review::View::load_locked(run)?;
    let mut lines = Vec::new();
    if let Some(state) = &view.state {
        lines.push(format!(
            "advisory: {}",
            crate::platform::escape_controls(state)
        ));
    }
    for limit in &view.meta.disclosed_limits {
        lines.push(format!(
            "advisory: disclosed limit: {}",
            crate::platform::escape_controls(limit)
        ));
    }
    for f in view
        .findings
        .findings
        .iter()
        .filter(|f| f.verdict == Verdict::Confirmed)
    {
        if !p
            .gate_tests
            .iter()
            .any(|t| t.fingerprint.as_deref() == Some(&f.fingerprint))
        {
            lines.push(format!(
                "advisory: confirmed finding {} is not yet a registered gate test",
                f.fingerprint
            ));
        }
    }
    Ok(lines)
}

fn advisory_findings(run: &Path, p: &Policy) {
    let result = crate::runmeta::with_lock(run, || {
        match advisory_lines_locked(run, p) {
            Ok(lines) => {
                for line in lines {
                    crate::out::line(&crate::platform::escape_controls(&line));
                }
            }
            Err(e) => crate::out::line(&format!(
                "advisory run unavailable: {}",
                crate::platform::escape_controls(&e)
            )),
        }
        Ok(())
    });
    if let Err(e) = result {
        crate::out::line(&format!(
            "advisory run unavailable: {}",
            crate::platform::escape_controls(&e)
        ));
    }
}

/// Whole-file unified diff so no untrusted diff driver is ever invoked.
pub fn propose(
    run: &Path,
    answers: &crate::intent::Answers,
    policy: &AuthenticatedPolicy,
) -> Result<std::path::PathBuf, String> {
    let file = match crate::run_artifact::optional_text(
        run,
        Path::new("findings.json"),
        crate::run_artifact::FINDINGS_BYTES,
    )? {
        Some(text) => crate::shape::findings(&text)?,
        None => crate::model::FindingsFile::default(),
    };
    let staged = crate::handoff::stage_validated(run, &file)?;
    for reason in &staged.excluded {
        crate::out::err(reason);
    }
    propose_staged(run, answers, &staged, policy)
}

/// Use the same admitted records and exact test patch as the staging export.
pub fn propose_staged(
    run: &Path,
    answers: &crate::intent::Answers,
    staged: &crate::handoff::StagedTests,
    policy: &AuthenticatedPolicy,
) -> Result<std::path::PathBuf, String> {
    let diff = prepare_staged(run, answers, staged, policy)?;
    let path = run.join("policy.patch");
    crate::runmeta::write_atomic(&path, &diff)?;
    Ok(path)
}

/// Prepare an export without changing saved artifacts.
pub fn prepare_staged(
    run: &Path,
    answers: &crate::intent::Answers,
    staged: &crate::handoff::StagedTests,
    policy: &AuthenticatedPolicy,
) -> Result<String, String> {
    let s = policy.snapshot();
    let mut p = s.policy.clone();
    propose_tests(run, &mut p, &staged.admitted)?;
    for a in &answers.answers {
        p.accepted_intent
            .retain(|old| old.id != a.id || old.scope != a.scope);
        p.accepted_intent.push(AcceptedIntent {
            id: a.id.clone(),
            answer: a.answer.clone(),
            scope: a.scope.clone(),
            source: a.source.clone(),
        });
    }
    p.accepted_intent
        .sort_by(|a, b| (&a.id, &a.scope).cmp(&(&b.id, &b.scope)));
    let new = text(&p)?;
    let old = s.original.as_deref().unwrap_or_default();
    let mut diff = file_patch(PATH, old, &new);
    diff.push_str(&staged.patch);
    Ok(diff)
}

fn propose_tests(
    run: &Path,
    p: &mut Policy,
    file: &crate::model::FindingsFile,
) -> Result<(), String> {
    for f in file
        .findings
        .iter()
        .filter(|f| f.verdict == Verdict::Confirmed)
    {
        let record = crate::proof::load(
            run,
            f.proof_ref
                .as_deref()
                .ok_or("confirmed finding requires proof")?,
        )?;
        if record.tier != "test" {
            continue;
        }
        let Some(marker) = record.contract.expect_marker() else {
            continue;
        };
        let test = record
            .test
            .as_deref()
            .ok_or("gate proposal requires test path")?;
        let command = crate::proof::recorded_command(run, &record)?;
        if let Some(old) = p
            .gate_tests
            .iter()
            .find(|t| t.test == test || t.id == f.fingerprint)
        {
            crate::out::line(&format!("already registered: {}", old.id));
            continue;
        }
        p.gate_tests.push(GateTest {
            id: f.fingerprint.clone(),
            test: test.into(),
            command,
            expect_marker: marker.into(),
            severity: f.severity.ok_or("confirmed finding requires severity")?,
            timeout_ms: record.timeout_ms,
            fingerprint: Some(f.fingerprint.clone()),
        });
    }
    p.gate_tests.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(())
}
fn file_patch(path: &str, old: &str, new: &str) -> String {
    if old == new {
        return String::new();
    }
    let mut diff = format!("diff --git a/{path} b/{path}\n");
    if old.is_empty() {
        diff.push_str("new file mode 100644\n");
    }
    diff.push_str(&format!(
        "--- {}\n+++ b/{path}\n@@ -{},{} +1,{} @@\n",
        if old.is_empty() {
            "/dev/null".into()
        } else {
            format!("a/{path}")
        },
        usize::from(!old.is_empty()),
        old.split_inclusive('\n').count(),
        new.split_inclusive('\n').count()
    ));
    for (prefix, text) in [("-", old), ("+", new)] {
        for line in text.split_inclusive('\n') {
            diff.push_str(prefix);
            diff.push_str(line);
            if !line.ends_with('\n') {
                diff.push_str("\n\\ No newline at end of file\n");
            }
        }
    }
    diff
}

#[cfg(test)]
mod scratch_tests {
    use super::*;
    use std::process::Command;
    fn git_fixture(repo: &Path, args: &[&str]) -> String {
        let result = Command::new(crate::platform::which("git").unwrap())
            .current_dir(repo)
            .args([
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(result.status.success(), "{:?}", result);
        String::from_utf8(result.stdout).unwrap().trim().into()
    }
    #[test]
    fn gate_export_bounds_charge_repeated_blobs_and_directory_entries() {
        let parent = if cfg!(windows) {
            crate::platform::home().unwrap()
        } else {
            crate::platform::temp_root().unwrap()
        };
        let root = parent.join(format!(
            "omgs-export-test-{}",
            crate::platform::random_nonce().unwrap()
        ));
        crate::platform::create_private_dir_new(&root).unwrap();
        let repo = root.join("repo");
        std::fs::create_dir(&repo).unwrap();
        git_fixture(&repo, &["init"]);
        std::fs::create_dir(repo.join("nested")).unwrap();
        let blob = vec![b'x'; 1024];
        std::fs::write(repo.join("one"), &blob).unwrap();
        std::fs::write(repo.join("nested/two"), &blob).unwrap();
        git_fixture(&repo, &["add", "."]);
        git_fixture(&repo, &["commit", "-m", "Fixture"]);
        let head = git_fixture(&repo, &["rev-parse", "HEAD"]);
        let out = root.join("out");
        std::fs::create_dir(&out).unwrap();
        let error = export_head_bounded(&repo, &head, &out, 1025, 10).unwrap_err();
        assert!(error.contains("byte cap exceeded"), "{error}");
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 0);
        let error = export_head_bounded(&repo, &head, &out, 3072, 2).unwrap_err();
        assert!(error.contains("entry cap exceeded"), "{error}");
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 0);
        assert_eq!(
            export_head_bounded(&repo, &head, &out, 2048, 3)
                .unwrap()
                .len(),
            2
        );
        let default_out = root.join("default-out");
        std::fs::create_dir(&default_out).unwrap();
        assert_eq!(export_head(&repo, &head, &default_out).unwrap().len(), 2);
        assert_eq!(std::fs::read(default_out.join("nested/two")).unwrap(), blob);
        // Manifest validation rejects the entire export before even shallow
        // blobs are materialized when a later entry exceeds supported depth.
        let deep = format!("{}raw", "z/".repeat(crate::scratch::GATE_EXPORT_DEPTH + 1));
        let blob = git_fixture(&repo, &["rev-parse", "HEAD:one"]);
        git_fixture(
            &repo,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                "100644",
                &blob,
                &deep,
            ],
        );
        let tree = git_fixture(&repo, &["write-tree"]);
        let head = git_fixture(&repo, &["commit-tree", &tree, "-m", "Deep fixture"]);
        let out = root.join("too-deep");
        std::fs::create_dir(&out).unwrap();
        let error = export_head(&repo, &head, &out).unwrap_err();
        assert!(
            error.contains("depth cap exceeded (limit 256 directories)"),
            "{error}"
        );
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 0);
        std::fs::remove_dir_all(root).unwrap();
    }

    // A head path that the filesystem folds onto a registered test must
    // never replace that test's exported content.
    #[test]
    fn gate_export_never_overwrites_a_filesystem_alias() {
        let parent = if cfg!(windows) {
            crate::platform::home().unwrap()
        } else {
            crate::platform::temp_root().unwrap()
        };
        let root = parent.join(format!(
            "omgs-export-alias-{}",
            crate::platform::random_nonce().unwrap()
        ));
        crate::platform::create_private_dir_new(&root).unwrap();
        let repo = root.join("repo");
        std::fs::create_dir(&repo).unwrap();
        git_fixture(&repo, &["init"]);
        std::fs::create_dir(repo.join("checks")).unwrap();
        std::fs::write(repo.join("checks/entry.sh"), "registered\n").unwrap();
        git_fixture(&repo, &["add", "."]);
        git_fixture(&repo, &["commit", "-m", "Fixture"]);
        let replaced = {
            std::fs::write(root.join("replaced"), "replaced\n").unwrap();
            git_fixture(
                &repo,
                &["hash-object", "-w", root.join("replaced").to_str().unwrap()],
            )
        };
        git_fixture(
            &repo,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                "100644",
                &replaced,
                "check\u{17f}/entry.sh",
            ],
        );
        let tree = git_fixture(&repo, &["write-tree"]);
        let head = git_fixture(&repo, &["commit-tree", &tree, "-m", "Alias fixture"]);
        let out = root.join("out");
        std::fs::create_dir(&out).unwrap();
        match export_head(&repo, &head, &out) {
            Err(error) => assert!(error.contains("alias the same"), "{error}"),
            // A filesystem that keeps both names apart exports both intact.
            Ok(paths) => {
                assert_eq!(paths.len(), 2);
                assert_eq!(
                    std::fs::read(out.join("checks/entry.sh")).unwrap(),
                    b"registered\n"
                );
            }
        }
        let base = git_fixture(&repo, &["rev-parse", "HEAD:checks/entry.sh"]);
        // Git sorts tree entries, so each pair fixes which spelling exports
        // first: both parent spellings first, and file-first and
        // directory-first collisions.
        for (index, (first, second)) in [
            ("Checks/helper.sh", "checks/entry.sh"),
            ("Checks/entry.sh", "checks/helper.sh"),
            ("Checks", "checks/entry.sh"),
            ("Checks/entry.sh", "checks"),
        ]
        .into_iter()
        .enumerate()
        {
            git_fixture(&repo, &["read-tree", "--empty"]);
            for path in [first, second] {
                git_fixture(
                    &repo,
                    &[
                        "update-index",
                        "--add",
                        "--cacheinfo",
                        "100644",
                        &base,
                        path,
                    ],
                );
            }
            let tree = git_fixture(&repo, &["write-tree"]);
            let head = git_fixture(&repo, &["commit-tree", &tree, "-m", "Directory alias"]);
            let out = root.join(format!("dirs-{index}"));
            std::fs::create_dir(&out).unwrap();
            match export_head(&repo, &head, &out) {
                Err(error) => assert!(error.contains("alias the same"), "{index}: {error}"),
                Ok(paths) => {
                    // Only a filesystem keeping both spellings apart may export.
                    assert_eq!(paths.len(), 2, "{index}");
                    for path in [first, second] {
                        assert!(out.join(path).exists(), "{index}: {path}");
                    }
                    assert_eq!(std::fs::read_dir(&out).unwrap().count(), 2, "{index}");
                }
            }
        }
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod scope_tests {
    use super::*;
    use std::fs;

    struct Tree(PathBuf);
    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn fixture() -> (Tree, TargetScope) {
        let dir = crate::platform::temp_root()
            .unwrap()
            .join(crate::platform::random_nonce().unwrap());
        fs::create_dir_all(dir.join("src/private")).unwrap();
        let dir = fs::canonicalize(dir).unwrap();
        fs::write(dir.join("src/private/secret"), "canary").unwrap();
        fs::write(dir.join("src/public"), "visible").unwrap();
        let mut spec = TargetScope::whole(&dir).unwrap();
        spec.include = vec![Rule::Path { path: "src".into() }];
        spec.exclude = vec![Rule::Path {
            path: "src/private".into(),
        }];
        (Tree(dir), spec)
    }

    #[test]
    fn web_route_names_are_literal_components() {
        let (tree, mut spec) = fixture();
        fs::create_dir_all(tree.0.join("app/[id]/{detail}")).unwrap();
        fs::create_dir_all(tree.0.join("app/i")).unwrap();
        spec.include = vec![Rule::Path {
            path: "app/[id]".into(),
        }];
        spec.exclude = vec![Rule::Path {
            path: "app/[id]/{detail}".into(),
        }];
        let scope = Scope::pin(&tree.0, spec).unwrap();
        scope.require("app/[id]").unwrap();
        assert!(scope.require("app/i").is_err());
        assert!(scope.require("app/[id]/{detail}").is_err());
    }

    #[test]
    fn literal_rules_pin_kind_spelling_and_components() {
        let (tree, spec) = fixture();
        let root = &tree.0;
        let scope = Scope::pin(root, spec.clone()).unwrap();
        assert_eq!(scope.read("src/public").unwrap(), b"visible");
        for bad in [
            "src/private",
            "src/private/secret",
            "src2/public",
            "/src",
            "src/../src",
            "src//public",
            "src/./public",
            "src\\public",
            "src/public:alt",
            "src/\0",
            "src/\n",
        ] {
            assert!(scope.require(bad).is_err(), "{bad:?}");
        }
        for bad in [
            "src/*",
            "src/../src",
            "src\\private",
            "src//private",
            "src/./private",
            "src/Private",
            "src/public",
            "missing",
            "/src",
            "src/private/",
        ] {
            let mut s = spec.clone();
            s.exclude = vec![Rule::Path { path: bad.into() }];
            assert!(Scope::pin(root, s).is_err(), "{bad:?}");
        }
        let mut bad = spec.clone();
        bad.include.push(bad.include[0].clone());
        assert!(Scope::pin(root, bad.clone()).is_err());
        bad.include.clear();
        assert!(Scope::pin(root, bad).is_err());
        let mut bad = spec.clone();
        bad.exclude.push(Rule::Repo {});
        assert!(Scope::pin(root, bad).is_err());
        fs::remove_dir_all(root.join("src/private")).unwrap();
        assert!(Scope::pin(root, spec.clone()).is_err());
        let reopened = Scope::open(root, spec, true, false).unwrap();
        assert!(reopened.draft("src/private/new").is_err());
        assert!(reopened.draft("src/public").is_err());
        assert!(reopened.draft("tests/new").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn links_require_an_admitted_physical_destination() {
        use std::os::unix::fs::symlink;
        let (tree, mut spec) = fixture();
        let (other, _) = fixture();
        let src = tree.0.join("src");
        symlink(other.0.join("src"), src.join("away")).unwrap();
        symlink(other.0.join("src/public"), src.join("absolute")).unwrap();
        symlink("away/public", src.join("chained")).unwrap();
        symlink("absent", src.join("dangling")).unwrap();
        symlink("private/secret", src.join("hidden")).unwrap();
        symlink("private", src.join("alias")).unwrap();
        symlink("public", src.join("local")).unwrap();
        symlink(
            format!(
                "../../{}/src/public",
                other.0.file_name().unwrap().to_str().unwrap()
            ),
            src.join("relative"),
        )
        .unwrap();
        let scope = Scope::open(&tree.0, spec.clone(), false, true).unwrap();
        assert_eq!(scope.read("src/local").unwrap(), b"visible");
        for name in [
            "away",
            "absolute",
            "relative",
            "chained",
            "dangling",
            "hidden",
            "alias",
            "alias/secret",
            "away/public",
        ] {
            let p = format!("src/{name}");
            assert!(scope.hash(&p).is_err(), "{p}");
            assert!(scope.read(&p).is_err(), "{p}");
            let err = scope.check_link(Path::new(&p)).unwrap_err();
            assert!(err.contains(&p) && err.contains("exclude"));
        }
        let err = crate::proof_inputs::scoped_manifest(&scope, None).unwrap_err();
        assert!(err.contains("exclude"), "{err}");
        spec.exclude.push(Rule::File {
            path: "src/away/public".into(),
        });
        assert!(Scope::pin(&tree.0, spec.clone()).is_err());
        spec.exclude.pop();
        spec.exclude.push(Rule::File {
            path: "src/dangling".into(),
        });
        Scope::pin(&tree.0, spec.clone()).unwrap();
        spec.include.push(Rule::File {
            path: "src/local".into(),
        });
        assert!(Scope::pin(&tree.0, spec).is_err());
    }

    #[test]
    fn git_rules_require_standalone_metadata_and_explicit_narrow_access() {
        let (tree, mut spec) = fixture();
        let root = &tree.0;
        spec.target.kind = TargetKind::GitRepo;
        spec.include = vec![Rule::Repo {}];
        let git = root.join(".git");
        fs::write(&git, "gitdir: elsewhere").unwrap();
        assert!(Scope::pin(root, spec.clone()).is_err());
        fs::remove_file(&git).unwrap();
        fs::create_dir(&git).unwrap();
        fs::write(git.join("commondir"), "elsewhere").unwrap();
        assert!(Scope::pin(root, spec.clone()).is_err());
        fs::remove_file(git.join("commondir")).unwrap();
        fs::write(git.join("HEAD"), "head").unwrap();
        fs::write(git.join("config"), "config").unwrap();
        fs::create_dir(root.join("src/.git")).unwrap();
        fs::write(root.join("src/.git/object"), "hidden").unwrap();
        assert_eq!(
            Scope::whole(root).unwrap().read("src/.git/object").unwrap(),
            b"hidden"
        );
        let scope = Scope::pin(root, spec.clone()).unwrap();
        assert!(!scope.visits(Path::new(".git")));
        assert!(scope.read(".git/HEAD").is_err());
        assert_eq!(scope.list("src").unwrap(), ["src/public"]);
        assert!(scope.read("src/.git/object").is_err());
        spec.include.push(Rule::Path {
            path: "src/.git".into(),
        });
        spec.include.push(Rule::File {
            path: ".git/HEAD".into(),
        });
        let scope = Scope::pin(root, spec).unwrap();
        assert!(scope.visits(Path::new(".git")));
        assert_eq!(scope.read(".git/HEAD").unwrap(), b"head");
        assert_eq!(scope.read("src/.git/object").unwrap(), b"hidden");
        assert!(scope.read(".git/config").is_err());
    }
}
