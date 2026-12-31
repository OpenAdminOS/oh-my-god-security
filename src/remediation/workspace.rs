use crate::{clone, model, paths, platform, sandbox, scratch::Scratch, supervise};
use platform::mxc_path as path;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::Stdio,
};

pub(super) fn git(root: &Path, args: &[&str]) -> Result<String, String> {
    git_until(root, args, clone::Deadline::after(60000))
}

fn git_until(root: &Path, args: &[&str], deadline: clone::Deadline) -> Result<String, String> {
    let exe = platform::which("git").ok_or("git unavailable")?;
    let mut cmd = clone::isolated_git(&exe, &[], None, false);
    for name in ["GIT_SSL_CAINFO", "GIT_SSL_CAPATH", "GIT_ASKPASS"] {
        cmd.env_remove(name);
    }
    cmd.current_dir(root)
        .env("GIT_CEILING_DIRECTORIES", root.parent().unwrap_or(root))
        .stdin(Stdio::null())
        .env("GIT_NO_LAZY_FETCH", "1")
        .args([
            "-c",
            "core.longpaths=true",
            "-c",
            "gc.auto=0",
            "-c",
            "submodule.recurse=false",
        ])
        .args(args);
    let cleanup = args.starts_with(&["worktree", "list"])
        || args.starts_with(&["worktree", "remove"])
        || args.starts_with(&["update-ref", "--no-deref", "-d"]);
    execute_inner(
        cmd,
        !cleanup,
        deadline.left(60000).map_err(|_| "Git deadline exceeded")?,
    )
}

pub(super) fn execute(cmd: std::process::Command) -> Result<String, String> {
    execute_inner(cmd, true, 60000)
}

fn command_detail(stderr: &str, mut tokens: Vec<String>) -> String {
    let mut detail = stderr.to_owned();
    tokens.sort_by_key(|s| std::cmp::Reverse(s.len()));
    for token in tokens {
        if !token.is_empty() {
            detail = detail.replace(&token, "[redacted]");
        }
    }
    super::brief::bounded(&detail)
}

#[test]
fn command_errors_hide_tokens_before_truncation() {
    let stderr = format!(
        "expired fixture-long fixture password=hidden-value\n{}fixture-long",
        "x".repeat(8150)
    );
    let detail = command_detail(&stderr, vec!["fixture".into(), "fixture-long".into()]);
    assert!(
        detail.contains("expired")
            && !detail.contains("fixture")
            && !detail.contains("hidden-value")
    );
    assert!(detail.len() <= 8192);
}

fn execute_inner(
    cmd: std::process::Command,
    check_signals: bool,
    wall_ms: u64,
) -> Result<String, String> {
    let tokens: Vec<_> = cmd
        .get_envs()
        .filter_map(|(key, value)| {
            (key == "GH_TOKEN" || key == "GITHUB_TOKEN")
                .then_some(value?)
                .map(|s| s.to_string_lossy().into_owned())
        })
        .collect();
    let r = supervise::run_inner(
        cmd,
        &supervise::Limits {
            wall_ms,
            cpu_secs: None,
            file_size_bytes: None,
            open_files: None,
            memory_bytes: None,
            tasks: None,
            output_cap_bytes: 8 << 20,
        },
        None,
        None,
        None,
        check_signals,
        None,
    );
    if r.interrupted {
        return Err("interrupted".into());
    }
    if !r.success
        || !r.cleanup_complete
        || !r.capture_complete
        || r.stdout_bytes.len() as u64 != r.stream_bytes[0]
    {
        let stderr = r.output.strip_prefix(&r.stdout).unwrap_or_default();
        let detail = if !tokens.is_empty()
            && (!r.capture_complete
                || r.stream_bytes != r.retained_stream_bytes
                || r.decoded_capture_bytes > r.output.len() as u64)
        {
            "incomplete command output".into()
        } else {
            command_detail(stderr, tokens)
        };
        let hint = if detail.contains("dubious ownership") {
            " Isolated Git ignores global safe.directory. Check repository ownership."
        } else {
            ""
        };
        return Err(format!(
            "command failed or exceeded its limits: {detail}{hint}"
        ));
    }
    String::from_utf8(r.stdout_bytes).map_err(|_| "non-UTF8 git output".into())
}

#[derive(Debug, Default)]
pub struct Candidate {
    pub patch: String,
    pub files: Vec<String>,
    pub violations: Vec<String>,
    pub(super) tree: String,
}

impl Candidate {
    pub fn check(
        &self,
        allowed: &BTreeSet<String>,
        protected: &BTreeSet<String>,
    ) -> Result<(), String> {
        if !self.violations.is_empty() {
            return Err(self.violations.join("; "));
        }
        if self.patch.is_empty() {
            return Err("empty patch".into());
        }
        for p in &self.files {
            if !super::relative(p)
                || p.contains('\\')
                || !allowed.contains(p)
                || protected.iter().any(|q| q.eq_ignore_ascii_case(p))
            {
                return Err(format!("disallowed or protected path: {p}"));
            }
        }
        Ok(())
    }
}

/// The adapter must be confined to the checkout. The index, objects and
/// original administrative link are kept separately in private scratch.
pub struct Workspace {
    pub(super) scratch: Scratch,
    pub(super) target: PathBuf,
    work: PathBuf,
    baseline: String,
    attr_source: String,
    pub(super) branch: Option<String>,
    pub(super) head: String,
    link: Option<Vec<u8>>,
    registered: bool,
    identity: Option<(u64, u64)>,
}

fn io(e: std::io::Error) -> String {
    e.to_string()
}

fn check_metadata(root: &Path) -> Result<(), String> {
    let mut pending = vec![root.to_owned()];
    while let Some(dir) = pending.pop() {
        supervise::check_interrupted().map_err(io)?;
        for item in fs::read_dir(dir).map_err(io)? {
            let item = item.map_err(io)?;
            if item.file_name().eq_ignore_ascii_case(".git") {
                return Err("submodule or nested .git metadata is not allowed".into());
            }
            let path = item.path();
            let m = path.symlink_metadata().map_err(io)?;
            #[cfg(windows)]
            if platform::is_link(&m)
                && std::os::windows::fs::MetadataExt::file_attributes(&m) & 16 != 0
            {
                return Err("directory reparse point refused".into());
            }
            if m.is_dir() && !platform::is_link(&m) {
                pending.push(path)
            }
        }
    }
    Ok(())
}

fn version(s: &str) -> bool {
    let core = |c: char| c.is_ascii_digit() || "xX*.".contains(c);
    s.chars().any(|c| core(c) && c != '.')
        && s.split([' ', '<', '>', '=', '~', '^', '|', ',', '!'])
            .all(|word| {
                let base = word.split(['-', '+']).next().unwrap();
                (word == "-" || !base.is_empty() || word.is_empty())
                    && base.chars().all(core)
                    && word
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || ".*-+".contains(c))
            })
}

fn ranges(old: &Value, new: &Value) -> bool {
    old == new
        || match new {
            Value::Object(map) => map.iter().all(|(k, v)| ranges(&old[k], v)),
            Value::String(s) => version(s),
            _ => false,
        }
}

fn origin(s: &str) -> String {
    let Some(("https" | "http", url)) = s.split_once("://") else {
        return format!("exact:{s}");
    };
    let parts = match url.split('/').next().unwrap() {
        "github.com" | "gitlab.com" | "bitbucket.org" | "codeload.github.com" => 5,
        _ => 3,
    };
    s.split('/').take(parts).collect::<Vec<_>>().join("/")
}

type Entries<'a> = BTreeMap<(bool, String), &'a Value>;

fn npm_name(path: &str) -> Option<&str> {
    path.rsplit_once("/node_modules/")
        .map(|(_, n)| n)
        .or_else(|| path.strip_prefix("node_modules/"))
}

fn npm_entries(root: &Value) -> Option<(BTreeSet<String>, Entries<'_>)> {
    let mut sources = BTreeSet::new();
    let mut entries = Entries::new();
    let mut stack = vec![(false, String::new(), root)];
    if let Some(tree) = root.as_object()?.get("packages") {
        stack.extend(tree.as_object()?.iter().map(|(k, v)| (true, k.clone(), v)));
    }
    while let Some((flat, path, v)) = stack.pop() {
        let flags = "bundled inBundle hasShrinkwrap bundleDependencies bundledDependencies";
        for k in flags.split_whitespace() {
            if v.get(k).is_some_and(|flag| *flag != false) {
                return None;
            }
        }
        if let Some(url) = v["resolved"].as_str() {
            sources.insert(origin(url));
        }
        if let Some(s) = v["version"].as_str().filter(|s| !version(s)) {
            sources.insert(format!("version:{s}"));
        }
        if let (false, Some(tree)) = (flat, v.get("dependencies")) {
            // v2 nests workspace dependencies under the link in its legacy tree.
            let link = &root["packages"][path.as_str()];
            let path = if !path.is_empty() && link["link"] == true {
                link["resolved"].as_str()?
            } else {
                &path
            };
            let sep = if path.is_empty() { "" } else { "/" };
            for (name, item) in tree.as_object()? {
                stack.push((false, format!("{path}{sep}node_modules/{name}"), item));
            }
        }
        if !path.is_empty() {
            v.as_object()?;
            if npm_name(&path).is_none() || v["link"] == true {
                sources.insert(format!("link:{path}"));
            }
            if entries.insert((flat, path), v).is_some() {
                return None;
            }
        }
    }
    Some((sources, entries))
}

fn integrity(s: &str) -> bool {
    let data = match s.split_once('-') {
        Some(("sha512", h)) if h.len() == 88 => h.strip_suffix("=="),
        Some(("sha1", h)) if h.len() == 28 => h.strip_suffix('='),
        _ => None,
    };
    let base64 = |c: u8| c.is_ascii_alphanumeric() || b"+/".contains(&c);
    data.is_some_and(|h| h.bytes().all(base64))
}

fn workspace_ranges(a: &Value, b: &Value) -> Option<()> {
    for (x, y) in [(a, b), (b, a)] {
        for (k, v) in x.as_object()? {
            if y.get(k) == Some(v) {
                continue;
            }
            let fields = [
                "dependencies",
                "devDependencies",
                "optionalDependencies",
                "peerDependencies",
            ];
            fields.contains(&k.as_str()).then_some(())?;
            for (n, r) in v.as_object()? {
                if y[k].get(n) != Some(r) {
                    r.as_str().filter(|s| version(s))?;
                }
            }
        }
    }
    Some(())
}

fn npm_pinned(x: &Value, y: &Value) -> Option<bool> {
    let (before, old) = npm_entries(x)?;
    let (after, new) = npm_entries(y)?;
    for (key, &v) in &new {
        let a = old.get(key).copied().unwrap_or(&Value::Null);
        let Some(name) = npm_name(&key.1) else {
            workspace_ranges(a, v)?;
            continue;
        };
        if key.0 && v["link"] != true {
            if let Some(d) = new.get(&(false, key.1.clone())) {
                (d["version"] == v["version"]).then_some(())?;
            }
        }
        let same = |k: &str| a.get(k) == v.get(k);
        if !a.is_null() {
            (same("name") && same("link")).then_some(())?;
            if same("version") {
                (same("resolved") && same("integrity")).then_some(())?;
                continue;
            }
        }
        (v.get("name").is_none() || v["name"] == name).then_some(())?;
        (v.get("link").is_none() || v["link"] == false).then_some(())?;
        let ver = v["version"].as_str().filter(|s| version(s))?;
        (integrity(v["integrity"].as_str()?) && !same("integrity")).then_some(())?;
        if a["integrity"].is_string() && a.get("resolved").is_none() && v.get("resolved").is_none()
        {
            continue;
        }
        let url = v["resolved"].as_str()?.strip_prefix("https://")?;
        let base = name.rsplit('/').next()?;
        let suffix = format!("/{name}/-/{base}-{ver}.tgz");
        (!same("resolved") && !url.contains(['?', '#', '\\']) && url.ends_with(&suffix))
            .then_some(())?;
    }
    Some(before == after)
}

fn requirement(line: &str) -> bool {
    let mut parts = line.split(" --hash=");
    let spec = parts.next().unwrap();
    let package = spec.split(';').next().unwrap();
    let Some(i) = package.find(['<', '>', '=', '!', '~']) else {
        return false;
    };
    package.starts_with(|c: char| c.is_ascii_alphanumeric())
        && package[..i]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-_[], ".contains(c))
        && version(&package[i..])
        && !spec.contains("--")
        && !spec.contains(['/', '@', '\\', '#'])
        && parts.all(|h| {
            h.split_once(':')
                .is_some_and(|(_, v)| v.chars().all(|c| c.is_ascii_hexdigit()))
        })
}

fn dependencies(file: &str, a: &str, b: &str, sums: &str) -> Option<bool> {
    let old: BTreeSet<_> = a.lines().map(str::trim).collect();
    let new: BTreeSet<_> = b.lines().map(str::trim).collect();
    let mut changed = old.symmetric_difference(&new).copied();
    Some(match file {
        "package.json" | "composer.json" | "package-lock.json" => {
            let mut x = crate::shape::strict_json(a).ok()?;
            let mut y = crate::shape::strict_json(b).ok()?;
            if file == "package-lock.json" {
                return npm_pinned(&x, &y);
            }
            let keys = if file == "composer.json" {
                "require require-dev"
            } else {
                "dependencies devDependencies optionalDependencies peerDependencies overrides resolutions"
            };
            for k in keys.split_whitespace() {
                if y.get(k).is_some_and(|v| !ranges(&x[k], v))
                    || x.get(k).is_some_and(|v| !ranges(&y[k], v))
                {
                    return Some(false);
                }
                x.as_object_mut()?.remove(k);
                y.as_object_mut()?.remove(k);
            }
            x == y
        }
        "cargo.toml" => cargo(a)? == cargo(b)?,
        "requirements.txt" => changed.all(|l| {
            l.is_empty()
                || l.starts_with('#')
                || requirement(l)
                || (old.contains(l) && l.chars().all(|c| c.is_ascii_alphanumeric()))
        }),
        "go.sum" => true,
        "go.mod" => {
            changed.all(|l| !l.starts_with("replace") && !l.contains("=>"))
                && new.difference(&old).all(|l| {
                    let mut words = l.split_whitespace();
                    let m = words.find(|&s| s != "require").unwrap_or("");
                    let v = words.next().unwrap_or("");
                    !v.starts_with('v')
                        || sums.lines().any(|s| s.starts_with(&format!("{m} {v} h1:")))
                })
        }
        "cargo.lock" => cargo_sources(a)? == cargo_sources(b)?,
        _ => false,
    })
}

fn cargo_sources(body: &str) -> Option<BTreeSet<String>> {
    let mut sources = BTreeSet::new();
    for line in body.lines() {
        let (key, value) = match line {
            "" | "[[package]]" | "dependencies = [" | "]" | "version = 3" | "version = 4" => {
                continue
            }
            s if s.starts_with('#') => continue,
            s if s.starts_with(' ') => ("", s.strip_prefix(' ')?.strip_suffix(',')?),
            s => s.split_once(" = ")?,
        };
        let value = value.strip_prefix('"')?.strip_suffix('"')?;
        if value.contains(['"', '\\']) {
            return None;
        }
        match key {
            "source" => {
                sources.insert(origin(value.trim_start_matches("registry+")));
            }
            "" | "name" | "version" | "checksum" => {}
            _ => return None,
        }
    }
    Some(sources)
}

fn cargo(body: &str) -> Option<Vec<&str>> {
    if body.contains("\"\"\"") || body.contains("'''") {
        return None;
    }
    let mut deps = false;
    let mut retained = Vec::new();
    for line in body.lines() {
        let text = line.trim();
        if text.starts_with('[') {
            let table = text
                .split('#')
                .next()?
                .trim_end()
                .strip_prefix('[')?
                .strip_suffix(']')?;
            let (prefix, kind) = table.rsplit_once('.').unwrap_or(("", table));
            deps = (matches!(prefix, "" | "workspace") || prefix.starts_with("target."))
                && matches!(
                    kind,
                    "dependencies" | "dev-dependencies" | "build-dependencies"
                );
        }
        let keys = "git path package registry registry-index branch tag rev";
        let source = text.contains('\\')
            || text
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
                .any(|k| keys.split_whitespace().any(|key| key == k));
        if !deps || text.starts_with('[') || !text.contains('=') || source {
            retained.push(line)
        }
    }
    Some(retained)
}

impl Workspace {
    pub fn new(target: &Path, id: &str) -> Result<Self, String> {
        if !model::is_fingerprint(id) {
            return Err("invalid finding fingerprint".into());
        }
        let root = target.canonicalize().map_err(io)?;
        let repo = root.join(".git").try_exists().map_err(io)?;
        if !repo && root.ancestors().skip(1).any(|p| p.join(".git").exists()) {
            return Err("pass the repository root or explicitly select a folder copy".into());
        }
        Self::create(root, id, repo)
    }

    /// Explicit non-repository mode, including a folder nested in a repository.
    pub fn folder(target: &Path, id: &str) -> Result<Self, String> {
        let root = target.canonicalize().map_err(io)?;
        if !model::is_fingerprint(id) || root.join(".git").try_exists().map_err(io)? {
            return Err("expected a non-git folder and a finding fingerprint".into());
        }
        Self::create(root, id, false)
    }

    fn create(root: PathBuf, id: &str, repo: bool) -> Result<Self, String> {
        if !root.is_dir() || (root.join("HEAD").exists() && root.join("objects").is_dir()) {
            return Err("bare repositories and non-directories are unsupported".into());
        }
        let scratch = Scratch::create_checked("fix", |p| {
            if paths::overlaps(&root, p)? {
                Err("scratch overlaps target".into())
            } else {
                Ok(())
            }
        })?;
        let work = scratch.path().join("checkout");
        let mut w = Self {
            scratch,
            target: root,
            work,
            baseline: String::new(),
            attr_source: String::new(),
            branch: None,
            head: String::new(),
            link: None,
            registered: false,
            identity: None,
        };
        let db = path(&w.scratch.path().join("db"));
        let mut format = "sha1".to_string();
        if repo {
            w.head = git(&w.target, &["rev-parse", "--verify", "HEAD^{commit}"])
                .map_err(|e| format!("repository needs a valid HEAD: {e}"))?
                .trim()
                .into();
            format = git(&w.target, &["rev-parse", "--show-object-format"])?
                .trim()
                .into();
        }
        git(
            &w.scratch.path(),
            &[
                "init",
                "--bare",
                "--template=",
                &format!("--object-format={format}"),
                &db,
            ],
        )?;
        // mktree with null stdin returns the empty tree in this database's
        // object format. Checkout and capture must use the same raw bytes.
        let empty = git(&w.scratch.path(), &["--git-dir", &db, "mktree"])?;
        w.attr_source = format!("--attr-source={}", empty.trim());
        if repo {
            if git(&w.target, &["rev-parse", "--is-shallow-repository"])?.trim() == "true" {
                let shallow = git(
                    &w.target,
                    &[
                        "rev-parse",
                        "--path-format=absolute",
                        "--git-path",
                        "shallow",
                    ],
                )?;
                fs::copy(shallow.trim_end(), w.scratch.path().join("db/shallow")).map_err(io)?;
            }
            let objects = git(
                &w.target,
                &[
                    "rev-parse",
                    "--path-format=absolute",
                    "--git-path",
                    "objects",
                ],
            )?;
            if objects.trim_end().contains(['\r', '\n']) {
                return Err("invalid object directory".into());
            }
            fs::write(w.scratch.path().join("db/objects/info/alternates"), objects).map_err(io)?;
            let branch = format!("omgs/fix-{id}");
            let reservation = Reservation::record(&w, &branch)?;
            // Atomically reserve a previously absent ref before registering the worktree.
            git(
                &w.target,
                &[
                    "update-ref",
                    "--create-reflog",
                    "-m",
                    &reservation,
                    "--no-deref",
                    &format!("refs/heads/{branch}"),
                    &w.head,
                    &"0".repeat(w.head.len()),
                ],
            )
            .map_err(|e| {
                w.scratch.defer_removal = true;
                format!("cannot reserve {branch} (possibly already exists): {e}")
            })?;
            w.branch = Some(branch.clone());
            w.registered = true;
            if let Err(e) = git(
                &w.target,
                &["worktree", "add", "--no-checkout", &path(&w.work), &branch],
            ) {
                w.registered = registered(
                    &w.target,
                    &w.work,
                    &branch,
                    &w.head,
                    clone::Deadline::after(60000),
                )
                .unwrap_or(false);
                return Err(format!("cannot create worktree: {e}"));
            }
            let file = w.work.join(".git");
            w.link = Some(fs::read(&file).map_err(io)?);
            fs::remove_file(file).map_err(io)?;
            w.run(&["read-tree", &w.head])?;
            w.run(&["checkout-index", "-a"])?;
        } else {
            check_metadata(&w.target)?;
            sandbox::copy_tree(&w.target, &w.work)?;
            check_metadata(&w.work)?;
            w.run(&["add", "-f", "-A", "--", ":/"])?;
        }
        w.identity = Some(platform::directory_identity(&w.work).map_err(io)?);
        w.baseline = w.run(&["write-tree"])?.trim().into();
        Ok(w)
    }

    pub(super) fn run(&self, args: &[&str]) -> Result<String, String> {
        let db = path(&self.scratch.path().join("db"));
        let work = path(&self.work);
        let mut full = vec![
            self.attr_source.as_str(),
            "--git-dir",
            &db,
            "--work-tree",
            &work,
        ];
        full.extend(args);
        git(&self.scratch.path(), &full)
    }
    pub fn path(&self) -> &Path {
        &self.work
    }

    fn intact(&self) -> Result<(), String> {
        if platform::is_link(&self.work.symlink_metadata().map_err(io)?)
            || self.identity != Some(platform::directory_identity(&self.work).map_err(io)?)
        {
            return Err("checkout directory replaced".into());
        }
        Ok(())
    }
    pub fn capture(&self) -> Result<Candidate, String> {
        self.intact()?;
        if let Err(e) = check_metadata(&self.work) {
            supervise::check_interrupted().map_err(io)?;
            return Ok(Candidate {
                violations: vec![e],
                ..Default::default()
            });
        }
        self.run(&["add", "-A", "--", ":/"])?;
        let tree = self.run(&["write-tree"])?.trim().to_string();
        let diff = |flag: &str| {
            self.run(&[
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--no-renames",
                flag,
                if flag == "--patch" {
                    "--full-index"
                } else {
                    "-z"
                },
                &self.baseline,
                &tree,
                "--",
            ])
        };
        let mut c = Candidate::default();
        match diff("--patch") {
            Ok(patch) => c.patch = patch,
            Err(e) if e == "non-UTF8 git output" => c.violations.push("non-UTF8 patch".into()),
            Err(e) => return Err(e),
        }
        let raw = diff("--raw")?;
        let mut records = raw.split_terminator('\0');
        while let Some(header) = records.next() {
            let name = records.next().ok_or("invalid git diff")?;
            if !header
                .trim_start_matches(':')
                .split_whitespace()
                .take(2)
                .all(|m| matches!(m, "000000" | "100644" | "100755"))
            {
                c.violations.push("symlink or submodule change".into());
            }
            let file = name.rsplit('/').next().unwrap().to_ascii_lowercase();
            let mut modes = header.trim_start_matches(':').split_whitespace();
            let mut blob = |rev: &str| {
                if modes.next()? == "000000" {
                    return Some(String::new());
                }
                self.run(&["cat-file", "blob", &format!("{rev}:{name}")])
                    .ok()
            };
            let pip = file.contains("requirements") || file.starts_with("constraints");
            let file = match file.as_str() {
                "npm-shrinkwrap.json" => "package-lock.json",
                f if pip && f.ends_with(".txt") => "requirements.txt",
                f => f,
            };
            let sums = name.strip_suffix("go.mod").and_then(|dir| {
                self.run(&["cat-file", "blob", &format!("{tree}:{dir}go.sum")])
                    .ok()
            });
            let safe = match file {
                "gemfile" | "pom.xml" | "pipfile" | "packages.config" | "build.gradle"
                | "build.gradle.kts" | "setup.py" => false,
                _ if super::risk::siblings(file).is_some() => blob(&self.baseline)
                    .zip(blob(&tree))
                    .and_then(|(a, b)| dependencies(file, &a, &b, sums.as_deref().unwrap_or("")))
                    .unwrap_or(false),
                _ => true,
            };
            if !safe {
                c.violations
                    .push(format!("dependency edit requires manual review: {name}"));
            }
            c.files.push(name.into());
        }
        if c.patch.contains('\0')
            || diff("--numstat")?
                .split('\0')
                .any(|s| s.starts_with("-\t-\t"))
        {
            c.violations.push("binary change".into());
        }
        c.tree = tree;
        Ok(c)
    }

    // Materialize the exact captured index in a new directory. No traversal of
    // provider leftovers, including a replacement .git file, is required.
    pub fn materialize(&mut self, c: &Candidate) -> Result<(), String> {
        self.intact()?;
        if self.run(&["write-tree"])?.trim() != c.tree {
            return Err("candidate index changed".into());
        }
        self.retire()?;
        self.identity = Some(platform::directory_identity(&self.work).map_err(io)?);
        self.run(&["checkout-index", "-a"])?;
        Ok(())
    }

    fn retire(&self) -> Result<(), String> {
        let old = self
            .scratch
            .path()
            .join(platform::random_nonce().map_err(io)?);
        if let Err(e) = fs::rename(&self.work, old) {
            if e.kind() != std::io::ErrorKind::NotFound {
                return Err(io(e));
            }
        }
        fs::create_dir(&self.work).map_err(io)
    }

    pub fn cleanup(&mut self) -> Result<(), String> {
        if self.registered {
            if let Some(link) = &self.link {
                self.retire()?;
                fs::write(self.work.join(".git"), link).map_err(io)?;
            }
            let work = path(&self.work);
            if let Err(e) = git(&self.target, &["worktree", "remove", "--force", &work]) {
                let key = format!("worktree {}", work.replace('\\', "/"));
                if git(&self.target, &["worktree", "list", "--porcelain", "-z"])?
                    .split('\0')
                    .any(|s| s == key)
                {
                    return Err(e);
                }
            }
            self.registered = false;
        }
        if let Some(branch) = &self.branch {
            git(
                &self.target,
                &[
                    "update-ref",
                    "--no-deref",
                    "-d",
                    &format!("refs/heads/{branch}"),
                    &self.head,
                ],
            )
            .map_err(|_| "could not delete branch safely; its tip may have changed")?;
            self.branch = None;
        }
        self.scratch.cleanup()
    }
}
impl Drop for Workspace {
    fn drop(&mut self) {
        if !self.scratch.defer_removal
            && self.cleanup().is_err()
            && (self.registered || self.branch.is_some())
        {
            self.scratch.defer_removal = true;
        }
    }
}

#[test]
fn sha256_checkout_uses_its_own_attribute_tree() {
    let mut fixture = Scratch::create("fix").unwrap();
    let root = fixture.path();
    git(&root, &["init", "--template=", "--object-format=sha256"]).unwrap();
    fs::write(root.join("file"), "original\n").unwrap();
    fs::write(root.join(".gitattributes"), "file -diff\n").unwrap();
    git(&root, &["add", "."]).unwrap();
    git(
        &root,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-m",
            "fixture",
        ],
    )
    .unwrap();
    let mut w = Workspace::new(&root, "omgs-0123456789abcdef").unwrap();
    assert_eq!(w.head.len(), 64);
    fs::write(w.path().join("file"), "fixed\n").unwrap();
    assert!(w.capture().unwrap().patch.contains("+fixed"));
    w.cleanup().unwrap();
    fixture.cleanup().unwrap();
}

pub(crate) const RECORD: &str = "reservation.json";
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Reservation {
    target: PathBuf,
    target_id: (u64, u64),
    common_id: (u64, u64),
    work: PathBuf,
    branch: String,
    head: String,
}

fn common_id(target: &Path, deadline: clone::Deadline) -> Result<(u64, u64), String> {
    let dir = git_until(
        target,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
        deadline,
    )?;
    platform::directory_identity(Path::new(dir.trim_end())).map_err(io)
}

fn registered(
    target: &Path,
    work: &Path,
    branch: &str,
    head: &str,
    deadline: clone::Deadline,
) -> Result<bool, String> {
    let list = git_until(target, &["worktree", "list", "--porcelain", "-z"], deadline)?;
    let expected = format!(
        "worktree {}\0HEAD {head}\0branch refs/heads/{branch}",
        path(work).replace('\\', "/")
    );
    // The administrative pointer is deliberately absent during dispatch.
    // Only the initialization lock at this exact path belongs to an interrupted add.
    let key = format!("worktree {}\0", path(work).replace('\\', "/"));
    Ok(list.split("\0\0").any(|entry| {
        if entry.starts_with(&key) && entry.split('\0').any(|s| s == "locked initializing") {
            return !entry
                .split('\0')
                .any(|s| s.starts_with("branch ") && s != format!("branch refs/heads/{branch}"));
        }
        entry
            .trim_end_matches('\0')
            .strip_prefix(&expected)
            .is_some_and(|tail| tail.is_empty() || tail.starts_with("\0prunable "))
    }))
}

impl Reservation {
    fn record(w: &Workspace, branch: &str) -> Result<String, String> {
        let r = Self {
            target: w.target.clone(),
            target_id: platform::directory_identity(&w.target).map_err(io)?,
            common_id: common_id(&w.target, clone::Deadline::after(60000))?,
            work: w.work.clone(),
            branch: branch.into(),
            head: w.head.clone(),
        };
        let payload = w.scratch.path();
        platform::write_private_new(
            &payload.join(RECORD),
            &serde_json::to_vec(&r).map_err(|e| e.to_string())?,
        )
        .map_err(io)?;
        Ok(payload
            .parent()
            .unwrap()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned())
    }

    fn release(&self, root: &Path, deadline: clone::Deadline) -> Result<(), String> {
        let git = |root: &Path, args: &[&str]| git_until(root, args, deadline);
        let target = &self.target;
        let work = root.join("payload/checkout");
        if target
            .symlink_metadata()
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            && target.parent().is_some_and(Path::is_dir)
        {
            return Ok(());
        }
        let marker = root
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("invalid scratch name")?;
        if !self
            .branch
            .strip_prefix("omgs/fix-")
            .is_some_and(model::is_fingerprint)
            || !matches!(self.head.len(), 40 | 64)
            || !self.head.bytes().all(|c| c.is_ascii_hexdigit())
            || self.work != work
            || !target.is_absolute()
            || target.canonicalize().map_err(io)? != *target
            || platform::directory_identity(target).map_err(io)? != self.target_id
            || !target.join(".git").try_exists().map_err(io)?
            || common_id(target, deadline)? != self.common_id
        {
            return Ok(());
        }
        let reference = format!("refs/heads/{}", self.branch);
        // The atomic reservation also tagged the reflog. A crash before it
        // succeeded must never delete a pre-existing branch at the same tip.
        if git(
            target,
            &["for-each-ref", "--format=%(objectname)", &reference],
        )?
        .trim()
            != self.head
            || git(
                target,
                &["reflog", "show", "-1", "--format=%gs", &reference],
            )?
            .trim()
                != marker
        {
            return Ok(());
        }
        if registered(target, &work, &self.branch, &self.head, deadline)? {
            if work.symlink_metadata().is_ok() {
                fs::rename(
                    &work,
                    work.with_file_name(platform::random_nonce().map_err(io)?),
                )
                .map_err(io)?;
            }
            git(
                target,
                &["worktree", "remove", "--force", "--force", &path(&work)],
            )?;
        } else if git(target, &["worktree", "list", "--porcelain", "-z"])?
            .split('\0')
            .any(|s| s == format!("branch {reference}"))
        {
            return Ok(());
        }
        git(
            target,
            &["update-ref", "--no-deref", "-d", &reference, &self.head],
        )?;
        Ok(())
    }
}

/// Called under the scratch owner lock, before removing a stale payload.
pub(crate) fn recover(root: &Path, bytes: &[u8], deadline: clone::Deadline) -> Result<(), String> {
    let record: Reservation = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    record.release(root, deadline)
}

#[test]
fn expired_recovery_budget_even_blocks_cleanup() {
    assert!(git_until(
        Path::new("."),
        &["worktree", "list"],
        clone::Deadline::after(0)
    )
    .unwrap_err()
    .contains("deadline"));
}
