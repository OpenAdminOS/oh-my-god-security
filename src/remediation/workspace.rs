use crate::{clone, model, paths, platform, sandbox, scratch::Scratch, supervise};
use platform::mxc_path as path;
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    process::Stdio,
};

fn git(root: &Path, args: &[&str]) -> Result<String, String> {
    let exe = platform::which("git").ok_or("git unavailable")?;
    let mut cmd = clone::isolated_git(&exe, &[], None, false);
    for name in ["GIT_SSL_CAINFO", "GIT_SSL_CAPATH", "GIT_ASKPASS"] {
        cmd.env_remove(name);
    }
    cmd.current_dir(root)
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
    let r = supervise::run(
        cmd,
        &supervise::Limits {
            wall_ms: 60000,
            cpu_secs: None,
            file_size_bytes: None,
            open_files: None,
            memory_bytes: None,
            tasks: None,
            output_cap_bytes: 8 << 20,
        },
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
        return Err("isolated git operation failed or exceeded its limits".into());
    }
    String::from_utf8(r.stdout_bytes).map_err(|_| "non-UTF8 git output".into())
}

#[derive(Debug, Default)]
pub struct Candidate {
    pub patch: String,
    pub files: Vec<String>,
    pub violations: Vec<String>,
    tree: String,
}

impl Candidate {
    pub fn check(
        &self,
        allowed: &BTreeSet<String>,
        protected: &BTreeSet<String>,
    ) -> Result<(), String> {
        if self.patch.is_empty() {
            return Err("empty patch".into());
        }
        if !self.violations.is_empty() {
            return Err(self.violations.join("; "));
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
    scratch: Scratch,
    target: PathBuf,
    work: PathBuf,
    baseline: String,
    branch: Option<String>,
    head: String,
    link: Option<Vec<u8>>,
    registered: bool,
    identity: Option<(u64, u64)>,
}

fn io(e: std::io::Error) -> String {
    e.to_string()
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
                .map_err(|_| "repository needs a valid HEAD")?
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
        if repo {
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
            git(
                &w.target,
                &[
                    "worktree",
                    "add",
                    "--no-checkout",
                    "-b",
                    &branch,
                    &path(&w.work),
                    &w.head,
                ],
            )
            .map_err(|_| format!("cannot create worktree; branch {branch} may already exist"))?;
            w.branch = Some(branch);
            w.registered = true;
            let file = w.work.join(".git");
            w.link = Some(fs::read(&file).map_err(io)?);
            fs::remove_file(file).map_err(io)?;
            w.run(&["read-tree", &w.head])?;
            w.run(&["checkout-index", "-a"])?;
        } else {
            sandbox::copy_tree(&w.target, &w.work)?;
            w.run(&["add", "-f", "-A", "--", ":/"])?;
        }
        w.identity = Some(platform::directory_identity(&w.work).map_err(io)?);
        w.baseline = w.run(&["write-tree"])?.trim().into();
        Ok(w)
    }

    fn run(&self, args: &[&str]) -> Result<String, String> {
        let db = path(&self.scratch.path().join("db"));
        let work = path(&self.work);
        let mut full = vec!["--git-dir", &db, "--work-tree", &work];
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
        self.run(&["add", "-A", "--", ":/"])?;
        let tree = self.run(&["write-tree"])?.trim().to_string();
        let diff = |flag: &str| {
            self.run(&[
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--no-renames",
                flag,
                "-z",
                &self.baseline,
                &tree,
                "--",
            ])
        };
        let mut c = Candidate {
            patch: diff("--patch")?,
            ..Default::default()
        };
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
            c.files.push(name.into());
        }
        if diff("--numstat")?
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
        fs::rename(&self.work, old).map_err(io)?;
        fs::create_dir(&self.work).map_err(io)
    }

    pub fn cleanup(&mut self) -> Result<(), String> {
        if self.registered {
            if let Some(link) = &self.link {
                self.retire()?;
                fs::write(self.work.join(".git"), link).map_err(io)?;
            }
            git(
                &self.target,
                &["worktree", "remove", "--force", &path(&self.work)],
            )?;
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
        let _ = self.cleanup();
    }
}
