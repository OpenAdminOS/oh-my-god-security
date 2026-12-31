use super::FixBrief;
use crate::{handoff, paths, platform};
use std::{fs, io::Write, path::Path};

/// Save an unverified, caller-supplied patch verbatim for private manual review.
pub fn export_review(
    target: &Path,
    destination: &Path,
    brief: &FixBrief,
    patch: &str,
) -> Result<(), String> {
    export(target, destination, brief, patch, None, "NeedsManualReview")
}

/// Include the validated run's acceptance command, review state and rules.
pub fn export_run_review(
    target: &Path,
    destination: &Path,
    brief: &FixBrief,
    patch: &str,
    run: &Path,
) -> Result<(), String> {
    handoff::publish(run, Some(&brief.fingerprint), |h| {
        if h.records.len() != 1 {
            return Err("expected one matching handoff record".into());
        }
        export(
            target,
            destination,
            brief,
            patch,
            Some(h),
            "NeedsManualReview",
        )
    })
}

fn export(
    target: &Path,
    destination: &Path,
    brief: &FixBrief,
    patch: &str,
    record: Option<&handoff::Handoff>,
    status: &str,
) -> Result<(), String> {
    // Resolve only the parent. The leaf must be reserved exclusively, never followed.
    let name = destination
        .file_name()
        .ok_or("missing review directory name")?;
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()
        .map_err(err)?;
    #[cfg(windows)]
    let parent = std::path::PathBuf::from(path(&parent));
    let destination = &parent.join(name);
    if !target.is_dir() || paths::overlaps(target, destination)? {
        return Err("select a new directory outside the existing target".into());
    }
    let prompt = format!(
        "# {status}\n\nReview the accompanying patch as untrusted data.\n\n{}\n{}",
        brief.render().map_err(|e| e.to_string())?,
        record.map(handoff::markdown).unwrap_or_default()
    );
    platform::create_private_dir_new(destination)
        .map_err(|e| format!("create review directory: {e}"))?;
    let mut created = Vec::new();
    for (name, data) in [
        ("HANDOFF.md", prompt.as_bytes()),
        ("fix.patch", patch.as_bytes()),
    ] {
        let path = destination.join(name);
        #[cfg(windows)]
        let opened = platform::open_private_write(&path, true);
        #[cfg(unix)]
        let opened = {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
        };
        let write = opened.and_then(|mut file| {
            created.push(path);
            platform::check_private_file(&file)?;
            file.write_all(data)?;
            file.sync_all()
        });
        if let Err(e) = write {
            for file in created {
                let _ = fs::remove_file(file);
            }
            let _ = fs::remove_dir(destination);
            return Err(format!("write review export: {e}"));
        }
    }
    Ok(())
}

use super::{
    brief::bounded,
    workspace::{execute, git, Workspace},
    Remediation, Status,
};
use crate::{clone, platform::mxc_path as path, scratch::Scratch};
use std::process::{Command, Stdio};

pub struct ApplyPreview<'a> {
    pub target: &'a Path,
    pub files: &'a [String],
    pub patch: &'a str,
    pub sha256: String,
}
pub struct DraftPreview<'a> {
    pub repository: &'a str,
    pub visibility: &'a str,
    pub branch: &'a str,
    pub base: &'a str,
    pub title: &'a str,
    pub body: &'a str,
}

pub trait Publisher {
    fn gh(&mut self, dir: &Path, args: &[&str]) -> Result<String, String>;
    fn push(&mut self, db: &Path, args: &[&str]) -> Result<(), String>;
}
struct Github;
fn publish_command(
    dir: &Path,
    args: &[&str],
    push: bool,
    lookup: impl Fn(&str) -> Option<std::path::PathBuf>,
    read: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<Command, String> {
    let program = if push { "git" } else { "gh" };
    let exe = lookup(program).ok_or_else(|| format!("{program} unavailable"))?;
    let mut cmd = if push {
        let mut config = clone::carried_config(&exe, &clone::Deadline::after(15000))?;
        config.retain(|(key, _)| key.to_ascii_lowercase().starts_with("http."));
        let mut cmd = clone::isolated_git(&exe, &config, None, false);
        cmd.env("GCM_INTERACTIVE", "Never").args([
            "--git-dir",
            ".",
            "-c",
            "core.longpaths=true",
            "-c",
            "credential.https://github.com.helper=",
            "-c",
            "credential.https://github.com.helper=!gh auth git-credential",
        ]);
        cmd
    } else {
        clone::host_git(&exe)
    };
    for key in ["GIT_ASKPASS", "GIT_SSL_CAINFO", "GIT_SSL_CAPATH"] {
        cmd.env_remove(key);
    }
    for key in ["GH_TOKEN", "GITHUB_TOKEN", "GH_CONFIG_DIR"] {
        if let Some(value) = read(key) {
            cmd.env(key, value);
        }
    }
    cmd.current_dir(dir)
        .stdin(Stdio::null())
        .env("GH_PROMPT_DISABLED", "1")
        .env("GH_HOST", "github.com")
        .args(args);
    Ok(cmd)
}

impl Publisher for Github {
    fn gh(&mut self, dir: &Path, args: &[&str]) -> Result<String, String> {
        execute(publish_command(dir, args, false, platform::which, |k| {
            std::env::var_os(k)
        })?)
        .map_err(|e| format!("GitHub request failed: {e}"))
    }
    fn push(&mut self, db: &Path, args: &[&str]) -> Result<(), String> {
        execute(publish_command(db, args, true, platform::which, |k| {
            std::env::var_os(k)
        })?)
        .map(|_| ())
        .map_err(|e| format!("GitHub push failed: {e}"))
    }
}
fn settings(root: &Path, pattern: &str) -> Result<Vec<(String, Option<String>)>, String> {
    let mut cmd = clone::host_git(&platform::which("git").ok_or("git unavailable")?);
    cmd.current_dir(root)
        .env_remove("GIT_ASKPASS")
        .env_remove("GIT_SSL_CAINFO")
        .env_remove("GIT_SSL_CAPATH")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.longpaths=true",
            "-c",
            "core.hooksPath=",
            "config",
            "--includes",
            "--null",
            "--get-regexp",
            pattern,
        ]);
    Ok(clone::parse_config_null(&clone::bounded(
        cmd,
        &clone::Deadline::after(15000),
        15000,
    )?))
}

impl Remediation {
    fn verified(&self) -> Result<&str, String> {
        if self.status != Status::VerifiedFixed {
            return Err("verified fix required".into());
        }
        Ok(&self.brief.as_ref().ok_or("missing brief")?.fingerprint)
    }

    pub fn export(&self, destination: &Path) -> Result<(), String> {
        let brief = self
            .brief
            .as_ref()
            .ok_or_else(|| format!("{:?}: no patch to export; see fix proposal", self.status))?;
        let status = format!(
            "{:?}\n\n{}",
            self.status,
            handoff::markdown_data("Diagnostics", &self.diagnostics.join("\n"))
        );
        let write = |h: Option<&handoff::Handoff>| {
            export(&self.target, destination, brief, self.patch(), h, &status)
        };
        if self
            .run
            .join("findings.json")
            .try_exists()
            .map_err(|e| e.to_string())?
        {
            handoff::publish(&self.run, Some(&brief.fingerprint), |h| write(Some(h)))
        } else {
            write(None)
        }
    }

    pub fn apply_local(
        &self,
        confirm: Option<&dyn Fn(&ApplyPreview<'_>) -> bool>,
    ) -> Result<(), String> {
        self.verified()?;
        if !confirm.is_some_and(|f| {
            f(&ApplyPreview {
                target: &self.target,
                files: self.files(),
                patch: self.patch(),
                sha256: self.patch_sha256(),
            })
        }) {
            return Err("apply declined".into());
        }
        let mut scratch = Scratch::create_checked("fix", |p| {
            if paths::overlaps(p, &self.target)? {
                Err("scratch overlaps target".into())
            } else {
                Ok(())
            }
        })?;
        let root = scratch.path();
        git(&root, &["init", "--bare", "--template=", "db"])?;
        let patch = root.join("fix.patch");
        platform::write_private_new(&patch, self.patch().as_bytes()).map_err(|e| e.to_string())?;
        // Never open the target's Git configuration for apply. Its filters,
        // includes, hooks and index are absent from this private database.
        let mut args = vec![
            format!("--git-dir={}", path(&root.join("db"))),
            format!("--work-tree={}", path(&self.target)),
        ];
        if !self.folder {
            for (k, v) in settings(&self.target, r"^core\.(autocrlf|eol|safecrlf)$")? {
                args.extend([
                    "-c".into(),
                    format!("{k}={}", v.as_deref().unwrap_or("true")),
                ]);
            }
        }
        let apply = |target: &Path, flags: &[&str]| {
            let mut options = args.clone();
            options[1] = format!("--work-tree={}", path(target));
            let mut a: Vec<_> = options.iter().map(String::as_str).collect();
            a.extend(["apply", "--whitespace=nowarn"]);
            a.extend_from_slice(flags);
            let name = path(&patch);
            a.push(&name);
            git(target, &a)
        };
        apply(&self.target, &["--check"])?;
        // Rehearse on the exact dirty inputs with the same line-ending rules.
        let shadow = root.join("preview");
        fs::create_dir(&shadow).map_err(err)?;
        let mut originals = Vec::new();
        let mut missing = std::collections::BTreeSet::new();
        for name in self.files() {
            let rel = Path::new(name);
            let before = read_file(&self.target, rel)?;
            if before.as_ref().is_some_and(|f| f.mode.readonly()) {
                return Err(format!("read-only input: {}", rel.display()));
            }
            for parent in rel.ancestors().skip(1) {
                if !self.target.join(parent).exists() {
                    missing.insert(parent.to_owned());
                }
                let attrs = parent.join(".gitattributes");
                if !shadow.join(&attrs).exists() {
                    if let Some(file) = read_file(&self.target, &attrs)? {
                        file.save(&shadow.join(attrs))?;
                    }
                }
            }
            if let Some(file) = &before {
                if !shadow.join(rel).exists() {
                    file.save(&shadow.join(rel))?;
                }
            }
            originals.push((rel, before));
        }
        apply(&shadow, &[])?;
        let mut plan = Vec::new();
        for (rel, before) in originals {
            let after = read_file(&shadow, rel)?;
            #[cfg(unix)]
            let mut after = after;
            #[cfg(unix)]
            if let (Some(old), Some(new)) = (&before, &mut after) {
                use std::os::unix::fs::PermissionsExt;
                let mode = old.mode.mode();
                let exec = new.mode.mode() & 0o111;
                new.mode.set_mode(if (mode ^ exec) & 0o100 == 0 {
                    mode
                } else {
                    mode & !0o111 | exec
                });
            }
            if before == after || before != read_file(&self.target, rel)? {
                return Err(format!(
                    "unchanged or concurrently edited input: {}",
                    rel.display()
                ));
            }
            plan.push((rel, before, after));
        }
        let result = install(&self.target, &plan, || {
            apply(&self.target, &["--reverse", "--check"]).map(|_| ())
        });
        if result.is_err() {
            for parent in missing.iter().rev() {
                let _ = fs::remove_dir(self.target.join(parent));
            }
        }
        result?;
        scratch.cleanup().map_err(applied)
    }

    pub fn open_draft_pr(
        &self,
        repo: &str,
        base: &str,
        confirm: Option<&dyn Fn(&DraftPreview<'_>) -> bool>,
    ) -> Result<String, String> {
        self.publish_with(repo, base, confirm, &mut Github)
    }
    pub fn publish_with(
        &self,
        repo: &str,
        base: &str,
        confirm: Option<&dyn Fn(&DraftPreview<'_>) -> bool>,
        client: &mut dyn Publisher,
    ) -> Result<String, String> {
        let id = self.verified()?;
        let confirm = confirm.ok_or("publication declined")?;
        let part = |p: &str| {
            !p.is_empty()
                && !p.starts_with(['-', '.'])
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        };
        if self.folder
            || !repo
                .split_once('/')
                .is_some_and(|(a, b)| part(a) && part(b))
            || !base.split('/').all(part)
        {
            return Err("expected GitHub owner/repository and branch".into());
        }
        let mut w = Workspace::new(&self.target, id)?;
        if w.head != self.head {
            return Err("target HEAD changed".into());
        }
        let root = w.scratch.path();
        git(&root, &["check-ref-format", &format!("refs/heads/{base}")])?;
        let branch = w.branch.clone().ok_or("expected git checkout")?;
        let names = git(
            &self.target,
            &[
                "config",
                "--local",
                "--includes",
                "--name-only",
                "--null",
                "--list",
            ],
        )?;
        if names.split('\0').any(|k| {
            let k = k.to_ascii_lowercase();
            k.starts_with("credential.")
                || k.starts_with("url.")
                || k.contains("proxy")
                || k.starts_with("http.")
        }) {
            return Err("repository-local transport override refused".into());
        }
        let endpoint = format!(
            "repos/{repo}/compare/{}...{}",
            base.replace('/', "%2F"),
            self.head
        );
        let ahead = client.gh(&root, &["api", &endpoint, "--jq", ".ahead_by"]);
        let message =
            "cannot confirm local HEAD is contained in the remote base; push or rebase first";
        match ahead {
            Ok(n) if n.trim() == "0" => {}
            Err(e) => return Err(format!("{message}: {}", bounded(&e))),
            _ => return Err(message.into()),
        }
        let visibility = client
            .gh(
                &root,
                &[
                    "repo",
                    "view",
                    repo,
                    "--json",
                    "visibility",
                    "--jq",
                    ".visibility",
                ],
            )
            .map_err(|e| bounded(&e))?;
        let visibility = visibility.trim();
        if !matches!(visibility, "PUBLIC" | "PRIVATE" | "INTERNAL") {
            return Err("unknown repository visibility".into());
        }
        let title = "fix: enforce expected behavior";
        let body = "Updates project behavior and passes the selected local checks. Please review the proposed change.";
        if !confirm(&DraftPreview {
            repository: repo,
            visibility,
            branch: &branch,
            base,
            title,
            body,
        }) {
            return Err("publication declined".into());
        }
        let patch = root.join("fix.patch");
        platform::write_private_new(&patch, self.patch().as_bytes()).map_err(|e| e.to_string())?;
        w.run(&["apply", "--cached", "--whitespace=nowarn", &path(&patch)])?;
        let tree = w.run(&["write-tree"])?;
        if tree.trim() != self.candidate.tree {
            return Err("commit would differ from verified tree".into());
        }
        let identity = settings(&self.target, r"^user\.(name|email)$")?;
        let get = |key: &str| {
            identity
                .iter()
                .rev()
                .find(|(k, _)| k == key)
                .and_then(|(_, v)| v.as_ref())
                .ok_or("configure git name and email")
        };
        let commit = w.run(&[
            "-c",
            &format!("user.name={}", get("user.name")?),
            "-c",
            &format!("user.email={}", get("user.email")?),
            "commit-tree",
            tree.trim(),
            "-p",
            &self.head,
            "-m",
            title,
        ])?;
        let commit = commit.trim();
        let db = root.join("db");
        let reference = format!("refs/heads/{branch}");
        let url = format!("https://github.com/{repo}.git");
        client
            .push(
                &db,
                &[
                    "push",
                    "--no-verify",
                    // An empty lease requires the remote branch to be absent.
                    &format!("--force-with-lease={reference}:"),
                    &url,
                    &format!("{commit}:{reference}"),
                ],
            )
            .map_err(|e| bounded(&e))?;

        // Transfer objects into the local store through a private recipient.
        // Neither the target's transport config nor its refs are used for fetch.
        let retain = || -> Result<(), String> {
            let objects = git(
                &self.target,
                &[
                    "rev-parse",
                    "--path-format=absolute",
                    "--git-path",
                    "objects",
                ],
            )?;
            let mut cmd = clone::isolated_git(
                &platform::which("git").ok_or("git unavailable")?,
                &[],
                None,
                false,
            );
            cmd.current_dir(&root)
                .stdin(Stdio::null())
                .env_remove("GIT_ASKPASS")
                .env_remove("GIT_SSL_CAINFO")
                .env_remove("GIT_SSL_CAPATH")
                .env("GIT_OBJECT_DIRECTORY", objects.trim_end())
                .args([
                    "--git-dir",
                    "db",
                    "-c",
                    "protocol.file.allow=always",
                    "-c",
                    "core.longpaths=true",
                    "fetch",
                    "--no-write-fetch-head",
                    "--no-tags",
                    "--no-auto-maintenance",
                    "--no-recurse-submodules",
                    &path(&db),
                    commit,
                ]);
            execute(cmd)?;
            git(
                &self.target,
                &["update-ref", "--no-deref", &reference, commit, &self.head],
            )?;
            Ok(())
        };
        retain()
            .map_err(|e| format!("pushed {branch} at {commit}, local retention failed: {e}"))?;
        w.branch = None;
        let draft = client
            .gh(
                &root,
                &[
                    "pr", "create", "--repo", repo, "--draft", "--head", &branch, "--base", base,
                    "--title", title, "--body", body,
                ],
            )
            .map_err(|e| format!("pushed {branch}, draft creation failed: {}", bounded(&e)));
        w.cleanup()
            .map_err(|e| format!("pushed {branch}, cleanup failed: {e}"))?;
        draft
    }
}

fn applied(error: String) -> String {
    format!("patch already applied; post-apply check or cleanup failed: {error}")
}

#[test]
fn late_apply_errors_warn_against_reapplying() {
    for reason in ["reverse check", "scratch cleanup"] {
        let message = applied(reason.into());
        assert!(message.contains("already applied") && message.contains(reason));
    }
}

fn err(e: std::io::Error) -> String {
    e.to_string()
}

#[derive(PartialEq, Eq)]
struct SavedFile {
    bytes: Vec<u8>,
    mode: fs::Permissions,
}

impl SavedFile {
    fn save(&self, p: &Path) -> Result<(), String> {
        fs::create_dir_all(p.parent().ok_or("missing parent")?).map_err(err)?;
        let mut f = fs::File::create_new(p).map_err(err)?;
        f.write_all(&self.bytes).map_err(err)?;
        f.set_permissions(self.mode.clone()).map_err(err)
    }
}

fn read_file(root: &Path, rel: &Path) -> Result<Option<SavedFile>, String> {
    for name in rel
        .ancestors()
        .filter(|n| !n.as_os_str().is_empty())
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        match root.join(name).symlink_metadata() {
            Ok(m) if platform::is_link(&m) => return Err("linked path refused".into()),
            Ok(m) if name == rel && !m.is_file() => return Err("non-file input".into()),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(err(e)),
        }
    }
    let p = root.join(rel);
    Ok(Some(SavedFile {
        bytes: fs::read(&p).map_err(err)?,
        mode: p.metadata().map_err(err)?.permissions(),
    }))
}

type Change<'a> = (&'a Path, Option<SavedFile>, Option<SavedFile>);

fn install(
    root: &Path,
    plan: &[Change<'_>],
    verify: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let check = || crate::supervise::check_interrupted().map_err(err);
    // Reserve recovery data before changing anything, even if a later write
    // fills the volume. Scratch recovery must never reclaim these originals.
    let backup = platform::scratch_root().map_err(err)?.join(format!(
        "restore-{}",
        platform::random_nonce().map_err(err)?
    ));
    if paths::overlaps(root, &backup)? {
        return Err("backup overlaps target".into());
    }
    platform::create_private_dir_new(&backup).map_err(err)?;
    let mut written = 0;
    let result = (|| {
        for (rel, before, _) in plan {
            check()?;
            if let Some(file) = before {
                let path = backup.join(rel);
                fs::create_dir_all(path.parent().unwrap()).map_err(err)?;
                platform::write_private_new(&path, &file.bytes).map_err(err)?;
            }
        }
        for (rel, before, after) in plan {
            check()?;
            replace(root, rel, before, after).map_err(|e| format!("{}: {e}", rel.display()))?;
            written += 1;
        }
        for (rel, _, after) in plan {
            if read_file(root, rel)? != *after {
                return Err(format!("apply readback mismatch for {}", rel.display()));
            }
        }
        verify()?;
        check()
    })();
    if let Err(e) = result {
        let mut failed = Vec::new();
        for (rel, before, after) in plan[..written].iter().rev() {
            if restore(root, rel, before, after).is_err() {
                failed.push(rel.display().to_string());
            }
        }
        if !failed.is_empty() {
            return Err(format!(
                "apply failed; could not restore {}: {e}; originals saved in {}",
                failed.join(", "),
                backup.display()
            ));
        }
        let cleanup = fs::remove_dir_all(&backup)
            .err()
            .map(|e| format!("; remove {}: {e}", backup.display()))
            .unwrap_or_default();
        return Err(format!("apply failed; rolled back: {e}{cleanup}"));
    }
    fs::remove_dir_all(&backup).map_err(|e| applied(format!("remove {}: {e}", backup.display())))
}

fn restore(
    root: &Path,
    rel: &Path,
    before: &Option<SavedFile>,
    after: &Option<SavedFile>,
) -> Result<(), String> {
    if read_file(root, rel)? == *before {
        return Ok(());
    }
    replace(root, rel, after, before)
}

fn replace(
    root: &Path,
    rel: &Path,
    expected: &Option<SavedFile>,
    desired: &Option<SavedFile>,
) -> Result<(), String> {
    let unchanged = || {
        if read_file(root, rel)? != *expected {
            return Err("concurrent edit".to_string());
        }
        Ok(())
    };
    unchanged()?;
    if expected.iter().chain(desired).any(|f| f.mode.readonly()) {
        return Err("read-only file".into());
    }
    let dest = root.join(rel);
    let Some(file) = desired else {
        return fs::remove_file(dest).map_err(err);
    };
    fs::create_dir_all(dest.parent().ok_or("missing parent")?).map_err(err)?;
    let temp = dest.with_file_name(platform::random_nonce().map_err(err)?);
    let mut options = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = options
        .write(true)
        .create_new(true)
        .open(&temp)
        .map_err(err)?;
    let result = (|| {
        f.write_all(&file.bytes).map_err(err)?;
        f.set_permissions(file.mode.clone()).map_err(err)?;
        f.sync_all().map_err(err)?;
        drop(f);
        unchanged()?;
        fs::rename(&temp, &dest).map_err(err)
    })();
    if result.is_err() {
        if let Err(e) = fs::remove_file(&temp) {
            return Err(format!("remove temporary file {}: {e}", temp.display()));
        }
    }
    result
}

#[cfg(test)]
mod publication_tests {
    use super::*;
    fn build(push: bool) -> Command {
        publish_command(
            Path::new("."),
            &["fixture"],
            push,
            |name| {
                if name == "git" {
                    platform::which(name)
                } else {
                    Some(name.into())
                }
            },
            |_| Some("example-placeholder".into()),
        )
        .unwrap()
    }
    #[test]
    fn review_reset_helper_list() {
        let cmd = build(true);
        let args: Vec<_> = cmd.get_args().map(|a| a.to_str().unwrap()).collect();
        let helpers: Vec<_> = args
            .iter()
            .copied()
            .filter(|s| s.contains("helper="))
            .collect();
        assert_eq!(
            helpers,
            [
                "credential.https://github.com.helper=",
                "credential.https://github.com.helper=!gh auth git-credential"
            ]
        );
        assert!(args.ends_with(&["-c", helpers[0], "-c", helpers[1], "fixture"]));
    }
    #[test]
    fn review_matching_github_environment() {
        for push in [true, false] {
            let cmd = build(push);
            for name in ["GH_TOKEN", "GITHUB_TOKEN", "GH_CONFIG_DIR"] {
                assert!(cmd
                    .get_envs()
                    .any(|(k, v)| k == name && v == Some("example-placeholder".as_ref())));
            }
        }
    }
    #[test]
    fn review_command_arguments() {
        for push in [true, false] {
            let cmd = build(push);
            assert_eq!(cmd.get_current_dir(), Some(Path::new(".")));
            assert_eq!(cmd.get_args().last(), Some("fixture".as_ref()));
            assert!(cmd
                .get_envs()
                .any(|(k, v)| k == "GH_HOST" && v == Some("github.com".as_ref())));
            assert!(cmd
                .get_envs()
                .any(|(k, v)| k == "GH_PROMPT_DISABLED" && v == Some("1".as_ref())));
        }
    }
}

#[test]
fn restore_respects_concurrent_removal() {
    let scratch = Scratch::create("fix").unwrap();
    let root = scratch.path();
    let rel = Path::new("file");
    fs::write(root.join(rel), "dirty").unwrap();
    let before = read_file(&root, rel).unwrap();
    fs::write(root.join(rel), "fixed").unwrap();
    let after = read_file(&root, rel).unwrap();
    fs::remove_file(root.join(rel)).unwrap();
    assert!(restore(&root, rel, &before, &after).is_err());
    assert!(!root.join(rel).exists());
}

#[test]
fn push_carries_only_transport_settings() {
    if std::env::var_os("OMGS_TEST_PUSH_CONFIG").is_none() {
        let scratch = Scratch::create("fix").unwrap();
        let home = scratch.path();
        fs::write(home.join(".gitconfig"), "[http]\nproxy = http://proxy.invalid\nsslCAInfo = fixture.pem\n[credential]\nhelper = unwanted\nusername = unwanted\n").unwrap();
        assert!(Command::new(std::env::current_exe().unwrap())
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("XDG_CONFIG_HOME", &home)
            .env("OMGS_TEST_PUSH_CONFIG", "1")
            .arg("push_carries_only_transport_settings")
            .status()
            .unwrap()
            .success());
        return;
    }
    let cmd = publish_command(Path::new("."), &["push"], true, platform::which, |_| None).unwrap();
    let has = |s: &str| cmd.get_args().any(|a| a == s);
    assert!(has("http.proxy=http://proxy.invalid"));
    assert!(has("http.sslcainfo=fixture.pem"));
    assert!(!has("credential.helper=unwanted") && !has("credential.username=unwanted"));
}

#[test]
fn rollback_preserves_dirty_original_when_concurrent_edit_blocks_restore() {
    let scratch = Scratch::create("fix").unwrap();
    let root = scratch.path();
    let rel = Path::new("source");
    let path = root.join(rel);
    fs::write(&path, "fixed").unwrap();
    let after = read_file(&root, rel).unwrap();
    fs::write(&path, "dirty").unwrap();
    let plan = [(rel, read_file(&root, rel).unwrap(), after)];
    let error = install(&root, &plan, || {
        assert_eq!(fs::read(&path).unwrap(), b"fixed");
        fs::write(&path, "concurrent").unwrap();
        Err("failed check".into())
    })
    .unwrap_err();
    let backup = Path::new(error.split_once("originals saved in ").unwrap().1);
    platform::check_private_dir(backup).unwrap();
    assert_eq!(fs::read(backup.join(rel)).unwrap(), b"dirty");
    assert_eq!(fs::read(path).unwrap(), b"concurrent");
    assert_eq!(fs::read_dir(root).unwrap().count(), 1);
    fs::remove_dir_all(backup).unwrap();
}

#[test]
fn later_conflict_rolls_back_creation_and_deletion() {
    let scratch = Scratch::create("fix").unwrap();
    let root = scratch.path();
    let original = Path::new("nested/original");
    let new = Path::new("nested/new");
    let last = Path::new("last");
    fs::create_dir(root.join("nested")).unwrap();
    fs::write(root.join(original), "dirty").unwrap();
    fs::write(root.join(last), "concurrent").unwrap();
    let saved = || read_file(&root, original).unwrap();
    let plan = [
        (new, None, saved()),
        (original, saved(), None),
        (last, None, saved()),
    ];
    let error = install(&root, &plan, || panic!("unexpected verification")).unwrap_err();
    assert!(
        error.contains("last: concurrent edit") && error.contains("rolled back"),
        "{error}"
    );
    assert_eq!(fs::read(root.join(original)).unwrap(), b"dirty");
    assert_eq!(fs::read(root.join(last)).unwrap(), b"concurrent");
    assert_eq!(fs::read_dir(root.join("nested")).unwrap().count(), 1);
}
