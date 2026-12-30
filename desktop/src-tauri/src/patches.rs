use crate::*;
use omgs::{run_artifact, sha256::digest};
use std::collections::BTreeMap;
const LIMIT: u64 = 1024 * 1024;
const INVALID: &str = "Only unified text patches for regular files are supported.";
struct Patch {
    text: String,
    files: BTreeMap<String, bool>,
    changes: usize,
    hunks: usize,
}
fn count(s: &str, sign: char) -> Result<usize> {
    let (start, n) = s
        .strip_prefix(sign)
        .ok_or(INVALID)?
        .split_once(',')
        .unwrap_or((&s[1..], "1"));
    start.parse::<u32>().map_err(err)?;
    n.parse::<u32>().map(|n| n as usize).map_err(err)
}
fn parse(text: String) -> Result<Patch> {
    if text.contains(['\0', '\r']) || !text.ends_with('\n') {
        return Err(INVALID.into());
    }
    let mut lines = text.lines().peekable();
    let (mut changes, mut hunks) = (0, 0);
    let mut files = BTreeMap::new();
    while let Some(header) = lines.next() {
        // The core quotes both names in proposed-tests.patch.
        let quoted = header.starts_with(r#"diff --git "a/"#);
        let (path, b) = if quoted {
            header
                .strip_prefix(r#"diff --git "a/"#)
                .and_then(|s| s.strip_suffix('"'))
                .and_then(|s| s.split_once(r#"" "b/"#))
        } else {
            header
                .strip_prefix("diff --git a/")
                .and_then(|s| s.split_once(" b/"))
        }
        .ok_or(INVALID)?;
        if path != b
            || path.len() > 512
            || path.split('/').any(|p| {
                p.is_empty()
                    || p == "."
                    || p == ".."
                    || p.ends_with('.')
                    || p.to_ascii_lowercase().starts_with(".git")
                    || p.contains('~')
                    || !p
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
            })
        {
            return Err("A patch path is outside the allowed file names.".into());
        }
        let new = lines.next_if_eq(&"new file mode 100644").is_some();
        if let Some(idx) = lines.next_if(|s| s.starts_with("index ")) {
            let mut parts = idx[6..].split(' ');
            if !parts
                .next()
                .unwrap()
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b'.')
                || !matches!(parts.next(), None | Some("100644") | Some("100755"))
                || parts.next().is_some()
            {
                return Err(INVALID.into());
            }
        }
        let quote = if quoted { "\"" } else { "" };
        let old = if new {
            "--- /dev/null".to_owned()
        } else {
            format!("--- {quote}a/{path}{quote}")
        };
        if lines.next() != Some(&old)
            || lines.next() != Some(&format!("+++ {quote}b/{path}{quote}"))
            || files.insert(path.into(), new).is_some()
            || files.len() > 100
        {
            return Err(INVALID.into());
        }
        let before = changes;
        while let Some(line) = lines.next_if(|s| s.starts_with("@@ ")) {
            let mut fields = line.split(' ');
            fields.next();
            let mut left = count(fields.next().ok_or(INVALID)?, '-')?;
            let mut right = count(fields.next().ok_or(INVALID)?, '+')?;
            if fields.next() != Some("@@") {
                return Err(INVALID.into());
            }
            hunks += 1;
            while left + right > 0 {
                match lines.next().and_then(|s| s.as_bytes().first()) {
                    Some(b'+') if right > 0 => {
                        right -= 1;
                        changes += 1
                    }
                    Some(b'-') if left > 0 => {
                        left -= 1;
                        changes += 1
                    }
                    Some(b' ') if left > 0 && right > 0 => {
                        left -= 1;
                        right -= 1
                    }
                    _ => return Err(INVALID.into()),
                }
                lines.next_if_eq(&"\\ No newline at end of file");
            }
        }
        if before == changes {
            return Err(INVALID.into());
        }
    }
    if files.is_empty() {
        return Err(INVALID.into());
    }
    Ok(Patch {
        text,
        files,
        changes,
        hunks,
    })
}
fn read(run: &Path, id: &str) -> Result<Option<Patch>> {
    let name = if id == "tests" {
        "proposed-tests.patch".to_owned()
    } else {
        if !omgs::model::is_fingerprint(id) {
            return Err("Invalid patch identifier.".into());
        }
        format!("fixes/{id}.patch")
    };
    run_artifact::optional_text(run, Path::new(&name), LIMIT)?
        .map(parse)
        .transpose()
}
pub fn preview(job: &Job, r: &Request, id: &str, remaining: &mut usize) -> Result<Option<Value>> {
    let Some(p) = read(&r.run, id)? else {
        return Ok(None);
    };
    *remaining = remaining
        .checked_sub(p.text.len())
        .ok_or("Report patch previews exceed 8 MiB.")?;
    let error = prepare(job, &r.target, &p, false).err();
    Ok(Some(
        json!({"files":p.files.keys().collect::<Vec<_>>(),"hunks":p.hunks,"changes":p.changes,"sha":digest(p.text.as_bytes()),"lines":p.text.lines().map(clean).collect::<Vec<_>>(),"error":error}),
    ))
}
fn outside(target: &Path) -> Result<tempfile::TempDir> {
    let temp = tempfile::tempdir().map_err(err)?;
    if temp.path().canonicalize().map_err(err)?.starts_with(target) {
        return Err("Choose a checkout outside the temporary workspace.".into());
    }
    Ok(temp)
}
fn inspect(target: &Path, name: &str, new: bool) -> Result<Option<Vec<u8>>> {
    let mut path = target.to_owned();
    for part in name.split('/') {
        path.push(part);
        match path.symlink_metadata() {
            Ok(m) if m.is_symlink() || path.canonicalize().map_err(err)? != path => {
                return Err("Patch paths must not follow links.".into())
            }
            Err(e) if new && e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(err(e)),
            _ => {}
        }
    }
    if new {
        return Err(format!("{name} already exists."));
    }
    omgs::platform::read_bounded_in(target, Path::new(name), 16 << 20)
        .map(Some)
        .map_err(err)
}
struct Prepared {
    temp: tempfile::TempDir,
    originals: BTreeMap<String, Option<Vec<u8>>>,
}
fn prepare(job: &Job, target: &Path, p: &Patch, apply: bool) -> Result<Prepared> {
    if target.as_os_str().is_empty() {
        return Err("Choose the matching Git checkout to check this patch.".into());
    }
    if !target.join(".git").exists()
        || job.git(target, &["rev-parse", "--is-inside-work-tree"])? != "true"
        || directory(Path::new(
            &job.git(target, &["rev-parse", "--show-toplevel"])?,
        ))? != target
    {
        return Err("Choose the root of a Git checkout.".into());
    }
    let temp = outside(target)?;
    let tree = temp.path().join("tree");
    fs::create_dir(&tree).map_err(err)?;
    let mut originals = BTreeMap::new();
    let mut size = 0;
    for (name, new) in &p.files {
        let bytes = inspect(target, name, *new)?;
        let index = job.git(target, &["ls-files", "--stage", "--", name])?;
        let head = job.git(target, &["ls-tree", "HEAD", "--", name])?;
        if let Some(content) = &bytes {
            size += content.len();
            if size > 64 << 20 {
                return Err("Touched files exceed 64 MiB.".into());
            }
            let hash = job.git(target, &["hash-object", "--no-filters", "--", name])?;
            let mode = head.split(' ').next().unwrap_or("");
            if !matches!(mode, "100644" | "100755")
                || head != format!("{mode} blob {hash}\t{name}")
                || index != format!("{mode} {hash} 0\t{name}")
            {
                return Err(format!("Commit or restore changes to {name} first."));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if (target
                    .join(name)
                    .metadata()
                    .map_err(err)?
                    .permissions()
                    .mode()
                    & 0o100
                    != 0)
                    != (mode == "100755")
                {
                    return Err(format!("Restore permissions on {name} first."));
                }
            }
            let dest = tree.join(name);
            fs::create_dir_all(dest.parent().unwrap()).map_err(err)?;
            fs::write(dest, content).map_err(err)?;
        } else if !index.is_empty() || !head.is_empty() {
            return Err(format!("Restore {name} first."));
        }
        originals.insert(name.clone(), bytes);
    }
    fs::write(temp.path().join("changes.patch"), &p.text).map_err(err)?;
    job.git(
        &tree,
        &["apply", "--no-index", "--check", "../changes.patch"],
    )
    .map_err(|e| {
        if e == "Stopped." {
            e
        } else {
            "Patch does not apply to this revision.".into()
        }
    })?;
    if apply {
        job.git(&tree, &["apply", "--no-index", "../changes.patch"])?;
    }
    Ok(Prepared { temp, originals })
}
fn replace(path: &Path, data: &[u8], new: bool) -> Result<()> {
    use std::io::Write;
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().unwrap()).map_err(err)?;
    tmp.write_all(data).map_err(err)?;
    if new {
        tmp.persist_noclobber(path).map_err(err)?;
    } else {
        tmp.as_file()
            .set_permissions(path.metadata().map_err(err)?.permissions())
            .map_err(err)?;
        tmp.persist(path).map_err(err)?;
    }
    Ok(())
}
fn apply(job: &Job, target: &Path, p: &Patch) -> Result<()> {
    let ready = prepare(job, target, p, true)?;
    let mut written = Vec::<String>::new();
    let mut created = Vec::new();
    let result = (|| {
        for (name, old) in &ready.originals {
            job.check()?;
            if &inspect(target, name, old.is_none())? != old {
                return Err(format!("{name} changed during approval."));
            }
            let path = target.join(name);
            let mut parent = path.parent().unwrap();
            let mut missing = Vec::new();
            while !parent.exists() {
                missing.push(parent.to_owned());
                parent = parent.parent().unwrap()
            }
            for dir in missing.into_iter().rev() {
                fs::create_dir(&dir).map_err(err)?;
                created.push(dir)
            }
            let content = fs::read(ready.temp.path().join("tree").join(name)).map_err(err)?;
            replace(&path, &content, old.is_none())?;
            written.push(name.clone());
        }
        job.check()
    })();
    if result.is_err() {
        let mut failed = false;
        for name in written.iter().rev() {
            let path = target.join(name);
            failed |= match &ready.originals[name] {
                Some(bytes) => replace(&path, bytes, false),
                None => fs::remove_file(path).map_err(err),
            }
            .is_err();
        }
        for dir in created.into_iter().rev() {
            let _ = fs::remove_dir(dir);
        }
        if failed {
            return Err("Rollback failed. Inspect the checkout before continuing.".into());
        }
    }
    result
}
pub fn origin(job: &Job, target: &Path) -> Result<String> {
    if !target.join(".git").exists() {
        return Err("Choose a Git checkout.".into());
    }
    let url = job.git(target, &["config", "--local", "--get", "remote.origin.url"])?;
    #[cfg(test)]
    if job.fake_gh.is_some() && Path::new(&url).is_absolute() {
        return Ok(url);
    }
    let url = url
        .replace("git@github.com:", "https://github.com/")
        .replace("ssh://git@github.com/", "https://github.com/");
    omgs::batch::parse_repo_url(&url)
        .ok()
        .filter(|u| u.host == "github.com")
        .map(|u| format!("https://github.com/{}/{}", u.owner, u.name))
        .ok_or_else(|| "A GitHub origin is required.".into())
}
fn draft(job: &Job, r: &Request, p: &Patch) -> Result<Value> {
    job.command(&r.target, "gh")?;
    let url = origin(job, &r.target)?;
    let branch = format!("omgs/fix-{}", &digest(p.text.as_bytes())[..12]);
    if r.origin != url || branch != r.branch || r.title.trim().is_empty() {
        return Err("Check the repository, branch and title again.".into());
    }
    prepare(job, &r.target, p, false)?;
    let temp = outside(&r.target)?;
    let root = temp.path();
    let bare = root.join("store");
    let tree = root.join("change");
    let head = job.git(&r.target, &["rev-parse", "--verify", "HEAD^{commit}"])?;
    let objects = job.git(
        &r.target,
        &[
            "rev-parse",
            "--path-format=absolute",
            "--git-path",
            "objects",
        ],
    )?;
    let objects = directory(Path::new(&objects))?;
    job.git(root, &["init", "--bare", "--template=", "store"])?;
    fs::write(
        bare.join("objects/info/alternates"),
        format!("{}\n", objects.display()),
    )
    .map_err(err)?;
    for key in ["user.name", "user.email"] {
        let identity = job
            .git(&r.target, &["config", "--get", key])
            .map_err(|_| format!("Set {key} in Git first."))?;
        job.git(&bare, &["config", key, &identity])?;
    }
    // The entire administrative directory is disposable, even on cancellation.
    job.git(
        &bare,
        &[
            "worktree",
            "add",
            "--no-checkout",
            "-b",
            &branch,
            "../change",
            &head,
        ],
    )?;
    job.git(&tree, &["read-tree", "HEAD"])?;
    fs::write(root.join("changes.patch"), &p.text).map_err(err)?;
    job.git(&tree, &["apply", "--cached", "../changes.patch"])?;
    job.git(&tree, &["commit", "-m", "fix: apply approved changes"])?;
    job.git(&tree, &["remote", "add", "origin", &url])?;
    if job.git(&tree, &["remote", "get-url", "--push", "origin"])? != url {
        return Err("Git would redirect this push. Check the URL configuration.".into());
    }
    let reference = format!("refs/heads/{branch}");
    if !job
        .git(&tree, &["ls-remote", "--heads", "origin", &reference])?
        .is_empty()
    {
        return Err("This branch already exists. Review the existing branch.".into());
    }
    job.git(&tree, &["push", "origin", &format!("HEAD:{reference}")])
        .map_err(|e| format!("{e} Check {branch} on GitHub before retrying."))?;
    let link = job
        .call(
            &tree,
            "gh",
            &[
                "pr", "create", "--draft", "--repo", &url, "--head", &branch, "--title", &r.title,
                "--body", &r.body,
            ],
        )
        .map_err(|e| format!("Pushed {branch}. Draft creation was not confirmed. {e}"))?;
    Ok(json!(format!("Draft opened. {}", clean(&link))))
}
pub fn execute(job: &Job, r: &Request) -> Result<Value> {
    if r.ids.is_empty() || r.ids.len() > 100 {
        return Err("Choose between 1 and 100 patches.".into());
    }
    if r.action == "preview_patch" {
        return preview(job, r, &r.ids[0], &mut (8 << 20))?.ok_or("Patch missing.".into());
    }
    if !r.confirmed || r.sha256s.len() != r.ids.len() {
        return Err("Review and confirm the exact patches first.".into());
    }
    let mut text = String::new();
    for (id, sha) in r.ids.iter().zip(&r.sha256s) {
        let p = read(&r.run, id)?.ok_or("Patch missing. Reload the report.")?;
        if &digest(p.text.as_bytes()) != sha {
            return Err("Patch changed. Reload the report before approving.".into());
        }
        text.push_str(&p.text);
        if text.len() > 8 << 20 {
            return Err("Select fewer patches. The batch exceeds 8 MiB.".into());
        }
    }
    let patch = parse(text)?;
    match r.action.as_str() {
        "apply_patch" => {
            apply(job, &r.target, &patch)?;
            Ok(json!("Applied locally. Review the uncommitted changes."))
        }
        "open_pull_request" => draft(job, r, &patch),
        "export_patch" => {
            let folder = directory(&r.folder)?;
            if r.target.as_os_str().is_empty()
                || folder.starts_with(&r.target)
                || folder.starts_with(&r.run)
            {
                return Err(
                    "Choose a checkout and an export folder outside the checkout and report."
                        .into(),
                );
            }
            let prompt = reports::prompt(r)?;
            let temp = tempfile::Builder::new()
                .prefix("omgs-fix-")
                .tempdir_in(folder)
                .map_err(err)?;
            fs::write(temp.path().join("changes.patch"), patch.text).map_err(err)?;
            fs::write(temp.path().join("handoff.md"), prompt).map_err(err)?;
            job.check()?;
            Ok(json!(format!("Exported to {}", temp.keep().display())))
        }
        _ => Err("Unknown patch action.".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const TEXT: &str =
        "diff --git a/note b/note\n--- a/note\n+++ b/note\n@@ -1 +1 @@\n-old\n+new\n";
    #[test]
    fn rejects() {
        for name in [
            "../note",
            ".git/config",
            "dir/.Git/HEAD",
            "/file",
            "C:/note",
            "dir\\note",
        ] {
            assert!(parse(TEXT.replace("note", name)).is_err())
        }
        for line in [
            "new file mode 120000",
            "old mode 100755",
            "index a..b 160000",
            "GIT binary patch",
            "rename from x",
            "deleted file mode 100644",
        ] {
            assert!(parse(TEXT.replace("---", &format!("{line}\n---"))).is_err())
        }
        assert!(parse(TEXT.replace("b/note\n@@", "b/x\n@@")).is_err());
    }
    fn setup() -> (tempfile::TempDir, Job, Request) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let target = root.join("paper");
        let run = root.join("run");
        fs::create_dir_all(run.join("fixes")).unwrap();
        fs::write(run.join("fixes/omgs-0123456789abcdef.patch"), TEXT).unwrap();
        fs::create_dir(&target).unwrap();
        let j = Job::default();
        fs::write(target.join("note"), "old\n").unwrap();
        for args in [
            vec!["init", "--template="],
            vec!["config", "user.name", "Paper"],
            vec!["config", "user.email", "paper@example.invalid"],
            vec!["add", "note"],
            vec!["commit", "-m", "initial"],
        ] {
            j.git(&target, &args).unwrap();
        }
        (
            tmp,
            j,
            Request {
                run,
                target,
                ids: vec!["omgs-0123456789abcdef".into()],
                sha256s: vec![digest(TEXT.as_bytes())],
                action: "apply_patch".into(),
                confirmed: true,
                ..Default::default()
            },
        )
    }
    #[test]
    fn proposed_tests_and_export() {
        let (tmp, j, mut r) = setup();
        let text="diff --git \"a/tests/label\" \"b/tests/label\"\nnew file mode 100644\n--- /dev/null\n+++ \"b/tests/label\"\n@@ -0,0 +1,1 @@\n+label\n";
        fs::write(r.run.join("proposed-tests.patch"), text).unwrap();
        fs::write(r.run.join("findings.json"), r#"{"findings":[]}"#).unwrap();
        let view = reports::load(&j, &r).unwrap();
        assert_eq!(view["rows"][0]["title"], "Add regression tests");
        assert!(view["rows"][0]["patch"]["error"].is_null());
        r.ids = vec!["tests".into()];
        r.sha256s = vec![digest(text.as_bytes())];
        r.action = "export_patch".into();
        r.folder = r.target.clone();
        assert!(execute(&j, &r).is_err());
        r.folder = tmp.path().join("export");
        fs::create_dir(&r.folder).unwrap();
        execute(&j, &r).unwrap();
        let dest = fs::read_dir(&r.folder)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        assert_eq!(
            fs::read_to_string(dest.join("changes.patch")).unwrap(),
            text
        );
        assert!(dest.join("handoff.md").is_file());
        r.action = "apply_patch".into();
        execute(&j, &r).unwrap();
        assert_eq!(
            fs::read_to_string(r.target.join("tests/label")).unwrap(),
            "label\n"
        );
    }
    #[cfg(unix)]
    #[test]
    fn no_checkout_links() {
        let (tmp, j, r) = setup();
        let path = r.target.join("note");
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(tmp.path(), &path).unwrap();
        assert!(execute(&j, &r).unwrap_err().contains("links"));
    }
    #[test]
    fn atomic() {
        let (_tmp, j, mut r) = setup();
        let path = r.target.join("note");
        r.confirmed = false;
        assert!(execute(&j, &r).is_err());
        r.confirmed = true;
        r.sha256s[0].push('a');
        assert!(execute(&j, &r).unwrap_err().contains("changed"));
        r.sha256s[0].pop();
        fs::write(&path, "edit\n").unwrap();
        assert!(execute(&j, &r).unwrap_err().contains("restore"));
        fs::write(&path, "old\n").unwrap();
        let second = TEXT.replace("note", "absent");
        fs::write(r.run.join("fixes/omgs-123456789abcdef0.patch"), &second).unwrap();
        r.ids.push("omgs-123456789abcdef0".into());
        r.sha256s.push(digest(second.as_bytes()));
        assert!(execute(&j, &r).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "old\n");
        r.ids.pop();
        r.sha256s.pop();
        execute(&j, &r).unwrap();
        assert_eq!(fs::read_to_string(path).unwrap(), "new\n");
    }
    #[cfg(unix)]
    #[test]
    fn local_draft() {
        use std::os::unix::fs::PermissionsExt;
        let (tmp, mut j, mut r) = setup();
        let root = tmp.path().canonicalize().unwrap();
        let remote = root.join("remote.git");
        j.git(&root, &["init", "--bare", "remote.git"]).unwrap();
        r.origin = remote.display().to_string();
        j.git(&r.target, &["remote", "add", "origin", &r.origin])
            .unwrap();
        let fake = root.join("gh");
        let marker = root.join("worktree");
        fs::write(
            &fake,
            format!(
                "#!/bin/sh\ntest \"$3\" = --draft || exit 1\npwd > '{}'\necho draft\n",
                marker.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
        j.fake_gh = Some(fake.clone());
        r.action = "open_pull_request".into();
        r.title = "Update note".into();
        r.branch = format!("omgs/fix-{}", &r.sha256s[0][..12]);
        execute(&j, &r).unwrap();
        assert_eq!(
            j.git(&remote, &["show", &format!("{}:note", r.branch)])
                .unwrap(),
            "new"
        );
        assert_eq!(fs::read_to_string(r.target.join("note")).unwrap(), "old\n");
        assert!(!Path::new(fs::read_to_string(&marker).unwrap().trim()).exists());
        j.git(&remote, &["branch", "-D", &r.branch]).unwrap();
        fs::write(
            &fake,
            format!("#!/bin/sh\npwd > '{}'\nexit 1\n", marker.display()),
        )
        .unwrap();
        assert!(execute(&j, &r).unwrap_err().contains("Pushed"));
        assert!(!Path::new(fs::read_to_string(marker).unwrap().trim()).exists());
    }
}
