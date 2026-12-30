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
    edits: BTreeMap<String, Vec<Hunk>>,
}
const OFFSET: &str =
    "This patch was made for a different version of the file. Ask for a new patch.";
struct Hunk {
    old_start: usize,
    new_start: usize,
    old: Vec<u8>,
    new: Vec<u8>,
    old_count: usize,
    new_count: usize,
}
// Git may search elsewhere even when all context matches. Reconstruct the
// approved output at the exact coordinates and compare it with Git's output.
fn expected(input: &[u8], edits: &[Hunk]) -> Result<Vec<u8>> {
    let mut rest = input;
    let (mut old, mut new) = (0, 0);
    let mut output = Vec::new();
    for h in edits {
        while old < h.old_start {
            if rest.is_empty() {
                return Err(OFFSET.into());
            }
            let n = rest
                .iter()
                .position(|c| *c == b'\n')
                .map_or(rest.len(), |i| i + 1);
            output.extend_from_slice(&rest[..n]);
            rest = &rest[n..];
            old += 1;
            new += 1;
        }
        if old != h.old_start
            || new != h.new_start
            || (!output.is_empty() && !output.ends_with(b"\n"))
        {
            return Err(OFFSET.into());
        }
        rest = rest.strip_prefix(h.old.as_slice()).ok_or(OFFSET)?;
        if !rest.is_empty()
            && [&h.old, &h.new]
                .iter()
                .any(|b| !b.is_empty() && !b.ends_with(b"\n"))
        {
            return Err(OFFSET.into());
        }
        output.extend_from_slice(&h.new);
        old += h.old_count;
        new += h.new_count;
    }
    output.extend_from_slice(rest);
    Ok(output)
}
fn range(s: &str, sign: char) -> Result<(usize, usize)> {
    let (start, n) = s
        .strip_prefix(sign)
        .ok_or(INVALID)?
        .split_once(',')
        .unwrap_or((&s[1..], "1"));
    let start = start.parse::<u32>().map_err(err)? as usize;
    let n = n.parse::<u32>().map_err(err)? as usize;
    Ok((start.checked_sub(usize::from(n != 0)).ok_or(OFFSET)?, n))
}
fn parse(text: String) -> Result<Patch> {
    if text.contains(['\0', '\r']) || !text.ends_with('\n') {
        return Err(INVALID.into());
    }
    let mut lines = text.lines().peekable();
    let (mut changes, mut hunks) = (0, 0);
    let mut files = BTreeMap::new();
    let mut edits = BTreeMap::new();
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
        let mut file_edits = Vec::new();
        while let Some(line) = lines.next_if(|s| s.starts_with("@@ ")) {
            let mut fields = line.split(' ');
            fields.next();
            let (old_start, mut left) = range(fields.next().ok_or(INVALID)?, '-')?;
            let (new_start, mut right) = range(fields.next().ok_or(INVALID)?, '+')?;
            if fields.next() != Some("@@") {
                return Err(INVALID.into());
            }
            hunks += 1;
            let mut h = Hunk {
                old_start,
                new_start,
                old: vec![],
                new: vec![],
                old_count: left,
                new_count: right,
            };
            while left + right > 0 {
                let line = lines.next().ok_or(INVALID)?.as_bytes();
                match line.first() {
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
                let newline = lines.next_if_eq(&"\\ No newline at end of file").is_none();
                for (bytes, skip) in [(&mut h.old, b'+'), (&mut h.new, b'-')] {
                    if line[0] != skip {
                        if !bytes.is_empty() && !bytes.ends_with(b"\n") {
                            return Err(INVALID.into());
                        }
                        bytes.extend_from_slice(&line[1..]);
                        if newline {
                            bytes.push(b'\n');
                        }
                    }
                }
            }
            file_edits.push(h);
        }
        edits.insert(path.to_owned(), file_edits);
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
        edits,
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
    let error = prepare(job, &r.target, &p).err();
    let applied = error.is_some()
        && !r.target.as_os_str().is_empty()
        && already_applied(job, &r.target, &p).is_ok();
    Ok(Some(
        json!({"files":p.files.keys().collect::<Vec<_>>(),"hunks":p.hunks,"changes":p.changes,"sha":digest(p.text.as_bytes()),"lines":p.text.lines().map(clean).collect::<Vec<_>>(),"error":error,"applied":applied}),
    ))
}
// Compare Git's canonical LF representation without running clean filters.
fn canonical_text<'a>(
    job: &Job,
    target: &Path,
    name: &str,
    bytes: &'a [u8],
) -> Result<std::borrow::Cow<'a, [u8]>> {
    if !bytes.contains(&b'\r') {
        return Ok(bytes.into());
    }
    let normalized = bytes
        .iter()
        .copied()
        .filter(|b| *b != b'\r')
        .collect::<Vec<_>>();
    if restore_crlf(&normalized) != bytes {
        return Err(format!("{name} has mixed or unsupported line endings. Normalize it before applying this patch."));
    }
    let eol = job.git(target, &["ls-files", "--eol", "--", name])?;
    let attrs = eol
        .split_once("attr/")
        .map(|(_, a)| a.split('\t').next().unwrap_or("").trim())
        .unwrap_or("");
    let automatic = if attrs.is_empty() {
        job.git(target, &["config", "--type=bool", "--get", "core.autocrlf"])
            .as_deref()
            == Ok("true")
            || job
                .git(target, &["config", "--get", "core.autocrlf"])
                .is_ok_and(|v| v.eq_ignore_ascii_case("input"))
    } else {
        attrs.starts_with("text") || attrs.starts_with("eol=")
    };
    job.check()?;
    if !automatic || !eol.starts_with("i/lf ") {
        return Err(format!("{name} uses CRLF without Git LF normalization. Export the patch or normalize the file first."));
    }
    Ok(normalized.into())
}
fn restore_crlf(bytes: &[u8]) -> Vec<u8> {
    let mut result = Vec::with_capacity(bytes.len());
    for &byte in bytes {
        if byte == b'\n' {
            result.push(b'\r')
        }
        result.push(byte);
    }
    result
}
// Reverse only in scratch. Match the resulting bytes against both HEAD and the index.
fn already_applied(job: &Job, target: &Path, p: &Patch) -> Result<()> {
    let temp = outside(target)?;
    let dir = temp.path().join("tree");
    fs::create_dir(&dir).map_err(err)?;
    let mut total = 0;
    for name in p.files.keys() {
        let data = inspect(target, name, false)?.ok_or(INVALID)?;
        total += data.len();
        if total > 64 << 20 {
            return Err(INVALID.into());
        }
        let dest = dir.join(name);
        fs::create_dir_all(dest.parent().unwrap()).map_err(err)?;
        fs::write(dest, canonical_text(job, target, name, &data)?).map_err(err)?;
    }
    fs::write(temp.path().join("changes.patch"), &p.text).map_err(err)?;
    job.git(
        &dir,
        &["apply", "--reverse", "--no-index", "../changes.patch"],
    )?;
    for (name, new) in &p.files {
        let head = job.git(target, &["ls-tree", "HEAD", "--", name])?;
        let index = job.git(target, &["ls-files", "--stage", "--", name])?;
        if *new {
            if !head.is_empty() || !index.is_empty() || dir.join(name).exists() {
                return Err(INVALID.into());
            }
        } else {
            let hash = job.git(&dir, &["hash-object", "--no-filters", "--", name])?;
            if !head.ends_with(&format!(" blob {hash}\t{name}"))
                || !index.ends_with(&format!(" {hash} 0\t{name}"))
            {
                return Err(INVALID.into());
            }
        }
    }
    Ok(())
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
fn prepare(job: &Job, target: &Path, p: &Patch) -> Result<Prepared> {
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
    let mut approved = BTreeMap::new();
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
            let dest = tree.join(name);
            fs::create_dir_all(dest.parent().unwrap()).map_err(err)?;
            fs::write(&dest, canonical_text(job, target, name, content)?).map_err(err)?;
            let hash = job.git(&tree, &["hash-object", "--no-filters", "--", name])?;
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
        } else if !index.is_empty() || !head.is_empty() {
            return Err(format!("Restore {name} first."));
        }
        let input = if *new {
            Vec::new()
        } else {
            fs::read(tree.join(name)).map_err(err)?
        };
        approved.insert(name, digest(&expected(&input, &p.edits[name])?));
        originals.insert(name.clone(), bytes);
    }
    fs::write(temp.path().join("changes.patch"), &p.text).map_err(err)?;
    job.git(&tree, &["apply", "--no-index", "../changes.patch"])
        .map_err(|e| {
            if e == "Stopped." {
                e
            } else {
                "Patch does not apply to this revision.".into()
            }
        })?;
    for (name, hash) in approved {
        if digest(&fs::read(tree.join(name)).map_err(err)?) != hash {
            return Err(OFFSET.into());
        }
    }
    Ok(Prepared { temp, originals })
}
fn replace(path: &Path, data: &[u8], new: bool) -> Result<()> {
    use std::io::Write;
    let mut builder = tempfile::Builder::new();
    builder.prefix(".omgs-");
    #[cfg(unix)]
    if new {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o666));
    }
    let mut tmp = builder.tempfile_in(path.parent().unwrap()).map_err(err)?;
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
    let ready = prepare(job, target, p)?;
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
            let content = if old.as_ref().is_some_and(|b| b.contains(&b'\r')) {
                restore_crlf(&content)
            } else {
                content
            };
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
    Ok(remote(job, target)?.0)
}
fn remote(job: &Job, target: &Path) -> Result<(String, String)> {
    if !target.join(".git").exists() {
        return Err("Choose a Git checkout.".into());
    }
    let url = job.git(target, &["config", "--local", "--get", "remote.origin.url"])?;
    #[cfg(test)]
    if job.fake_gh.is_some() && Path::new(&url).is_absolute() {
        return Ok((url.clone(), url));
    }
    let normalized = normalize(&url)?;
    Ok((normalized, url))
}
fn normalize(url: &str) -> Result<String> {
    let https = url
        .strip_prefix("git@github.com:")
        .or_else(|| url.strip_prefix("ssh://git@github.com/"))
        .map(|path| format!("https://github.com/{path}"))
        .unwrap_or_else(|| url.to_owned());
    omgs::batch::parse_repo_url(&https)
        .ok()
        .filter(|u| u.host == "github.com" && url.trim() == url)
        .map(|u| format!("https://github.com/{}/{}", u.owner, u.name))
        .ok_or_else(|| "A GitHub origin is required.".into())
}
const UNPUSHED: &str =
    "This checkout has commits that are not on GitHub yet. Push them first, or export the patch.";
// Resolve the live base in an isolated repository. Never import local refs or objects.
fn base(job: &Job, r: &Request, root: &Path) -> Result<(String, String)> {
    let (url, transport) = remote(job, &r.target)?;
    if url != r.origin {
        return Err("The repository changed. Review it again.".into());
    }
    job.git(root, &["init", "--bare", "--template=", "store"])?;
    let dir = root.join("store");
    job.git(&dir, &["remote", "add", "origin", &transport])?;
    for args in [
        vec!["remote", "get-url", "origin"],
        vec!["remote", "get-url", "--push", "origin"],
    ] {
        if job.git(&dir, &args)? != transport {
            return Err("Git would redirect the remote. Check the URL configuration.".into());
        }
    }
    let current = job.git(&r.target, &["branch", "--show-current"])?;
    let reference = format!("refs/heads/{current}");
    let listing = job.git(
        &dir,
        &["ls-remote", "--symref", "origin", "HEAD", &reference],
    )?;
    let name = if !current.is_empty()
        && listing
            .lines()
            .any(|l| l.split_once('\t').is_some_and(|(_, v)| v == reference))
    {
        current
    } else {
        listing
            .lines()
            .find_map(|l| l.strip_prefix("ref: refs/heads/")?.strip_suffix("\tHEAD"))
            .ok_or(UNPUSHED)?
            .to_string()
    };
    if name.starts_with('-') || clean(&name) != name {
        return Err("Invalid base branch.".into());
    }
    let reference = format!("refs/heads/{name}");
    let tip = listing
        .lines()
        .find_map(|line| line.strip_suffix(&format!("\t{reference}")))
        .or_else(|| {
            listing
                .lines()
                .filter(|l| !l.starts_with("ref:"))
                .find_map(|l| l.strip_suffix("\tHEAD"))
        })
        .ok_or(UNPUSHED)?;
    Ok((name, tip.to_owned()))
}
pub fn draft_base(job: &Job, r: &Request) -> Result<Value> {
    let tmp = outside(&r.target)?;
    let (base, tip) = base(job, r, tmp.path())?;
    Ok(json!({"base":base,"tip":tip}))
}
fn draft(job: &Job, r: &Request, p: &Patch) -> Result<Value> {
    job.command(&r.target, "gh")?;
    let url = origin(job, &r.target)?;
    let branch = format!("omgs/fix-{}", &digest(p.text.as_bytes())[..12]);
    if r.origin != url || branch != r.branch || r.title.trim().is_empty() {
        return Err("Check the repository, branch and title again.".into());
    }
    prepare(job, &r.target, p)?;
    let temp = outside(&r.target)?;
    let root = temp.path();
    let bare = root.join("store");
    let tree = root.join("change");
    let head = job.git(&r.target, &["rev-parse", "--verify", "HEAD^{commit}"])?;
    let (name, tip) = base(job, r, root)?;
    if name != r.base || tip != r.tip || name == branch {
        return Err("The base changed. Review the draft again.".into());
    }
    let base_ref = format!("refs/heads/{name}");
    job.git(
        &bare,
        &[
            "fetch",
            "--no-tags",
            "--no-recurse-submodules",
            "origin",
            &base_ref,
        ],
    )?;
    if job.git(&bare, &["rev-parse", "FETCH_HEAD"])? != tip {
        return Err("The base changed. Review the draft again.".into());
    }
    if job
        .git(&bare, &["merge-base", "--is-ancestor", &head, &tip])
        .is_err()
    {
        job.check()?;
        return Err(UNPUSHED.into());
    }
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
            &tip,
        ],
    )?;
    job.git(&tree, &["read-tree", "HEAD"])?;
    fs::write(root.join("changes.patch"), &p.text).map_err(err)?;
    let mut approved = BTreeMap::new();
    for (name, new) in &p.files {
        let entry = job.git(&tree, &["ls-files", "--stage", "--", name])?;
        let input = if *new {
            if !entry.is_empty() {
                return Err(OFFSET.into());
            }
            Vec::new()
        } else {
            if !entry.starts_with("100644 ") && !entry.starts_with("100755 ") {
                return Err(OFFSET.into());
            }
            job.index_blob(&tree, name)?
        };
        approved.insert(name, digest(&expected(&input, &p.edits[name])?));
    }
    job.git(&tree, &["apply", "--cached", "../changes.patch"])?;
    for (name, hash) in approved {
        if digest(&job.index_blob(&tree, name)?) != hash {
            return Err(OFFSET.into());
        }
    }
    job.git(&tree, &["commit", "-m", "fix: apply approved changes"])?;
    if job.git(&tree, &["ls-remote", "--heads", "origin", &base_ref])?
        != format!("{tip}\t{base_ref}")
    {
        return Err("The base changed. Review the draft again.".into());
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
                "pr", "create", "--draft", "--repo", &url, "--head", &branch, "--base", &name,
                "--title", &r.title, "--body", &r.body,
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
    let mut touched = std::collections::BTreeSet::new();
    let mut text = String::new();
    for (id, sha) in r.ids.iter().zip(&r.sha256s) {
        let p = read(&r.run, id)?.ok_or("Patch missing. Reload the report.")?;
        if &digest(p.text.as_bytes()) != sha {
            return Err("Patch changed. Reload the report before approving.".into());
        }
        if p.files
            .keys()
            .any(|name| !touched.insert(name.to_lowercase()))
        {
            return Err(
                "Two selected fixes change the same file. Apply them one at a time.".into(),
            );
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
    fn ssh_origin() {
        for u in [
            "git@github.com:team/paper.git",
            "ssh://git@github.com/team/paper.git",
            "https://github.com/team/paper",
        ] {
            assert_eq!(normalize(u).unwrap(), "https://github.com/team/paper");
        }
        assert!(normalize("git@example.com:team/paper").is_err());
    }
    #[test]
    fn recorded_checkout() {
        let (tmp, j, mut r) = setup();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [tmp.path(), &r.run] {
                fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
            }
        }
        fs::write(
            r.run.join("run-metadata.json"),
            json!({"target":r.target}).to_string(),
        )
        .unwrap();
        let other = tmp.path().canonicalize().unwrap().join("other");
        fs::create_dir(&other).unwrap();
        r.action = "load_run".into();
        let original = std::mem::take(&mut r.target);
        assert_eq!(dispatch(&j, r).unwrap()["target"], json!(original));
        let input = Request {
            action: "load_run".into(),
            run: other.parent().unwrap().join("run"),
            target: other.clone(),
            ..Default::default()
        };
        assert_eq!(
            dispatch(&Job::default(), input).unwrap()["target"],
            json!(other)
        );
    }
    #[test]
    fn overlaps() {
        let (_tmp, j, mut r) = setup();
        r.ids.push(r.ids[0].clone());
        r.sha256s.push(r.sha256s[0].clone());
        assert_eq!(
            execute(&j, &r).unwrap_err(),
            "Two selected fixes change the same file. Apply them one at a time."
        );
    }
    #[test]
    fn exact_lines() {
        let header = TEXT.split_once("@@").unwrap().0;
        let multi =
            "@@ -1,2 +1,3 @@\n-old\n+one\n+two\n middle\n@@ -5,2 +6,2 @@\n middle\n-old\n+last\n";
        let input = b"old\nmiddle\nx\nx\nmiddle\nold\n";
        let p = parse(format!("{header}{multi}")).unwrap();
        assert_eq!(
            expected(input, &p.edits["note"]).unwrap(),
            b"one\ntwo\nmiddle\nx\nx\nmiddle\nlast\n"
        );
        let p = parse(format!("{header}{}", multi.replace("+6,2", "+5,2"))).unwrap();
        assert_eq!(expected(input, &p.edits["note"]).unwrap_err(), OFFSET);
        let p = parse(format!("{header}@@ -4,3 +4,3 @@\n a\n-old\n+new\n b\n")).unwrap();
        assert_eq!(
            expected(b"a\nold\nb\na\nold\nb\n", &p.edits["note"]).unwrap(),
            b"a\nold\nb\na\nnew\nb\n"
        );
    }
    #[test]
    fn preview_refuses_the_same_relocated_edit_as_apply() {
        let (_tmp, j, r) = setup();
        let original = "a\nx\nb\nx\n";
        fs::write(r.target.join("note"), original).unwrap();
        j.git(&r.target, &["commit", "-am", "repeat line"]).unwrap();
        let text = TEXT.replace("-1 +1", "-2 +2").replace("-old", "-x");
        fs::write(r.run.join(format!("fixes/{}.patch", r.ids[0])), &text).unwrap();
        let view = preview(&j, &r, &r.ids[0], &mut 10000).unwrap().unwrap();
        let error = apply(&j, &r.target, &parse(text).unwrap()).unwrap_err();
        assert_eq!(view["error"], error);
        assert_eq!(fs::read_to_string(r.target.join("note")).unwrap(), original);
    }
    #[test]
    fn offset_refused() {
        let (_tmp, j, r) = setup();
        fs::write(r.target.join("note"), "one\ntwo\nthree\na\nold\nb\n").unwrap();
        j.git(&r.target, &["commit", "-am", "move block"]).unwrap();
        let p = parse(TEXT.replace(
            "@@ -1 +1 @@\n-old\n+new\n",
            "@@ -2,3 +2,3 @@\n a\n-old\n+new\n b\n",
        ))
        .unwrap();
        assert_eq!(apply(&j, &r.target, &p).unwrap_err(), OFFSET);
        assert!(fs::read_to_string(r.target.join("note"))
            .unwrap()
            .contains("old"));
    }
    #[test]
    fn line_endings() {
        for eol in ["\n", "\r\n"] {
            let (tmp, mut j, r) = setup();
            let config = tmp.path().join("global");
            fs::write(
                &config,
                "[core]\n autocrlf = TRUE\n[apply]\n whitespace = fix\n",
            )
            .unwrap();
            j.global_config = Some(config);
            let path = r.target.join("note");
            fs::write(&path, format!("old{eol}")).unwrap();
            assert!(j
                .git(
                    &r.target,
                    &[
                        "diff",
                        "--quiet",
                        "--no-ext-diff",
                        "--no-textconv",
                        "--",
                        "note"
                    ]
                )
                .is_ok());
            execute(&j, &r).unwrap();
            assert_eq!(fs::read(&path).unwrap(), format!("new{eol}").as_bytes());
            assert_eq!(
                preview(&j, &r, &r.ids[0], &mut 10000).unwrap().unwrap()["applied"],
                true
            );
        }
    }
    #[cfg(unix)]
    #[test]
    fn normal_new_file_mode() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let normal = tmp.path().join("normal");
        let applied = tmp.path().join("applied");
        fs::write(&normal, b"").unwrap();
        replace(&applied, b"test", true).unwrap();
        assert_eq!(
            normal.metadata().unwrap().permissions().mode(),
            applied.metadata().unwrap().permissions().mode()
        );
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
        assert_eq!(
            preview(&j, &r, &r.ids[0], &mut 10000).unwrap().unwrap()["applied"],
            true
        );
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
        let config = root.join("global");
        fs::write(&config, "[core]\n autocrlf = true\n").unwrap();
        j.global_config = Some(config);
        r.action = "open_pull_request".into();
        r.title = "Update note".into();
        r.branch = format!("omgs/fix-{}", &r.sha256s[0][..12]);
        j.git(&r.target, &["push", "origin", "HEAD:refs/heads/paper"])
            .unwrap();
        j.git(&remote, &["symbolic-ref", "HEAD", "refs/heads/paper"])
            .unwrap();
        r.base = "paper".into();
        r.tip = j.git(&r.target, &["rev-parse", "HEAD"]).unwrap();
        assert_eq!(draft_base(&j, &r).unwrap()["base"], "paper");
        j.git(&r.target, &["checkout", "-b", "topic"]).unwrap();
        j.git(&r.target, &["push", "origin", "HEAD:refs/heads/topic"])
            .unwrap();
        assert_eq!(draft_base(&j, &r).unwrap()["base"], "topic");
        assert!(execute(&j, &r).unwrap_err().contains("base changed"));
        r.base = "topic".into();
        j.git(&r.target, &["commit", "--allow-empty", "-m", "private"])
            .unwrap();
        assert_eq!(execute(&j, &r).unwrap_err(), UNPUSHED);
        assert_eq!(
            j.git(&remote, &["rev-list", "--all", "--count"]).unwrap(),
            "1"
        );
        j.git(&r.target, &["checkout", "--detach", &r.tip]).unwrap();
        r.base = "paper".into();
        execute(&j, &r).unwrap();
        assert_eq!(
            j.git(
                &remote,
                &["rev-list", "--count", &format!("paper..{}", r.branch)]
            )
            .unwrap(),
            "1"
        );
        assert_eq!(
            j.git(&remote, &["show", &format!("{}:note", r.branch)])
                .unwrap(),
            "new"
        );
        fs::write(root.join("expected"), "new\n").unwrap();
        let expected = j
            .git(&root, &["hash-object", "--no-filters", "expected"])
            .unwrap();
        assert_eq!(
            j.git(&remote, &["rev-parse", &format!("{}:note", r.branch)])
                .unwrap(),
            expected
        );
        assert_eq!(fs::read_to_string(r.target.join("note")).unwrap(), "old\n");
        assert!(!Path::new(fs::read_to_string(&marker).unwrap().trim()).exists());
        j.git(&remote, &["branch", "-D", &r.branch]).unwrap();
        let original_tip = r.tip.clone();
        fs::write(r.target.join("note"), "prefix\nold\n").unwrap();
        j.git(&r.target, &["commit", "-am", "move line on remote"])
            .unwrap();
        j.git(&r.target, &["push", "origin", "HEAD:refs/heads/paper"])
            .unwrap();
        r.tip = j.git(&r.target, &["rev-parse", "HEAD"]).unwrap();
        j.git(&r.target, &["checkout", "--detach", &original_tip])
            .unwrap();
        assert_eq!(execute(&j, &r).unwrap_err(), OFFSET);
        j.git(&remote, &["update-ref", "refs/heads/paper", &original_tip])
            .unwrap();
        fs::remove_file(r.target.join("note")).unwrap();
        std::os::unix::fs::symlink("old\n", r.target.join("note")).unwrap();
        j.git(&r.target, &["commit", "-am", "remote link"]).unwrap();
        j.git(&r.target, &["push", "origin", "HEAD:refs/heads/paper"])
            .unwrap();
        r.tip = j.git(&r.target, &["rev-parse", "HEAD"]).unwrap();
        j.git(&r.target, &["checkout", "--detach", &original_tip])
            .unwrap();
        assert_eq!(execute(&j, &r).unwrap_err(), OFFSET);
        j.git(&remote, &["update-ref", "refs/heads/paper", &original_tip])
            .unwrap();
        r.tip = original_tip;
        fs::write(
            &fake,
            format!("#!/bin/sh\npwd > '{}'\nexit 1\n", marker.display()),
        )
        .unwrap();
        assert!(execute(&j, &r).unwrap_err().contains("Pushed"));
        assert!(!Path::new(fs::read_to_string(marker).unwrap().trim()).exists());
    }
}
