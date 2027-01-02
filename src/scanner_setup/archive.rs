use super::*;
use std::io::Read;

const MAX: u64 = 512 << 20;
fn safe(name: &str) -> io::Result<()> {
    if name.contains(['\\', ':', '\0'])
        || name
            .trim_end_matches('/')
            .split('/')
            .any(|p| p.is_empty() || matches!(p, "." | "..") || p.ends_with(['.', ' ']))
        || name.split('/').count() > 48
    {
        return Err(invalid("unsafe archive path"));
    }
    Ok(())
}
fn copy(input: impl Read, path: &Path, size: u64, exe: bool) -> io::Result<()> {
    if size > MAX {
        return Err(invalid("oversized member"));
    }
    platform::create_private_tree(path.parent().unwrap())?;
    let mut out = new_file(path)?;
    if io::copy(&mut input.take(size + 1), &mut out)? != size {
        return Err(invalid("bad archive length"));
    }
    if exe {
        executable(&out)?;
    }
    out.sync_all()
}

pub(super) fn executable(file: &fs::File) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    let _ = file;
    Ok(())
}

pub(super) fn zip(file: &Path, dest: &Path, kind: &str) -> io::Result<()> {
    let mut archive = zip::ZipArchive::new(fs::File::open(file)?)?;
    if archive.is_empty() || archive.len() > 350_000 {
        return Err(invalid("invalid ZIP entry count"));
    }
    // Includes duplicate central directory names and sorted range overlap checks.
    archive.validate_header_consistency()?;
    let mut left = 2_u64 << 30;
    for i in 0..archive.len() {
        crate::supervise::check_interrupted()?;
        let mut item = archive.by_index(i)?;
        let name = item.name()?.into_owned();
        safe(&name)?;
        let size = item.size();
        left = left
            .checked_sub(size)
            .ok_or_else(|| invalid("oversized ZIP"))?;
        if item.encrypted()
            || item.is_symlink()
            || !matches!(
                item.unix_mode().unwrap_or(0) & 0o170000,
                0 | 0o100000 | 0o040000
            )
        {
            return Err(invalid("ZIP special file"));
        }
        if kind == "database" {
            if name.contains('/') || !name.ends_with(".json") || size > 16 << 20 || size == 0 {
                return Err(invalid("unexpected OSV record"));
            }
            let mut data = Vec::new();
            item.by_ref().take(size + 1).read_to_end(&mut data)?;
            #[derive(serde::Deserialize)]
            struct Record {
                id: String,
            }
            if data.len() as u64 != size || serde_json::from_slice::<Record>(&data)?.id.is_empty() {
                return Err(invalid("invalid OSV record"));
            }
        } else if !item.is_dir() {
            if kind == "wheel" {
                let name = name
                    .split_once(".data/purelib/")
                    .or_else(|| name.split_once(".data/platlib/"))
                    .map_or(name.as_str(), |x| x.1);
                safe(name)?;
                copy(
                    item,
                    &dest.join(name),
                    size,
                    name.ends_with("/semgrep-core") || name.ends_with("/pysemgrep"),
                )?;
            } else if name == kind {
                copy(item, &dest.join(kind), size, true)?;
            }
        }
    }
    Ok(())
}

pub(super) fn tar(file: &Path, dest: &Path, kind: &str) -> io::Result<()> {
    let gz = flate2::read::GzDecoder::new(fs::File::open(file)?);
    let mut archive = tar::Archive::new(gz.take(MAX + 1));
    let mut license = false;
    let mut rules = 0;
    for (i, item) in archive.entries()?.enumerate() {
        crate::supervise::check_interrupted()?;
        let mut item = item?;
        let name = item
            .path()?
            .to_str()
            .ok_or_else(|| invalid("archive encoding"))?
            .to_owned();
        safe(&name)?;
        let ty = item.header().entry_type();
        let size = item.size();
        if size > MAX || i > 50000 {
            return Err(invalid("oversized tar"));
        }
        // Standalone Python includes aliases like python3 -> python3.12.
        // Never create a link or follow one. Use the versioned file directly.
        if ty.is_pax_global_extensions() || ty.is_dir() || (kind == "Python" && ty.is_symlink()) {
            continue;
        }
        if !ty.is_file() {
            return Err(invalid("tar special file"));
        }
        match kind {
            "Python" => {
                let Some(path) = name.strip_prefix("python/") else {
                    continue;
                };
                if path == "bin/python3.12" || path.starts_with("lib/") {
                    copy(item, &dest.join(path), size, path == "bin/python3.12")?;
                }
            }
            "rules"
                if name
                    .split_once('/')
                    .is_some_and(|(_, tail)| tail == "LICENSE") =>
            {
                copy(item, &dest.parent().unwrap().join("LICENSE"), size, false)?;
                license = true;
            }
            "rules" if rule_file(&name) => {
                if size > 4 << 20 {
                    return Err(invalid("oversized rules file"));
                }
                let mut bytes = Vec::new();
                item.read_to_end(&mut bytes)?;
                if security(&bytes) {
                    platform::write_private_new(&dest.join(format!("security-{i}.yaml")), &bytes)?;
                    rules += 1;
                }
            }
            _ if name == kind => copy(item, &dest.join(kind), size, true)?,
            _ => {}
        }
    }
    if archive.into_inner().limit() == 0 || (kind == "rules" && (!license || rules == 0)) {
        return Err(invalid("invalid tar contents"));
    }
    Ok(())
}

fn rule_file(name: &str) -> bool {
    (name.ends_with(".yaml") || name.ends_with(".yml"))
        && !name.ends_with(".test.yaml")
        && !name.ends_with(".test.yml")
}

// A conservative recognizer for this hash-pinned repository only. Require
// one explicit security category per rule, with no second YAML document.
// Preserve every selected file byte for byte, including multi-rule files.
fn security(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let mut lines = text
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'));
    let mut first = lines.next();
    if first == Some("---") {
        first = lines.next();
    }
    if first != Some("rules:") {
        return false;
    }
    let mut indent = None;
    let (mut rules, mut categories) = (0, 0);
    for line in lines {
        let token = line.trim();
        let depth = line.len() - line.trim_start().len();
        if depth == *indent.get_or_insert(depth) {
            if token != "-" && token != "- patterns:" && !token.starts_with("- id: ") {
                return false;
            }
            if rules != categories {
                return false;
            }
            rules += 1;
        }
        if token.starts_with("category:") {
            if token != "category: security" {
                return false;
            }
            categories += 1;
        }
        if matches!(line, "---" | "...")
            || token == "- apex"
            || (token.starts_with("languages:") && token.contains("apex"))
        {
            return false;
        }
    }
    rules > 0 && rules == categories
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn paths() {
        for name in [
            "/tmp/a",
            "../a",
            "x/../../a",
            "a\\b",
            "D:/x",
            "a//x",
            "a/.. /b",
        ] {
            assert!(safe(name).is_err());
        }
    }
    #[test]
    fn mixed_rules() {
        assert!(!rule_file("sample.test.yaml"));
        let one = "rules:\n- id: keep\n  metadata:\n    category: security\n";
        assert!(security(one.as_bytes()));
        assert!(!security(
            format!("{one}- id: skip\n  metadata:\n    category: correctness").as_bytes()
        ));
        assert!(!security(format!("{one}  languages: [apex]").as_bytes()));
        assert!(!security(format!("{one}- id: missing").as_bytes()));
    }
}
