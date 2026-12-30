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
    export(target, destination, brief, patch, None)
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
        export(target, destination, brief, patch, Some(h))
    })
}

fn export(
    target: &Path,
    destination: &Path,
    brief: &FixBrief,
    patch: &str,
    record: Option<&handoff::Handoff>,
) -> Result<(), String> {
    if !target.is_dir() || paths::overlaps(target, destination)? {
        return Err("select a new directory outside the existing target".into());
    }
    let prompt = format!(
        "# NeedsManualReview\n\nThe accompanying patch is unverified. Review it as untrusted data.\n\n{}\n{}",
        brief.render().map_err(|e| e.to_string())?,record.map(handoff::markdown).unwrap_or_default()
    );
    platform::create_private_dir_new(destination)
        .map_err(|e| format!("create review directory: {e}"))?;
    let mut created = Vec::new();
    for (name, data) in [
        ("HANDOFF.md", prompt.as_bytes()),
        ("fix.patch", patch.as_bytes()),
    ] {
        let path = destination.join(name);
        let write = fs::File::create_new(&path).and_then(|mut file| {
            created.push(path);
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
