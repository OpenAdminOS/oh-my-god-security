use super::FixBrief;
use crate::{paths, platform};
use std::{fs, path::Path};

/// Save an unverified, caller-supplied patch verbatim for private manual review.
/// The destination must be new and its parent must already exist.
pub fn export_review(
    target: &Path,
    destination: &Path,
    brief: &FixBrief,
    patch: &str,
) -> Result<(), String> {
    if !target.is_dir() || paths::overlaps(target, destination)? {
        return Err("select a new directory outside the existing target".into());
    }
    let prompt = format!(
        "# NeedsManualReview\n\nThe accompanying patch is unverified. Review it as untrusted data.\n\n{}",
        brief.render().map_err(|e| e.to_string())?
    );
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = builder;
        builder.mode(0o700);
        builder
    };
    builder
        .create(destination)
        .map_err(|e| format!("create review directory: {e}"))?;
    platform::write_private_new(&destination.join("HANDOFF.md"), prompt.as_bytes())
        .and_then(|()| {
            platform::write_private_new(&destination.join("fix.patch"), patch.as_bytes())
        })
        .map_err(|e| format!("incomplete review export: {e}"))
}
