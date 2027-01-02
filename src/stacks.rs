//! Stack inventory grouped by nearest project marker. Native paths are used
//! for reads; display paths are never converted back into filesystem paths.
use crate::paths::{display, safe_relative, Class};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub const INVENTORY_LIMIT: usize = 100_000;

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Project {
    pub root: String,
    pub stacks: Vec<&'static str>,
}

pub fn detect(target: &Path, paths: &[PathBuf]) -> Vec<Project> {
    crate::policy::Scope::whole(target)
        .map(|scope| detect_scoped(&scope, paths))
        .unwrap_or_default()
}
pub fn detect_scoped(scope: &crate::policy::Scope, paths: &[PathBuf]) -> Vec<Project> {
    detect_with_gaps(scope, paths, |_, _| {})
}

pub fn detect_with_gaps(
    scope: &crate::policy::Scope,
    paths: &[PathBuf],
    mut omitted: impl FnMut(&Path, &'static str),
) -> Vec<Project> {
    let mut budget = crate::azure::Budget::default();
    let eligible: Vec<_> = paths
        .iter()
        .take(INVENTORY_LIMIT)
        .filter(|p| {
            safe_relative(p)
                && scope.permits(p)
                && match scope.classify(p) {
                    Class::Vendored | Class::Docs | Class::Asset => false,
                    Class::Test => {
                        p.starts_with("test")
                            && crate::azure::priority(p, false)
                                == Some(crate::azure::Priority::Named)
                    }
                    _ => true,
                }
        })
        .collect();
    let mut roots = BTreeSet::new();
    let mut extensions = BTreeSet::new();
    let mut azure_dirs = BTreeSet::new();
    for path in &eligible {
        let parent = path.parent().unwrap_or(Path::new("")).to_path_buf();
        let file = path.file_name().unwrap().to_string_lossy();
        if crate::azure::directory_marker(&file) {
            azure_dirs.insert(parent.clone());
        }
        let extension = file == "manifest.json"
            && scope
                .inventory(path, 1 << 20)
                .ok()
                .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
                .is_some_and(|v| {
                    matches!(
                        v.get("manifest_version").and_then(|v| v.as_u64()),
                        Some(2 | 3)
                    )
                });
        if extension {
            extensions.insert(parent.clone());
        }
        if extension
            || [
                "package.json",
                "Cargo.toml",
                "Package.swift",
                "pyproject.toml",
                "setup.py",
                "setup.cfg",
                "go.mod",
            ]
            .contains(&file.as_ref())
            || file.ends_with(".csproj")
        {
            roots.insert(parent);
        }
    }
    // Seed marker roots even if no supported stack can be inferred. Lookup
    // walks ancestors rather than scanning every root for every inventory path.
    let mut candidates = Vec::new();
    let mut groups: BTreeMap<PathBuf, Vec<(String, Class)>> =
        roots.iter().map(|r| (r.clone(), Vec::new())).collect();
    for path in eligible {
        let root = path
            .parent()
            .into_iter()
            .flat_map(Path::ancestors)
            .find(|p| roots.contains(*p))
            .unwrap_or(Path::new(""));
        let neighbor = path.parent().is_some_and(|p| azure_dirs.contains(p));
        if let Some(priority) = crate::azure::priority(path, neighbor) {
            candidates.push((priority, path, root));
        }
        groups
            .entry(root.to_path_buf())
            .or_default()
            .push((display(path), scope.classify(path)));
    }
    // A data directory visited first must not consume the shared document budget.
    candidates.sort_unstable();
    let mut stacks_by_root: BTreeMap<_, _> = groups
        .iter()
        .map(|(root, paths)| {
            let stacks =
                crate::detect_stacks(&paths.iter().map(|(p, _)| p.clone()).collect::<Vec<_>>());
            (root.as_path(), stacks)
        })
        .collect();
    for (priority, path, root) in candidates {
        let stacks = stacks_by_root.get_mut(root).unwrap();
        if stacks.contains(&"iac") {
            continue;
        }
        match budget.matches(scope, path, priority) {
            Ok(true) => stacks.push("iac"),
            Ok(false) => {}
            Err(cause) => omitted(path, cause),
        }
    }
    stacks_by_root
        .into_iter()
        .filter_map(|(root, mut stacks)| {
            if extensions.contains(root) {
                stacks.push("browser-extension");
            }
            (!stacks.is_empty()
                || roots.contains(root)
                || groups[root].iter().any(|(_, class)| *class == Class::Code))
            .then(|| Project {
                root: if root.as_os_str().is_empty() {
                    ".".into()
                } else {
                    display(root)
                },
                stacks,
            })
        })
        .collect()
}
