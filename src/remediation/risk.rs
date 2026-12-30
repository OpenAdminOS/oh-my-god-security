use super::{files, relative};
use crate::{model::Finding, platform, sensors::SensorsReport};
use std::{io::Read, path::Path};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum RiskBucket {
    SafeBatchFix,
    ReviewFirstPatch,
    GuidedChecklist,
}

pub(super) struct Assessment {
    secret: bool,
    binary: bool,
    batch: bool,
}

impl Assessment {
    pub(super) fn bucket(&self) -> RiskBucket {
        if self.secret || self.binary {
            RiskBucket::GuidedChecklist
        } else if self.batch {
            RiskBucket::SafeBatchFix
        } else {
            RiskBucket::ReviewFirstPatch
        }
    }

    pub(super) fn steps(&self) -> Vec<&'static str> {
        let mut steps = Vec::new();
        if self.secret {
            steps.extend([
                "Revoke and rotate the exposed credential with its owner.",
                "Move the replacement into managed secret storage and update consumers.",
                "Review access logs and retained copies. Confirm the old credential is inactive.",
            ]);
        }
        if self.binary {
            steps.extend([
                "Identify the artifact owner, source revision and build process.",
                "Replace the artifact with a trusted rebuild or signed upstream release.",
                "Verify provenance and run the project's regression tests before release.",
            ]);
        }
        steps
    }
}

pub fn classify(f: &Finding, target: Option<&Path>, sensors: Option<&SensorsReport>) -> RiskBucket {
    assess(f, target, sensors).bucket()
}

pub(super) fn assess(
    f: &Finding,
    target: Option<&Path>,
    sensors: Option<&SensorsReport>,
) -> Assessment {
    let mut result = Assessment {
        secret: f.attack_class == "secret_disclosure",
        binary: false,
        batch: matches!(f.attack_class.as_str(), "sensor_hit" | "download_integrity"),
    };
    if f.attack_class == "sensor_hit" {
        let hits = matches(f, sensors);
        result.batch = !hits.is_empty() && hits.iter().all(|h| identifies(f, h));
        result.secret = location_hits(f, sensors).iter().any(|h| {
            let rule = h.rule.to_ascii_lowercase().replace('_', "-");
            matches!(h.tool.as_str(), "gitleaks" | "trufflehog")
                || (h.tool == "semgrep"
                    && ((rule.contains("detected-")
                        && (rule.contains("-token") || rule.contains("-key")))
                        || [
                            "access-key",
                            "secret",
                            "credential",
                            "password",
                            "api-key",
                            "access-token",
                            "private-key",
                            "hardcoded-token",
                            "hard-coded-token",
                        ]
                        .iter()
                        .any(|key| rule.contains(key))))
        });
    }
    for file in files(f) {
        let path = file.replace('\\', "/");
        let lower = path.to_ascii_lowercase();
        let name = lower.rsplit('/').next().unwrap_or_default();
        let ext = name.rsplit_once('.').map_or("", |(_, ext)| ext);
        result.secret |= name == ".env"
            || name.starts_with(".env.")
            || name.ends_with(".env")
            || matches!(name, "id_rsa" | "id_dsa" | "id_ecdsa" | "id_ed25519")
            || matches!(ext, "key" | "pem" | "p12" | "pfx" | "ppk" | "jks");
        result.binary |= matches!(
            ext,
            "exe"
                | "dll"
                | "com"
                | "sys"
                | "ocx"
                | "so"
                | "dylib"
                | "a"
                | "lib"
                | "o"
                | "obj"
                | "node"
                | "pyd"
                | "wasm"
                | "class"
                | "jar"
                | "bin"
                | "ko"
        ) || name.contains(".so.");
        result.batch &= relative(&path)
            && !lower.split('/').any(|p| {
                matches!(
                    p,
                    ".github" | ".circleci" | ".gitlab" | ".buildkite" | ".gitea"
                )
            })
            && (siblings(name).is_some()
                || matches!(
                    name,
                    "tsconfig.json" | "jsconfig.json" | "rustfmt.toml" | ".editorconfig"
                ));
        if let Some(root) = target.filter(|_| relative(&path) && !result.secret && !result.binary) {
            match binary_header(root, &path) {
                Ok(binary) => result.binary |= binary,
                Err(_) => result.batch = false,
            }
        }
    }
    result
}

fn binary_header(root: &Path, path: &str) -> std::io::Result<bool> {
    let mut full = root.to_owned();
    for part in path.split('/') {
        full.push(part);
        if platform::is_link(&full.symlink_metadata()?) {
            return Err(std::io::Error::other("linked input"));
        }
    }
    let mut bytes = Vec::new();
    platform::open_regular(&full)?
        .take(4)
        .read_to_end(&mut bytes)?;
    Ok(bytes.starts_with(b"MZ")
        || matches!(
            bytes.as_slice(),
            b"\x7fELF"
                | b"\xfe\xed\xfa\xce"
                | b"\xce\xfa\xed\xfe"
                | b"\xfe\xed\xfa\xcf"
                | b"\xcf\xfa\xed\xfe"
                | b"\xca\xfe\xba\xbe"
                | b"\xbe\xba\xfe\xca"
                | b"\xca\xfe\xba\xbf"
                | b"\xbf\xba\xfe\xca"
        ))
}

pub(super) fn siblings(name: &str) -> Option<&'static [&'static str]> {
    const GROUPS: &[&[&str]] = &[
        &["Cargo.toml", "Cargo.lock"],
        &[
            "package.json",
            "package-lock.json",
            "yarn.lock",
            "pnpm-lock.yaml",
            "bun.lock",
        ],
        &["pyproject.toml", "poetry.lock", "uv.lock"],
        &["requirements.txt"],
        &["Pipfile", "Pipfile.lock"],
        &["Gemfile", "Gemfile.lock"],
        &["go.mod", "go.sum"],
        &["composer.json", "composer.lock"],
        &["pom.xml"],
        &["packages.config", "packages.lock.json"],
    ];
    GROUPS
        .iter()
        .copied()
        .find(|group| group.iter().any(|s| s.eq_ignore_ascii_case(name)))
}

pub(super) fn identifies(f: &Finding, h: &crate::sensors::SensorHit) -> bool {
    [&f.entry_point, &f.sink, &f.fingerprint].iter().any(|s| {
        !s.is_empty()
            && (**s == h.rule
                || **s == h.fingerprint
                || **s == format!("sensor:{}:{}", h.tool, h.fingerprint))
    })
}
fn location_hits<'a>(
    f: &Finding,
    sensors: Option<&'a SensorsReport>,
) -> Vec<&'a crate::sensors::SensorHit> {
    sensors
        .into_iter()
        .flat_map(|r| &r.hits)
        .filter(|h| {
            h.file.replace('\\', "/") == f.location.path.replace('\\', "/")
                && f.location
                    .line
                    .is_none_or(|line| h.line == Some(line.into()))
        })
        .collect()
}
pub(super) fn matches<'a>(
    f: &Finding,
    sensors: Option<&'a SensorsReport>,
) -> Vec<&'a crate::sensors::SensorHit> {
    let mut hits = location_hits(f, sensors);
    if hits.iter().any(|h| identifies(f, h)) {
        hits.retain(|h| identifies(f, h))
    }
    hits
}
