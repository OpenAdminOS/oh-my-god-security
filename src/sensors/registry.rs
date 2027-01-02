//! Operator-installed and managed executables. Only registry names can become path components.
use crate::platform;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy)]
pub struct Scanner(&'static str);

pub(super) const SEMGREP: Scanner = Scanner("semgrep");

pub const SCANNERS: [Scanner; 4] = [
    Scanner("gitleaks"),
    SEMGREP,
    Scanner("trufflehog"),
    Scanner("osv-scanner"),
];

pub struct Installation {
    pub path: PathBuf,
    pub source: &'static str,
}

impl Scanner {
    pub fn name(self) -> &'static str {
        self.0
    }

    pub fn missing_prerequisite(self) -> Option<&'static str> {
        match self.0 {
            "semgrep" => match super::semgrep_config() {
                Ok(Some(_)) => None,
                Ok(None) => Some("local rules (setup or OMGS_SEMGREP_CONFIG)"),
                Err(reason) => Some(reason),
            },
            "osv-scanner" if super::osv_database().is_none() => {
                Some("offline OSV database (OMGS_OSV_DB or the default osv-db directory)")
            }
            _ => None,
        }
    }

    pub fn resolve(self) -> Result<Option<Installation>, &'static str> {
        let home = platform::data_dir().ok_or("OMGS data directory unavailable")?;
        match self.bundled(&home) {
            Ok(Some(path)) => Ok(Some(Installation {
                source: if path.parent() == Some(home.join("scanners").as_path()) {
                    "bundled"
                } else {
                    "OMGS"
                },
                path,
            })),
            Ok(None) => Ok(platform::which(self.0).map(|path| Installation {
                path,
                source: "PATH",
            })),
            Err(_) => {
                Err("invalid bundled scanner or unsafe private storage; PATH fallback refused")
            }
        }
    }

    pub(crate) fn bundled(self, home: &Path) -> io::Result<Option<PathBuf>> {
        // Only absence permits PATH lookup. Inspect links before opening, even
        // when they have no destination. The operator owns the private tree.
        let dir = home.join("scanners");
        for parent in [home, &dir] {
            match std::fs::symlink_metadata(parent) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                result => result?,
            };
            platform::check_private_dir(parent)?;
        }
        let filename = format!("{}{}", self.0, std::env::consts::EXE_SUFFIX);
        let mut path = dir.join(&filename);
        if matches!(std::fs::symlink_metadata(&path),Err(e) if e.kind()==io::ErrorKind::NotFound) {
            if let Some(managed) = crate::scanner_setup::managed(self.0)? {
                path = managed.join(filename);
            }
        }
        let meta = match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound && path.parent() == Some(&dir) => {
                return Ok(None)
            }
            result => result?,
        };
        if !meta.is_file() || platform::is_link(&meta) {
            return Err(io::Error::other("expected a regular scanner file"));
        }
        let file = platform::open_single_link(&path)?
            .ok_or_else(|| io::Error::other("scanner disappeared during admission"))?;
        platform::check_private_file(&file)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = file.metadata()?.permissions().mode();
            if mode & 0o100 == 0 || mode & 0o6000 != 0 {
                return Err(io::Error::other(
                    "expected an executable without set-ID bits",
                ));
            }
        }
        Ok(Some(path))
    }
}
