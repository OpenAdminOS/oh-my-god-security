//! Selection and admission only. Each caller still verifies its private executor
//! copy before use. A readiness report never authorizes a later invocation.
use super::preflight::{windows_policy, windows_probe, ProbeFailure, WindowsProbe};
use super::{Executor, Located, MXC_VERSION};
use std::ffi::OsStr;

trait Backend {
    fn id(&self) -> &'static str;
    fn version(&self) -> &'static str;
    fn probe(&self) -> Availability;
}

struct Mxc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    Misconfigured,
    UnsupportedHost,
    ExecutorMissing,
    ExecutorUnreadable,
    DigestMismatch,
    PolicyRefused,
}

impl Code {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Misconfigured => "misconfigured",
            Self::UnsupportedHost => "unsupported_host",
            Self::ExecutorMissing => "executor_missing",
            Self::ExecutorUnreadable => "executor_unreadable",
            Self::DigestMismatch => "digest_mismatch",
            Self::PolicyRefused => "policy_refused",
        }
    }

    pub(super) fn refusal(self, reason: String) -> Unavailable {
        let hint = match self {
            Self::Misconfigured => "Unset OMGS_SANDBOX_BACKEND or set it to auto or mxc.",
            Self::UnsupportedHost => "Use a supported host and native architecture.",
            Self::ExecutorMissing => "Check OMGS_MXC_EXEC and the pinned MXC installation.",
            Self::ExecutorUnreadable => "Check the executor path and file permissions.",
            Self::DigestMismatch => {
                "Use the unmodified executor for the pinned release and architecture."
            }
            Self::PolicyRefused => {
                "Use a Windows host where the probe establishes needsDaclAugmentation=false."
            }
        };
        Unavailable {
            code: self,
            reason,
            hint,
        }
    }
}

#[derive(Debug)]
pub struct Unavailable {
    pub code: Code,
    pub reason: String,
    pub hint: &'static str,
}

#[derive(Debug)]
pub struct Ready {
    pub located: Located,
    pub notes: Vec<String>,
    pub gaps: Vec<String>,
    pub(super) list_parents: bool,
    pub(super) probe_fallback: bool,
}

pub type Availability = Result<Ready, Unavailable>;

fn select<'a>(
    value: Option<&OsStr>,
    backend: &'a dyn Backend,
) -> Result<&'a dyn Backend, Unavailable> {
    match value.unwrap_or_default().to_str() {
        Some(id) if matches!(id, "" | "auto") || id == backend.id() => Ok(backend),
        _ => Err(Code::Misconfigured
            .refusal("invalid OMGS_SANDBOX_BACKEND, refusing to run: expected auto or mxc".into())),
    }
}

pub struct Status {
    /// The supported backend, even when the requested selection was refused.
    pub id: &'static str,
    pub version: &'static str,
    pub availability: Availability,
}

pub fn status() -> Status {
    let supported = Mxc;
    let selected = select(
        std::env::var_os("OMGS_SANDBOX_BACKEND").as_deref(),
        &supported,
    );
    Status {
        id: supported.id(),
        version: supported.version(),
        availability: selected.and_then(Backend::probe),
    }
}

impl Backend for Mxc {
    fn id(&self) -> &'static str {
        "mxc"
    }

    fn version(&self) -> &'static str {
        MXC_VERSION
    }

    fn probe(&self) -> Availability {
        let located = super::locate_pinned()?;
        let probe = cfg!(windows).then(|| windows_probe(&located.path));
        classify(std::env::consts::OS, located, probe)
    }
}

pub(super) fn admit_host(
    executor: Result<Executor, String>,
    macos_major: Option<u32>,
) -> Result<Executor, Unavailable> {
    let unsupported = |why| Code::UnsupportedHost.refusal(why);
    let executor = executor.map_err(unsupported)?;
    if executor.containment == "seatbelt" {
        super::require_macos_version(macos_major).map_err(unsupported)?;
    }
    Ok(executor)
}

/// A process executor always needs affirmative Windows evidence. Missing
/// evidence cannot be interpreted as a Unix host.
fn classify(
    os: &str,
    located: Located,
    probe: Option<Result<WindowsProbe, ProbeFailure>>,
) -> Availability {
    let (list_parents, probe_fallback, notes, gaps) =
        if os == "windows" || located.executor.containment == "process" {
            windows_policy(probe.unwrap_or_else(|| {
                Err(ProbeFailure::Unavailable(
                    "missing Windows MXC probe".into(),
                ))
            }))
            .map_err(|why| Code::PolicyRefused.refusal(why))?
        } else {
            (false, false, Vec::new(), Vec::new())
        };
    Ok(Ready {
        located,
        notes,
        gaps,
        list_parents,
        probe_fallback,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::executor_for;

    #[test]
    fn only_explicitly_supported_selections_are_admitted() {
        for value in [None, Some(""), Some("auto"), Some("mxc")] {
            assert_eq!(select(value.map(OsStr::new), &Mxc).unwrap().id(), "mxc");
        }
        for value in ["MXC", "off", " ", "auto ", "unknown"] {
            let error = select(Some(OsStr::new(value)), &Mxc).err().unwrap();
            assert_eq!(error.code, Code::Misconfigured);
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            assert!(select(Some(OsStr::from_bytes(&[0xff])), &Mxc).is_err());
        }
    }

    fn located(os: &str, arch: &str, major: Option<u32>) -> Result<Located, Unavailable> {
        let executor = admit_host(executor_for(os, arch), major)?;
        Ok(Located {
            path: executor.file.into(),
            executor,
        })
    }

    #[test]
    fn host_admission_uses_the_pinned_platform_and_macos_minimum() {
        for (os, arch, major, containment) in [
            ("linux", "x86_64", None, "bubblewrap"),
            ("linux", "aarch64", None, "bubblewrap"),
            ("macos", "aarch64", Some(15), "seatbelt"),
        ] {
            let ready = classify(os, located(os, arch, major).unwrap(), None).unwrap();
            assert_eq!(ready.located.executor.containment, containment);
            assert!(ready.notes.is_empty() && ready.gaps.is_empty());
        }
        for (os, arch, major) in [
            ("macos", "x86_64", Some(15)),
            ("macos", "aarch64", Some(14)),
            ("macos", "aarch64", None),
            ("linux", "unknown", None),
        ] {
            assert_eq!(
                located(os, arch, major).unwrap_err().code,
                Code::UnsupportedHost
            );
        }
    }

    #[test]
    fn windows_requires_consistent_no_augmentation_evidence() {
        let check = |probe| {
            classify(
                "windows",
                located("windows", "x86_64", None).unwrap(),
                probe,
            )
        };
        let probe = || WindowsProbe {
            tier: Some("base-container".into()),
            needs_dacl_augmentation: Some(false),
            error: None,
            warnings: Vec::new(),
            probes: super::super::preflight::WindowsCapabilities {
                base_container_api_present: true,
                ..Default::default()
            },
        };
        let ready = check(Some(Ok(probe()))).unwrap();
        assert!(!ready.probe_fallback && !ready.list_parents);
        assert!(!ready.gaps.is_empty() && !ready.notes.is_empty());
        let mut augmented = probe();
        augmented.needs_dacl_augmentation = Some(true);
        let mut inconsistent = probe();
        inconsistent.probes.base_container_api_present = false;
        for facts in [
            None,
            Some(Ok(augmented)),
            Some(Ok(inconsistent)),
            Some(Err(ProbeFailure::Invalid("invalid".into()))),
        ] {
            assert_eq!(check(facts).unwrap_err().code, Code::PolicyRefused);
        }
    }
}
