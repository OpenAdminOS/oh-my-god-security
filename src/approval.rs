//! One-time human approval of tier 2 proofs per repository, kept in the
//! per-user data directory, never in the target or the run. This records
//! consent from a person following the documented flow. It is not a security
//! boundary against a process running as the same user, which could write
//! this file or drive a terminal; containment of the app under test comes
//! from MXC alone.

use std::fs::File;
use std::path::Path;

const FILE: &str = "tier2-approvals.json";
const MAX_BYTES: u64 = 1 << 20;

fn read(data: &Path) -> Result<Vec<serde_json::Value>, String> {
    let path = data.join(FILE);
    let bytes = match crate::platform::read_bounded(&path, MAX_BYTES) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("{}: {e}; refusing to trust it", path.display())),
    };
    let text = std::str::from_utf8(&bytes).map_err(|e| format!("read {}: {e}", path.display()))?;
    serde_json::from_str::<serde_json::Value>(text)
        .ok()
        .and_then(|v| v.get("approvals").and_then(|a| a.as_array()).cloned())
        .ok_or_else(|| format!("{} is malformed", path.display()))
}

/// `target` must already be canonical.
pub fn is_approved(data: &Path, target: &Path) -> Result<bool, String> {
    let key = target.to_string_lossy();
    Ok(read(data)?
        .iter()
        .any(|a| a.get("target").and_then(|t| t.as_str()) == Some(key.as_ref())))
}

pub fn approve(data: &Path, target: &Path) -> Result<(), String> {
    std::fs::create_dir_all(data).map_err(|e| format!("create {}: {e}", data.display()))?;
    crate::runmeta::with_lock_file(&data.join(format!(".{FILE}.lock")), || {
        let mut all = read(data)?;
        if !is_approved(data, target)? {
            all.push(serde_json::json!({
                "target": target.to_string_lossy(),
                "approved_at_ms": crate::runmeta::now_ms(),
            }));
        }
        let text = serde_json::to_string_pretty(&serde_json::json!({ "approvals": all }))
            .map_err(|e| e.to_string())?;
        crate::runmeta::write_atomic(&data.join(FILE), &format!("{text}\n"))
    })
}

/// Keep the preview, question and answer on the controlling terminal even
/// when any or all of the standard streams have been redirected.
pub struct Terminal {
    input: File,
    output: Output,
}

impl Terminal {
    pub fn open() -> Result<Self, String> {
        use std::io::IsTerminal;
        let unavailable =
            "approval needs an interactive terminal; a person has to run this command";
        // GetConsoleMode needs read access to both handles. Flushing input
        // and writing output require write access. OpenOptions shares both
        // reads and writes by default, including on an inherited console.
        let input = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(if cfg!(windows) { "CONIN$" } else { "/dev/tty" })
            .map_err(|_| unavailable)?;
        #[cfg(unix)]
        let output = input.try_clone();
        #[cfg(windows)]
        let output = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("CONOUT$");
        let output = output.map_err(|_| unavailable)?;
        if !input.is_terminal() || !output.is_terminal() {
            return Err(unavailable.into());
        }
        Ok(Self {
            input,
            #[cfg(unix)]
            output,
            #[cfg(windows)]
            output: Output(output),
        })
    }

    pub fn ask<'a>(&mut self, lines: impl IntoIterator<Item = &'a str>) -> Result<String, String> {
        prompt(&mut self.output, lines, || {
            read_fresh(&self.input).map_err(|e| format!("read terminal: {e}"))
        })
    }

    /// The approval is already durable. Losing the terminal cannot undo it.
    pub fn notify_saved(&mut self, message: &str) {
        let _ = display(&mut self.output, [message]);
    }
}

#[cfg(unix)]
type Output = File;

#[cfg(unix)]
fn read_fresh(input: &File) -> std::io::Result<String> {
    use std::io::{BufRead, BufReader};
    use std::os::fd::AsRawFd;
    // SAFETY: the borrowed descriptor stays open throughout tcflush.
    if unsafe { libc::tcflush(input.as_raw_fd(), libc::TCIFLUSH) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // Never carry read-ahead from a paste into the next question.
    let mut answer = String::new();
    if BufReader::new(input).read_line(&mut answer)? == 0 {
        return Err(std::io::ErrorKind::UnexpectedEof.into());
    }
    Ok(answer)
}

#[cfg(windows)]
use console::{read_fresh, Output};

#[cfg(windows)]
mod console;

fn prompt<'a>(
    output: impl std::io::Write,
    lines: impl IntoIterator<Item = &'a str>,
    read: impl FnOnce() -> Result<String, String>,
) -> Result<String, String> {
    display(output, lines)?;
    read()
}

fn display<'a>(
    mut output: impl std::io::Write,
    lines: impl IntoIterator<Item = &'a str>,
) -> Result<(), String> {
    for line in lines {
        writeln!(output, "{}", crate::platform::escape_controls(line))
            .map_err(|e| format!("cannot write approval prompt: {e}"))?;
    }
    output
        .flush()
        .map_err(|e| format!("cannot flush approval prompt: {e}"))
}

#[test]
fn approval_never_reads_after_output_failure() {
    struct FailAfter(usize);
    impl std::io::Write for FailAfter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.0 == 0 {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            self.0 -= bytes.iter().filter(|&&b| b == b'\n').count();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::ErrorKind::Other.into())
        }
    }
    for lines in 0..=2 {
        assert!(prompt(FailAfter(lines), ["preview", "prompt"], || {
            panic!("read before displaying consent")
        })
        .is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_confirmation_tolerates_unwritable_output() {
        let input = File::open("Cargo.toml").unwrap();
        let output = input.try_clone().unwrap();
        #[cfg(windows)]
        let output = Output(output);
        let mut terminal = Terminal { input, output };
        terminal.notify_saved("saved");
    }

    #[test]
    fn non_terminal_cannot_supply_a_queued_answer() {
        let input = File::open("Cargo.toml").unwrap();
        assert!(read_fresh(&input).is_err());
    }

    #[test]
    fn oversized_approval_store_is_refused() {
        let data = crate::platform::temp_root().unwrap().join(format!(
            "omgs-approval-large-{}",
            crate::platform::fixture_suffix()
        ));
        crate::platform::create_private_tree(&data).unwrap();
        crate::platform::write_private_new(&data.join(FILE), b"").unwrap();
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(data.join(FILE))
            .unwrap();
        file.set_len(MAX_BYTES + 1).unwrap();
        assert!(is_approved(&data, Path::new("/work/a"))
            .unwrap_err()
            .contains("byte limit"));
        assert!(approve(&data, Path::new("/work/a"))
            .unwrap_err()
            .contains("byte limit"));
        assert_eq!(file.metadata().unwrap().len(), MAX_BYTES + 1);
        drop(file);
        std::fs::remove_dir_all(data).unwrap();
    }

    #[test]
    fn approval_is_per_canonical_target() {
        let data = crate::platform::temp_root().unwrap().join(format!(
            "omgs-approval-{}",
            crate::platform::fixture_suffix()
        ));
        let _ = std::fs::remove_dir_all(&data);
        let a = Path::new("/work/a");
        assert!(!is_approved(&data, a).unwrap());
        approve(&data, a).unwrap();
        approve(&data, a).unwrap();
        assert!(is_approved(&data, a).unwrap());
        assert!(!is_approved(&data, Path::new("/work/b")).unwrap());
        assert_eq!(read(&data).unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&data);
    }
}
