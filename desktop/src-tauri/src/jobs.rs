use crate::*;
use std::{
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Condvar, Mutex,
    },
    thread,
    time::{Duration, Instant},
};
use tauri::Emitter;

#[derive(Default)]
pub struct Jobs {
    active: Mutex<Option<Arc<Job>>>,
    idle: Condvar,
}
#[derive(Default)]
pub struct Job {
    cancel: AtomicBool,
    pending: Mutex<Option<Tree>>,
    finished: AtomicBool,
    start: u64,
    excluded: Vec<PathBuf>,
    checkout: std::sync::OnceLock<PathBuf>,
    kind: String,
    app: Option<tauri::AppHandle>,
    #[cfg(test)]
    pub fake_gh: Option<PathBuf>,
    #[cfg(test)]
    pub global_config: Option<PathBuf>,
}
impl Jobs {
    pub fn run(&self, app: tauri::AppHandle, request: Request) -> Result<Value> {
        let mut active = self.active.lock().unwrap();
        if active.is_some() {
            return Err("Wait for the current job to finish.".into());
        }
        let job = Arc::new(Job {
            app: Some(app),
            excluded: [&request.run, &request.target]
                .into_iter()
                .filter_map(|path| path.canonicalize().ok())
                .collect(),
            kind: request.action.clone(),
            start: omgs::runmeta::now_ms(),
            ..Default::default()
        });
        *active = Some(job.clone());
        drop(active);
        self.finish(&job, || {
            job.emit(
                "running",
                match request.action.as_str() {
                    "load_run" => "Reading report",
                    "apply_patch" => "Applying fixes",
                    "open_pull_request" => "Preparing draft",
                    "export_patch" => "Exporting patch",
                    _ => "Reading records",
                },
            );
            dispatch(&job, request)
        })
    }
    fn finish(&self, job: &Job, work: impl FnOnce() -> Result<Value>) -> Result<Value> {
        let result =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)).unwrap_or_else(|_| {
                Err("The job failed unexpectedly. Reload the report and try again.".into())
            });
        let mut active = self.active.lock().unwrap();
        let pending = job.pending.lock().unwrap().is_some();
        let result = if pending {
            Err(STOP_FAILED.into())
        } else {
            result
        };
        let state = match &result {
            _ if pending => "stop_failed",
            Ok(_) => "done",
            Err(e) if e == "Stopped." => "stopped",
            _ => "failed",
        };
        job.emit(
            state,
            result
                .as_ref()
                .err()
                .map(String::as_str)
                .unwrap_or("Finished"),
        );
        job.finished.store(true, Ordering::Release);
        if !pending {
            *active = None;
        }
        self.idle.notify_all();
        result
    }
    pub fn stop(&self) -> Result<()> {
        self.stop_with_limit(Duration::from_secs(8))
    }
    fn stop_with_limit(&self, limit: Duration) -> Result<()> {
        let active = self.active.lock().unwrap();
        let Some(job) = active.clone() else {
            return Ok(());
        };
        job.cancel.store(true, Ordering::Release);
        job.emit("stopping", "Stopping…");
        let (mut active, _) = self
            .idle
            .wait_timeout_while(active, limit, |_| !job.finished.load(Ordering::Acquire))
            .unwrap();
        if !job.finished.load(Ordering::Acquire) {
            job.emit("stop_failed", STOP_FAILED);
            return Err(STOP_FAILED.into());
        }
        if active.as_ref().is_some_and(|j| Arc::ptr_eq(j, &job)) {
            // Keep the handle and the busy slot until termination is confirmed.
            let mut pending = job.pending.lock().unwrap();
            if let Some(tree) = pending.as_mut() {
                if !tree.empty() {
                    job.emit("stop_failed", STOP_FAILED);
                    return Err(STOP_FAILED.into());
                }
                pending.take();
            }
            *active = None;
            job.emit("stopped", "Stopped.");
        }
        Ok(())
    }
}

impl Job {
    pub fn exclude(&self, path: &Path) {
        if path.is_absolute() {
            let _ = self.checkout.set(path.to_owned());
        }
    }
    fn excluded(&self, p: &Path) -> bool {
        self.excluded
            .iter()
            .chain(self.checkout.get())
            .any(|root| p.starts_with(root))
    }
    fn emit(&self, state: &str, line: &str) {
        if let Some(app) = &self.app {
            let _ = app.emit(
                "job",
                json!({"state":state,"kind":self.kind,"line":clean(line),"start":self.start}),
            );
        }
    }
    pub fn check(&self) -> Result<()> {
        if self.pending.lock().unwrap().is_some() {
            Err(STOP_FAILED.into())
        } else if self.cancel.load(Ordering::Acquire) {
            Err("Stopped.".into())
        } else {
            Ok(())
        }
    }
    pub fn git(&self, dir: &Path, args: &[&str]) -> Result<String> {
        self.call(dir, "git", args)
    }
    pub fn command(&self, dir: &Path, tool: &str) -> Result<Command> {
        self.check()?;
        let mut dirs = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
            .collect::<Vec<_>>();
        dirs.extend(
            [
                "/opt/homebrew/bin",
                "/usr/local/bin",
                "/usr/bin",
                "/bin",
                r"C:\Program Files\Git\cmd",
                r"C:\Program Files\GitHub CLI",
            ]
            .map(PathBuf::from),
        );
        if let Some(home) = omgs::platform::home() {
            dirs.extend(
                [
                    ".local/bin",
                    ".cargo/bin",
                    r"AppData\Local\Microsoft\WinGet\Links",
                ]
                .map(|s| home.join(s)),
            )
        }
        let dirs: Vec<_> = dirs
            .into_iter()
            .filter(|d| d.is_absolute())
            .filter_map(|d| d.canonicalize().ok())
            .filter(|d| d.is_dir() && !d.starts_with(dir) && !self.excluded(d))
            .collect();
        let exe = dirs
            .iter()
            .map(|d| d.join(format!("{tool}{}", std::env::consts::EXE_SUFFIX)))
            .filter_map(|p| p.canonicalize().ok())
            .find(|p| p.is_file() && !self.excluded(p));
        #[cfg(test)]
        let exe = if tool == "gh" {
            self.fake_gh.clone()
        } else {
            exe
        };
        let mut cmd = Command::new(exe.ok_or_else(|| format!("Install {tool} to continue."))?);
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("GIT_") {
                cmd.env_remove(key);
            }
        }
        cmd.env("PATH", std::env::join_paths(dirs).map_err(err)?)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_SSH_COMMAND", "ssh -o BatchMode=yes")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GH_PROMPT_DISABLED", "1")
            .env("GH_NO_UPDATE_NOTIFIER", "1")
            .env("GIT_PAGER", "cat")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_LITERAL_PATHSPECS", "1")
            .current_dir(dir)
            .stdin(Stdio::null())
            .stderr(Stdio::null());
        if tool == "git" {
            cmd.args([
                "--no-pager",
                "-c",
                if cfg!(windows) {
                    "core.hooksPath=NUL"
                } else {
                    "core.hooksPath=/dev/null"
                },
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.untrackedCache=false",
                "-c",
                "commit.gpgSign=false",
                "-c",
                "diff.external=",
                "-c",
                "core.attributesFile=",
            ]);
        }
        #[cfg(test)]
        if let Some(path) = &self.global_config {
            cmd.env("GIT_CONFIG_GLOBAL", path);
        }
        Ok(cmd)
    }
    pub fn call(&self, dir: &Path, tool: &str, args: &[&str]) -> Result<String> {
        let bytes = self.output(dir, tool, args, 65536)?;
        Ok(String::from_utf8(bytes).map_err(err)?.trim_end().into())
    }
    pub fn index_blob(&self, dir: &Path, name: &str) -> Result<Vec<u8>> {
        self.output(
            dir,
            "git",
            &["cat-file", "blob", &format!(":{name}")],
            24 << 20,
        )
    }
    fn output(&self, dir: &Path, tool: &str, args: &[&str], limit: u64) -> Result<Vec<u8>> {
        let mut cmd = self.command(dir, tool)?;
        if tool == "git" && args[0] == "apply" {
            cmd.args([
                "-c",
                "core.autocrlf=false",
                "-c",
                "core.eol=lf",
                "-c",
                "apply.whitespace=nowarn",
                "-c",
                "apply.ignoreWhitespace=false",
            ]);
        }
        let output = tempfile::tempfile().map_err(err)?;
        cmd.stdout(output.try_clone().map_err(err)?).args(args);
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        #[cfg(windows)]
        let group = {
            use std::os::windows::process::CommandExt;
            use windows_sys::Win32::System::Threading::{CREATE_NO_WINDOW, CREATE_SUSPENDED};
            cmd.creation_flags(CREATE_NO_WINDOW | CREATE_SUSPENDED);
            crate::windows_job::Group::new().map_err(err)?
        };
        let mut tree = Tree {
            child: cmd.spawn().map_err(err)?,
            #[cfg(windows)]
            group,
        };
        #[cfg(windows)]
        if let Err(e) = tree.group.start(&tree.child) {
            self.cleanup(tree)?;
            return Err(err(e));
        }
        let start = Instant::now();
        loop {
            let status = match tree.child.try_wait() {
                Ok(status) => status,
                Err(e) => {
                    self.cleanup(tree)?;
                    return Err(err(e));
                }
            };
            if let Some(status) = status {
                // A group can still contain helpers after the leader exits.
                self.cleanup(tree)?;
                self.check()?;
                if !status.success() {
                    return Err(format!(
                        "{tool} {} failed. Check the repository and your permissions.",
                        args[0]
                    ));
                }
                use std::io::{Read, Seek};
                let mut file = output;
                file.rewind().map_err(err)?;
                let mut s = Vec::new();
                file.take(limit + 1).read_to_end(&mut s).map_err(err)?;
                if s.len() as u64 > limit {
                    return Err("Tool output exceeded the limit.".into());
                }
                return Ok(s);
            }
            if self.check().is_err() || start.elapsed() > Duration::from_secs(90) {
                self.cleanup(tree)?;
                self.check()?;
                return Err(format!(
                    "{tool} timed out. Check the repository and try again."
                ));
            }
            thread::sleep(Duration::from_millis(12))
        }
    }
    fn cleanup(&self, mut tree: Tree) -> Result<()> {
        if tree.terminate() {
            return Ok(());
        }
        *self.pending.lock().unwrap() = Some(tree);
        Err(STOP_FAILED.into())
    }
}
const STOP_FAILED: &str =
    "Could not confirm the job stopped. Changes may still be in progress. Try Stop again.";
struct Tree {
    child: std::process::Child,
    #[cfg(windows)]
    group: crate::windows_job::Group,
}
impl Tree {
    fn empty(&mut self) -> bool {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            return false;
        }
        #[cfg(unix)]
        unsafe {
            libc::kill(-(self.child.id() as i32), 0) == -1
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
        }
        #[cfg(windows)]
        self.group.empty()
    }
    fn wait_empty(&mut self, limit: Duration) -> bool {
        let start = Instant::now();
        while !self.empty() {
            if start.elapsed() >= limit {
                return false;
            }
            thread::sleep(Duration::from_millis(20))
        }
        true
    }
    fn terminate(&mut self) -> bool {
        if self.empty() {
            return true;
        }
        #[cfg(unix)]
        unsafe {
            let pgid = -(self.child.id() as i32);
            libc::kill(pgid, libc::SIGTERM);
            if self.wait_empty(Duration::from_secs(5)) {
                return true;
            }
            libc::kill(pgid, libc::SIGKILL);
        }
        #[cfg(windows)]
        self.group.terminate();
        let _ = self.child.kill();
        self.wait_empty(Duration::from_secs(1))
    }
}
#[test]
fn stop_timeout_retains_busy_slot() {
    let jobs = Jobs::default();
    let job = Arc::new(Job::default());
    *jobs.active.lock().unwrap() = Some(job.clone());
    assert_eq!(
        jobs.stop_with_limit(Duration::from_millis(5)).unwrap_err(),
        STOP_FAILED
    );
    assert!(jobs.active.lock().unwrap().is_some());
    assert!(jobs.finish(&job, || Err("Stopped.".into())).is_err());
    jobs.stop().unwrap();
}
#[cfg(all(test, unix))]
#[test]
fn helper_after_leader_exit() {
    use std::os::unix::process::CommandExt;
    let child = Command::new("/bin/sh")
        .args(["-c", "sleep 60 &"])
        .process_group(0)
        .spawn()
        .unwrap();
    let mut tree = Tree { child };
    let start = Instant::now();
    while tree.child.try_wait().unwrap().is_none() {
        assert!(start.elapsed() < Duration::from_secs(3));
        thread::sleep(Duration::from_millis(10))
    }
    assert!(!tree.empty());
    assert!(tree.terminate());
}
#[cfg(all(test, unix))]
#[test]
fn stop_tree() {
    use std::os::unix::process::CommandExt;
    let child = Command::new("/bin/sh")
        .args(["-c", "sleep 60 & wait"])
        .process_group(0)
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_millis(100));
    assert!(Tree { child }.terminate());
}

#[test]
fn panic_releases_job() {
    let jobs = Jobs::default();
    let job = Arc::new(Job::default());
    *jobs.active.lock().unwrap() = Some(job.clone());
    assert!(jobs.finish(&job, || panic!("fixture")).is_err());
    assert!(jobs.active.lock().unwrap().is_none());
    jobs.stop().unwrap();
}
