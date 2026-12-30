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
        let state = match &result {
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
        *active = None;
        self.idle.notify_all();
        result
    }
    pub fn stop(&self) {
        let mut active = self.active.lock().unwrap();
        if let Some(job) = active.as_ref() {
            job.cancel.store(true, Ordering::Release);
            job.emit("stopping", "Stopping…");
            while active.is_some() {
                active = self.idle.wait(active).unwrap()
            }
        }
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
        if self.cancel.load(Ordering::Acquire) {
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
        let mut child = cmd.spawn().map_err(err)?;
        let start = Instant::now();
        loop {
            if let Some(status) = child.try_wait().map_err(err)? {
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
                let mut s = String::new();
                file.take(65537).read_to_string(&mut s).map_err(err)?;
                if s.len() > 65536 {
                    return Err("Tool output exceeded the limit.".into());
                }
                return Ok(s.trim_end().into());
            }
            if self.check().is_err() || start.elapsed() > Duration::from_secs(90) {
                terminate(&mut child);
                self.check()?;
                return Err(format!(
                    "{tool} timed out. Check the repository and try again."
                ));
            }
            thread::sleep(Duration::from_millis(12))
        }
    }
}
fn terminate(child: &mut std::process::Child) {
    #[cfg(unix)]
    unsafe {
        let group = -(child.id() as i32);
        libc::kill(group, libc::SIGTERM);
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            let _ = child.try_wait();
            if libc::kill(group, 0) != 0 {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        libc::kill(group, libc::SIGKILL);
    }
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/T", "/F", "/PID", &child.id().to_string()])
            .status();
    }
    let _ = child.wait();
}
#[cfg(all(test, unix))]
#[test]
fn stop_tree() {
    use std::os::unix::process::CommandExt;
    let mut child = Command::new("/bin/sh")
        .args(["-c", "sleep 60 & wait"])
        .process_group(0)
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_millis(100));
    terminate(&mut child);
    assert_ne!(unsafe { libc::kill(-(child.id() as i32), 0) }, 0);
}

#[test]
fn panic_releases_job() {
    let jobs = Jobs::default();
    let job = Arc::new(Job::default());
    *jobs.active.lock().unwrap() = Some(job.clone());
    assert!(jobs.finish(&job, || panic!("fixture")).is_err());
    assert!(jobs.active.lock().unwrap().is_none());
    jobs.stop();
}
