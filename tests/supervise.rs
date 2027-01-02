#[cfg(target_os = "macos")]
mod common;
use omgs::supervise::{run, Limits};
use std::process::Command;

fn limits() -> Limits {
    Limits {
        wall_ms: 5000,
        cpu_secs: None,
        file_size_bytes: None,
        open_files: None,
        memory_bytes: None,
        tasks: None,
        output_cap_bytes: 65536,
    }
}

#[test]
fn spawn_failure_is_reported() {
    let result = run(Command::new("/omgs/nonexistent/executor"), &limits(), None);
    assert!(!result.success);
    assert!(!result.capture_complete);
    assert!(result.output.contains("failed to start executor"));
    assert!(!result.notes.is_empty());
    assert!(result.enforced.is_empty());
}

#[cfg(unix)]
fn shell(script: &str) -> Command {
    let mut cmd = Command::new("/bin/sh");
    cmd.env_clear().env("PATH", "/usr/bin:/bin");
    cmd.args(["-c", script])
        .current_dir(omgs::platform::temp_root().unwrap());
    cmd
}

#[cfg(unix)]
fn assert_gone(pid: i32) {
    let start = std::time::Instant::now();
    loop {
        if unsafe { libc::kill(pid, 0) } != 0 {
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::ESRCH)
            );
            return;
        }
        assert!(
            start.elapsed() < std::time::Duration::from_secs(3),
            "pid {pid} survived cleanup"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

#[cfg(unix)]
fn output_pid(result: &omgs::supervise::Supervised) -> i32 {
    result
        .stdout
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("missing pid: {result:?}"))
}

#[cfg(unix)]
#[test]
fn output_pid_ignores_shell_diagnostics_on_stderr() {
    let result = run(
        shell("echo 12345; echo '/bin/sh: line 1: 62141 Terminated: 15 sleep 30' >&2"),
        &limits(),
        None,
    );
    assert!(result.success, "{result:?}");
    assert!(result.output.contains("Terminated: 15"));
    assert_eq!(output_pid(&result), 12345);
}

#[cfg(unix)]
#[test]
fn rlimits_are_inherited() {
    let mut limits = limits();
    limits.open_files = Some(64);
    limits.file_size_bytes = Some(1024 * 1024);
    limits.cpu_secs = Some(2);
    let result = run(shell("ulimit -n; ulimit -f; ulimit -t"), &limits, None);
    assert!(result.success, "{result:?}");
    let values: Vec<u64> = result
        .stdout
        .lines()
        .map(|line| line.parse().unwrap())
        .collect();
    #[cfg(target_os = "macos")]
    assert_eq!(values, [64, 1024, 2]);
    #[cfg(not(target_os = "macos"))]
    assert_eq!(values, [64, 2048, 2]);
    assert!(result.enforced.contains(&"rlimit_nofile=64".into()));
    assert!(result.enforced.contains(&"rlimit_fsize=1048576B".into()));
    assert!(result.enforced.contains(&"rlimit_cpu=2s".into()));
}

#[cfg(unix)]
#[test]
fn invalid_rlimit_fails_without_panicking() {
    let mut limits = limits();
    limits.open_files = Some(u64::MAX);
    let result = run(shell("exit 0"), &limits, None);
    assert!(!result.success);
    assert!(result.output.contains("not a finite rlimit"));
}

// These descendants sleep for 30 seconds. Allow for process startup and
// scheduling under load, but require cleanup within a third of their lifetime.
#[cfg(unix)]
const EARLY_RETURN_MS: u64 = 10_000;

#[cfg(unix)]
fn background_limits() -> Limits {
    Limits {
        wall_ms: 15_000,
        ..limits()
    }
}

#[cfg(unix)]
#[test]
fn timeout_kills_background_tree() {
    let mut limits = limits();
    limits.wall_ms = 500;
    let result = run(shell("sleep 30 & echo $!; wait"), &limits, None);
    assert!(result.timed_out, "{result:?}");
    assert_eq!(result.exit_code, None);
    assert!(!result.success);
    assert!(result.capture_complete, "{result:?}");
    assert!(result.duration_ms < EARLY_RETURN_MS, "{result:?}");
    assert_gone(output_pid(&result));
}

#[cfg(unix)]
#[test]
fn normal_exit_kills_background_tree_before_reaping_leader() {
    let result = run(
        shell("sleep 30 & echo $!; exit 0"),
        &background_limits(),
        None,
    );
    assert!(result.success, "{result:?}");
    assert_eq!(result.exit_code, Some(0));
    assert!(result.duration_ms < EARLY_RETURN_MS, "{result:?}");
    assert_gone(output_pid(&result));
}

#[cfg(unix)]
#[test]
fn output_is_capped_and_all_bytes_are_counted() {
    let mut limits = limits();
    limits.output_cap_bytes = 37;
    let result = run(
        shell("head -c 131072 /dev/zero; head -c 131072 /dev/zero >&2"),
        &limits,
        None,
    );
    assert!(result.success, "{result:?}");
    assert_eq!(result.output.len(), 37);
    assert_eq!(result.output_bytes_total, 262144);
}

#[cfg(unix)]
#[test]
fn zero_cap_still_drains_and_counts() {
    let mut limits = limits();
    limits.output_cap_bytes = 0;
    let result = run(shell("printf output; printf error >&2"), &limits, None);
    assert!(result.success, "{result:?}");
    assert!(result.output.is_empty());
    assert_eq!(result.output_bytes_total, 11);
}

#[cfg(unix)]
#[test]
fn stdout_precedes_stderr() {
    let result = run(shell("printf error >&2; printf output"), &limits(), None);
    assert!(result.success, "{result:?}");
    assert_eq!(result.output, "outputerror");
}

#[cfg(unix)]
#[test]
fn nonzero_exit_is_preserved() {
    let result = run(shell("exit 7"), &limits(), None);
    assert_eq!(result.exit_code, Some(7));
    assert!(!result.success);
    assert!(!result.timed_out);
}

#[cfg(target_os = "macos")]
#[test]
fn sweep_kills_detached_sandbox_process_and_spares_unrelated_process() {
    use omgs::supervise::MacOwnership;
    use std::process::Child;

    struct Unrelated(Child);
    impl Drop for Unrelated {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let interpreter = ["/opt/homebrew/bin/python3", "/usr/bin/python3"]
        .into_iter()
        .find(|path| {
            Command::new(path)
                .arg("-c")
                .arg("import os")
                .status()
                .is_ok_and(|s| s.success())
        });
    let perl = "/usr/bin/perl";
    if interpreter.is_none() && !std::path::Path::new(perl).is_file() {
        eprintln!("skipping survivor sweep: neither python3 nor perl is available");
        return;
    }
    let path = std::env::temp_dir().join(format!("omgs-supervise-{}", common::suffix()));
    std::fs::create_dir_all(&path).unwrap();
    let path = path.canonicalize().unwrap();
    let denied = path.join("denied");
    std::fs::write(&denied, b"denied").unwrap();
    let denied = denied
        .to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    let profile = format!("(version 1)(allow default)(deny file-read-data (literal \"{denied}\"))");
    let mut unrelated = Unrelated(Command::new("/bin/sleep").arg("30").spawn().unwrap());
    let python = "import os,time\nr,w=os.pipe()\npid=os.fork()\nif pid==0:\n os.close(r)\n os.setsid()\n os.write(w,b'x')\n os.close(w)\n time.sleep(30)\n os._exit(0)\nos.close(w)\nos.read(r,1)\nprint(pid,flush=True)\nos._exit(0)\n";
    let perl_script = "$|=1; pipe(R,W) or die; my $pid=fork(); defined($pid) or die; if($pid==0){close R; defined(POSIX::setsid()) or die; print W 'x'; close W; sleep 30; POSIX::_exit(0);} close W; read(R,my $x,1); print \"$pid\\n\"; POSIX::_exit(0);";
    let mut cmd = Command::new("/usr/bin/sandbox-exec");
    cmd.env_clear()
        .current_dir(&path)
        .env("PATH", "/usr/bin:/bin")
        .args(["-p", &profile]);
    if let Some(interpreter) = interpreter {
        cmd.args([interpreter, "-c", python]);
    } else {
        cmd.args([perl, "-MPOSIX", "-e", perl_script]);
    }
    let result = run(cmd, &limits(), Some(&MacOwnership::default()));
    assert!(!result.success, "{result:?}");
    assert!(result.capture_complete, "{result:?}");
    assert_eq!(result.exit_code, Some(0), "{result:?}");
    let escaped = output_pid(&result);
    assert!(
        result.survivors.iter().any(|s| s.pid == escaped),
        "{result:?}"
    );
    assert!(result
        .enforced
        .contains(&"launchd_resource_coalition".into()));
    assert!(result.notes.is_empty(), "{result:?}");
    assert_gone(escaped);
    assert!(unrelated.0.try_wait().unwrap().is_none());
    assert_eq!(unsafe { libc::kill(unrelated.0.id() as i32, 0) }, 0);
    let mut clean = Command::new("/usr/bin/sandbox-exec");
    clean
        .current_dir(&path)
        .env_clear()
        .args(["-p", &profile, "/bin/sh", "-c", "exit 0"]);
    let clean = run(clean, &limits(), Some(&MacOwnership::default()));
    assert!(clean.success, "{clean:?}");
    assert!(clean.survivors.is_empty());
    std::fs::remove_dir_all(path).unwrap();
}

#[cfg(target_os = "macos")]
#[test]
fn inherited_pipe_from_detached_process_has_a_bounded_drain() {
    if !std::path::Path::new("/usr/bin/perl").is_file() {
        eprintln!("skipping bounded drain test: perl is unavailable");
        return;
    }
    let mut detached = Command::new("/usr/bin/perl");
    detached.env_clear().args([
        "-MPOSIX",
        "-e",
        "$|=1; pipe(R,W) or die; my $pid=fork(); defined($pid) or die; if($pid==0){close R; defined(POSIX::setsid()) or die; print W 'x'; close W; sleep 30; POSIX::_exit(0);} close W; read(R,my $x,1); print \"$pid\\n\"; POSIX::_exit(0);",
    ]);
    let result = run(detached, &background_limits(), None);
    let pid = output_pid(&result);
    let killed = unsafe { libc::kill(pid, libc::SIGKILL) };
    assert!(result.duration_ms < EARLY_RETURN_MS, "{result:?}");
    assert_eq!(killed, 0);
    assert_gone(pid);
    assert!(!result.capture_complete, "{result:?}");
    assert!(!result.success);
    assert!(!result.timed_out);
}

#[cfg(target_os = "linux")]
#[test]
fn cgroup_limits_are_applied_or_explained_without_environment_leaks() {
    let mut limits = limits();
    limits.memory_bytes = Some(128 * 1024 * 1024);
    limits.tasks = Some(32);
    let result = run(
        shell("printf '%s:%s' \"${DBUS_SESSION_BUS_ADDRESS-unset}\" \"${XDG_RUNTIME_DIR-unset}\""),
        &limits,
        None,
    );
    assert!(result.success, "{result:?}");
    assert_eq!(result.output, "unset:unset");
    for control in ["cgroup_memory_max=134217728", "cgroup_tasks_max=32"] {
        if !result.enforced.iter().any(|item| item == control) {
            assert!(
                result.notes.iter().any(|note| note.contains("not applied")),
                "{result:?}"
            );
        }
    }
}

#[test]
fn executor_text_errors_and_outer_exit_codes_cannot_substitute_for_markers() {
    use omgs::supervise::run_marked;
    let scripts = if cfg!(windows) {
        [
            "echo Request error: invalid configuration & exit /b 1",
            "exit /b 0",
        ]
    } else {
        [
            "echo 'Request error: invalid configuration' >&2; exit 1",
            "exit 0",
        ]
    };
    for script in scripts {
        #[cfg(unix)]
        let cmd = shell(script);
        #[cfg(windows)]
        let cmd = {
            let mut cmd = Command::new(omgs::platform::which("cmd").unwrap());
            cmd.args(["/d", "/c", script]);
            cmd
        };
        let result = run_marked(cmd, &limits(), None, "nonce");
        assert!(!result.command_started && !result.command_finished);
        assert_eq!(result.exit_code, None);
        assert!(!result.success);
        assert!(
            result.capture_complete && result.cleanup_complete,
            "{result:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn timeout_words_and_signal_death_are_not_timeouts() {
    let nonce = "nonce";
    let cmd = shell("printf 'OMGS_START_nonce\nscript timed out after 1ms\nOMGS_END_nonce:0\n'");
    let result = omgs::supervise::run_marked(cmd, &limits(), None, nonce);
    assert!(result.success && !result.timed_out, "{result:?}");
    let result = omgs::supervise::run_marked(
        shell("printf 'OMGS_START_nonce\n'; kill -KILL $$"),
        &limits(),
        None,
        nonce,
    );
    assert!(
        result.killed && !result.timed_out && !result.executor_error,
        "{result:?}"
    );
    assert!(!result.success && !result.command_finished);
    let result =
        omgs::supervise::run_marked(Command::new("/omgs/no-executor"), &limits(), None, nonce);
    assert!(
        result.executor_error && !result.timed_out && !result.killed,
        "{result:?}"
    );
}

#[cfg(windows)]
#[test]
fn windows_wall_clock_kills_executor_and_discloses_owner_job() {
    let mut cmd = Command::new("cmd.exe");
    cmd.args(["/d", "/q", "/c", "for /l %i in (1,0,2) do @rem"]);
    let mut limits = limits();
    limits.wall_ms = 150;
    let start = std::time::Instant::now();
    let result = run(cmd, &limits, None);
    assert!(
        result.timed_out && !result.success && result.cleanup_complete,
        "{result:?}"
    );
    assert!(
        result
            .enforced
            .iter()
            .any(|control| control == "Windows owner kill-on-close job"),
        "{result:?}"
    );
    assert!(start.elapsed() < std::time::Duration::from_secs(8));
    assert!(omgs::sandbox::declared_limits("windows")
        .iter()
        .any(|limit| limit.contains("Ctrl+Break")));
    assert!(
        omgs::sandbox::declared_controls("windows", omgs::sandbox::Tier::Test)
            .1
            .iter()
            .any(|gap| gap
                .contains("an owned kill-on-close job terminates descendants if OMGS dies"))
    );
}

// Deliberately reproduce the Darwin pipe()/fcntl() window: the writer has no
// CLOEXEC bit when the executor forks. A long unrelated child must not keep it.
#[cfg(target_os = "macos")]
#[test]
fn executor_does_not_inherit_another_spawns_pipe() {
    // Other tests deliberately spawn children without the supervisor. Isolate
    // the intentionally inheritable descriptor so it cannot leak into them.
    if std::env::var_os("OMGS_INHERITANCE_CHILD").is_none() {
        let out = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "executor_does_not_inherit_another_spawns_pipe",
                "--nocapture",
            ])
            .env("OMGS_INHERITANCE_CHILD", "1")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        return;
    }
    use std::io::Read;
    use std::os::fd::{FromRawFd, OwnedFd};
    let mut fds = [0; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let mut read = unsafe { std::fs::File::from_raw_fd(fds[0]) };
    let write = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    let flags = unsafe { libc::fcntl(fds[0], libc::F_GETFL) };
    assert_eq!(
        unsafe { libc::fcntl(fds[0], libc::F_SETFL, flags | libc::O_NONBLOCK) },
        0
    );
    let path = omgs::platform::temp_root().unwrap().join(format!(
        "omgs-inheritance-{}",
        omgs::platform::random_nonce().unwrap()
    ));
    omgs::platform::private_dir(&path).unwrap();
    let ready = path.join("ready");
    let release = path.join("release");
    struct Release<'a>(&'a std::path::Path);
    impl Drop for Release<'_> {
        fn drop(&mut self) {
            let _ = std::fs::write(self.0, b"release");
        }
    }
    std::thread::scope(|scope| {
        let release_on_exit = Release(&release);
        let child = scope.spawn(|| {
            let mut command = shell(
                "printf ready > \"$OMGS_TEST_READY\"; \
                 while [ ! -f \"$OMGS_TEST_RELEASE\" ]; do sleep 0.02; done",
            );
            command
                .env("OMGS_TEST_READY", &ready)
                .env("OMGS_TEST_RELEASE", &release);
            run(command, &limits(), None)
        });
        // CLOEXEC takes effect at exec, not at fork. The other thread may
        // still be preparing its child when our short command finishes.
        // Require an executed shell, held alive until after the EOF assertion.
        let start = std::time::Instant::now();
        while !ready.exists() {
            assert!(start.elapsed() < std::time::Duration::from_millis(limits().wall_ms));
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        // Wait for a second child to inspect its own inherited writer. This
        // also checks the descriptor directly, independent of EOF scheduling.
        let result = run(
            shell(&format!("test ! -e /dev/fd/{}", fds[1])),
            &limits(),
            None,
        );
        drop(write);
        assert!(result.success, "{result:?}");
        assert_eq!(read.read(&mut [0u8; 1]).unwrap(), 0);
        drop(release_on_exit);
        assert!(child.join().unwrap().success);
    });
    std::fs::remove_dir_all(path).unwrap();
}

#[cfg(unix)]
#[test]
fn concurrent_short_marked_runs_complete_capture() {
    std::thread::scope(|scope| {
        // Unmarked calls can spawn concurrently with marked calls even though
        // the process-wide signal guard serializes marked supervisors.
        let busy: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    for _ in 0..12 {
                        let result =
                            run(shell("sleep 0.02; printf background >&2"), &limits(), None);
                        assert!(result.success && result.capture_complete, "{result:?}");
                    }
                })
            })
            .collect();
        let marked: Vec<_> = (0..8).map(|_| scope.spawn(|| {
            for _ in 0..12 {
                let result = omgs::supervise::run_marked(
                    shell("printf 'OMGS_START_stress\\nOMGS_END_stress:1\\n'; echo diagnostic >&2; exit 1"),
                    &limits(), None, "stress");
                assert!(result.capture_complete && result.cleanup_complete, "{result:?}");
                assert!(result.command_started && result.command_finished, "{result:?}");
                assert_eq!(result.exit_code, Some(1));
            }
        })).collect();
        for thread in busy.into_iter().chain(marked) {
            thread.join().unwrap();
        }
    });
}

// These children do not pass through prepare_unix or its sealing loop.
#[cfg(target_os = "macos")]
#[test]
fn unsupervised_spawns_do_not_delay_capture() {
    if std::env::var_os("OMGS_CAPTURE_STRESS_CHILD").is_none() {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "unsupervised_spawns_do_not_delay_capture",
                "--nocapture",
            ])
            .env("OMGS_CAPTURE_STRESS_CHILD", "1");
        let mut watchdog = limits();
        watchdog.wall_ms = 60_000;
        let result = run(command, &watchdog, None);
        assert!(result.success && result.capture_complete, "{result:?}");
        return;
    }
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Stdio};
    use std::sync::{mpsc, Arc, Barrier, Mutex};
    use std::time::Duration;

    // stdin is the explicit release handshake. Drop also releases children
    // during unwinding, so failed capture assertions cannot leave them behind.
    struct Held(Child);
    impl Drop for Held {
        fn drop(&mut self) {
            if let Some(mut input) = self.0.stdin.take() {
                let _ = input.write_all(b"release\n");
            }
            let _ = self.0.wait();
        }
    }
    // Complete capture-root confstr/libnotify initialization before unmanaged
    // forks race with capture creation. Darwin's child-side atfork handler can
    // abort on an in-progress libSystem once gate inherited from another thread.
    // The measured phase still races all 128 unmanaged forks with fresh captures.
    eprintln!("capture stress: initializing capture");
    let warmup = run(shell("printf warmup"), &limits(), None);
    assert!(warmup.success && warmup.capture_complete, "{warmup:?}");
    eprintln!("capture stress: warmup complete");
    std::thread::scope(|scope| {
        let start = Arc::new(Barrier::new(9));
        // Unmanaged std spawns have their own non-atomic exec-error pipe on
        // Darwin. Serialize those spawns with each other, while still racing
        // them against capture creation. Supervised children seal descriptors.
        let spawning = Arc::new(Mutex::new(()));
        let (tx, rx) = mpsc::channel();
        let workers: Vec<_> = (0..8)
            .map(|_| {
                let start = start.clone();
                let spawning = spawning.clone();
                let tx = tx.clone();
                scope.spawn(move || {
                    start.wait();
                    for _ in 0..16 {
                        let mut command = Command::new("/bin/sh");
                        command
                            .args(["-c", "printf 'ready\n'; read release"])
                            .stdin(Stdio::piped())
                            .stdout(Stdio::piped());
                        // Select std's fork/exec path, without sealing descriptors.
                        // SAFETY: the callback does nothing and is async-signal-safe.
                        unsafe {
                            command.pre_exec(|| Ok(()));
                        }
                        let mut child = {
                            let _lock = spawning.lock().unwrap_or_else(|e| e.into_inner());
                            Held(command.spawn().unwrap())
                        };
                        let mut line = String::new();
                        BufReader::new(child.0.stdout.take().unwrap())
                            .read_line(&mut line)
                            .unwrap();
                        assert_eq!(
                            line,
                            "ready\n",
                            "unmanaged child {} status {:?}",
                            child.0.id(),
                            child.0.try_wait().unwrap()
                        );
                        if tx.send(child).is_err() {
                            return;
                        }
                    }
                })
            })
            .collect();
        drop(tx);
        start.wait();
        eprintln!("capture stress: unmanaged spawn workers started");
        let mut held = vec![rx.recv_timeout(Duration::from_secs(60)).unwrap()];
        eprintln!("capture stress: first unmanaged child ready");
        let mut watchdog = limits();
        watchdog.wall_ms = 60_000;
        for _ in 0..128 {
            let result = run(shell("printf short"), &watchdog, None);
            held.extend(rx.try_iter());
            // Capture must reach EOF before releasing any unrelated child.
            // This checks ownership, independent of how quickly it was scheduled.
            assert!(held.iter_mut().all(|c| c.0.try_wait().unwrap().is_none()));
            assert!(result.success && result.capture_complete, "{result:?}");
        }
        eprintln!("capture stress: all captures reached EOF");
        for worker in workers {
            worker.join().unwrap();
        }
        held.extend(rx.try_iter());
        assert_eq!(held.len(), 128);
        assert!(held.iter_mut().all(|c| c.0.try_wait().unwrap().is_none()));
        eprintln!("capture stress: releasing 128 unmanaged children");
        drop(held);
        eprintln!("capture stress: all unmanaged children reaped");
    });
}

#[cfg(target_os = "macos")]
#[test]
fn launchd_coalition_runtime_is_required_and_certifies_cleanup() {
    let result = run(
        shell("echo coalition-capability-ok"),
        &limits(),
        Some(&omgs::supervise::MacOwnership::default()),
    );
    assert!(
        result.success && result.cleanup_complete && result.capture_complete,
        "launchd domain or coalition interfaces unavailable: {result:?}"
    );
    assert!(result
        .enforced
        .contains(&"launchd_resource_coalition".into()));
    assert!(result
        .enforced
        .contains(&"launchd_tcc_path_admission".into()));
    assert!(result.survivors.is_empty());
}

#[cfg(target_os = "macos")]
#[test]
fn protected_launchd_working_directory_and_environment_are_refused() {
    use omgs::supervise::MacOwnership;
    let protected = "/Users/omgs-tcc-refusal/Documents/input";
    for environment in [false, true] {
        let mut cmd = shell("echo MUST_NOT_EXECUTE");
        if environment {
            cmd.env("TMPDIR", protected);
        } else {
            cmd.current_dir(protected);
        }
        let result = run(cmd, &limits(), Some(&MacOwnership::default()));
        assert!(
            !result.success && !result.command_started && !result.cleanup_complete,
            "{result:?}"
        );
        assert!(result.enforced.is_empty(), "{result:?}");
        assert!(
            result.output.contains(protected) && result.output.contains("TCC consent"),
            "{result:?}"
        );
    }
}

#[cfg(target_os = "macos")]
#[test]
fn launchd_result_transport_preserves_output_at_capture_caps() {
    use omgs::supervise::MacOwnership;
    let dir = omgs::platform::temp_root().unwrap().join(format!(
        "omgs-result-output-{}",
        omgs::platform::random_nonce().unwrap()
    ));
    omgs::platform::create_private_dir_new(&dir).unwrap();
    let payload = dir.join("payload");
    let command = || {
        let mut cmd = Command::new("/bin/cat");
        cmd.arg(&payload).env_clear().current_dir(&dir);
        cmd
    };
    // Supervisor default and proof caps, plus zero/tiny capture.
    for cap in [0usize, 37, 65536, 256 * 1024] {
        let mut limits = limits();
        limits.output_cap_bytes = cap;
        let mut counts = vec![cap.saturating_sub(1), cap, cap + 1];
        counts.sort_unstable();
        counts.dedup();
        for count in counts {
            // ASCII, JSON's worst-case control escaping, and lossy UTF-8.
            for byte in [b'A', 0, 255] {
                std::fs::write(&payload, vec![byte; count]).unwrap();
                let direct = run(command(), &limits, None);
                let owned = run(command(), &limits, Some(&MacOwnership::default()));
                assert!(
                    direct.success && owned.success,
                    "cap={cap}, count={count}, byte={byte}; direct exit={:?}, timeout={}, capture={}, cleanup={}, notes={:?}; launchd exit={:?}, timeout={}, capture={}, cleanup={}, notes={:?}",
                    direct.exit_code, direct.timed_out, direct.capture_complete, direct.cleanup_complete, direct.notes,
                    owned.exit_code, owned.timed_out, owned.capture_complete, owned.cleanup_complete, owned.notes
                );
                assert_eq!(owned.output_bytes_total, count as u64);
                assert_eq!(owned.stdout_bytes, vec![byte; cap.min(count)]);
                let mut expected = serde_json::to_value(&direct).unwrap();
                let mut actual = serde_json::to_value(&owned).unwrap();
                for value in [&mut expected, &mut actual] {
                    let object = value.as_object_mut().unwrap();
                    object.remove("duration_ms");
                    object.remove("enforced");
                }
                assert!(
                    actual == expected,
                    "output or status changed: cap={cap}, count={count}, byte={byte}"
                );
                assert!(owned.cleanup_complete && owned.capture_complete);
                assert!(direct
                    .enforced
                    .iter()
                    .all(|control| owned.enforced.contains(control)));
                assert!(owned
                    .enforced
                    .contains(&"launchd_resource_coalition".into()));
                assert!(owned
                    .enforced
                    .contains(&"launchd_tcc_path_admission".into()));
            }
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}
