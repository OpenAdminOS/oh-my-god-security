#[cfg(unix)]
#[test]
fn consent_follows_the_controlling_terminal() {
    let status = std::process::Command::new("python3")
        .args([
            "-c",
            r#"
import fcntl, json, os, pathlib, pty, select, subprocess, sys, tempfile, termios

def exercise(root, mode, setup):
    home = root.resolve() / mode
    home.mkdir(mode=0o700)
    env = dict(os.environ, HOME=str(home), OMGS_HOME=str(home))
    if setup:
        env["PATH"]=str(home)
        env.pop("OMGS_SEMGREP_CONFIG",None)
        env.pop("OMGS_OSV_DB",None)
    args = [sys.argv[1]] + (['setup'] if setup else ['approve', '--target', str(root)])
    store = home / 'tier2-approvals.json'
    if mode == 'detached':
        result = subprocess.run(args, env=env, input=b'repo\n', capture_output=True,
                                start_new_session=True, timeout=10)
        assert result.returncode and b'interactive terminal' in result.stderr, result
        assert not store.exists()
        return
    master, slave = pty.openpty()
    if setup:
        os.write(master, b'\n')
    def attach():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)
        if mode == 'closed':
            os.close(1)
    with open(home / 'stdout' if mode == 'file' else os.devnull, 'wb') as out:
        child = subprocess.Popen(args, env=env, stdin=slave, stdout=out,
                                 stderr=subprocess.PIPE, preexec_fn=attach)
    os.close(slave)
    try:
        shown = b''
        prompt = (b'Install skill into detected agents? yes/no [yes]:' if setup else
                  b"Type the folder name 'repo' to approve tier 2 for this repository:")
        def expect(question):
            nonlocal shown
            while question + b"\r\n" not in shown:
                assert select.select([master], [], [], 10)[0], shown
                part = os.read(master, 4096)
                assert part, shown
                shown += part
        expect(prompt)
        assert (b'detected' in shown or b'skill target:' in shown) if setup else (
            b'Tier 2 builds and runs ' + os.fsencode(root.resolve()) in shown), shown
        assert not store.exists()
        if setup:
            # A pasted default must not advance any of the three questions.
            assert b'Verify MXC' not in shown and not select.select([master], [], [], .15)[0], shown
            os.write(master, b'no\n\n')
            expect(b'Verify MXC with a live deny test? yes/no [yes]:')
            assert b'Repository for' not in shown and not select.select([master], [], [], .15)[0], shown
            os.write(master, b'no\n\n')
            expect(b'Repository for a new default policy (blank skips) []:')
            assert not select.select([master], [], [], .15)[0] and child.poll() is None, shown
            os.write(master, b'\nyes\n')
            expect(b'Review optional scanner downloads? yes/no [no]:')
            assert not select.select([master], [], [], .15)[0] and child.poll() is None, shown
            os.write(master,b'yes\n')
            expect(b'Download? Type yes, list for file details, or press Enter to skip.')
            assert b'Licence:' in shown and b'Folder:' in shown
            assert not select.select([master], [], [], .1)[0]
            shown = b''
            os.write(master,b'list\nyes\n')
            expect(b'Download? Type yes, list for file details, or press Enter to skip.')
            assert b'github.com' in shown and b'gitleaks_' in shown, shown
            assert not select.select([master], [], [], .1)[0]
            shown=b''
            os.write(master,b'no\nyes\n')
            expect(b'Download? Type yes, list for file details, or press Enter to skip.')
            assert not select.select([master], [], [], .2)[0] and child.poll() is None
            assert not (home / 'scanners').exists()
            # Decline every remaining item, waiting for each fresh question.
            while True:
                # The terminal flush follows the last output write.
                assert not select.select([master], [], [], .1)[0]
                os.write(master,b'\n')
                shown = b''
                while b'press Enter to skip.\r\n' not in shown:
                    assert select.select([master], [], [], 10)[0]
                    try: part = os.read(master,4096)
                    except OSError: part = b''
                    if not part: break
                    shown += part
                if not part: break
            assert not (home / 'scanners').exists()
        else:
            assert not select.select([master], [], [], .1)[0]
            os.write(master, b'repo\n')
        while select.select([master], [], [], 5)[0]:
            try:
                if not os.read(master, 4096):
                    break
            except OSError:
                break
        assert child.wait(timeout=10) == 0, child.stderr.read()
        if not setup:
            assert json.loads(store.read_text())['approvals'][0]['target'] == str(root.resolve())
        if mode == 'file':
            assert prompt not in (home / 'stdout').read_bytes()
    finally:
        os.close(master)
        child.kill()
        child.wait()

with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp) / 'repo'
    root.mkdir()
    exercise(root, 'wizard', True)
    if sys.platform == 'linux':
        for mode in ('file', 'null', 'closed', 'detached'):
            exercise(root, mode, False)
"#,
            env!("CARGO_BIN_EXE_omgs"),
        ])
        .status()
        .unwrap();
    assert!(status.success());
}

#[cfg(windows)]
mod windows {
    use omgs::{approval::Terminal, platform};
    use std::fs::OpenOptions;
    use std::os::windows::io::{AsRawHandle, RawHandle};
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use std::thread;
    use std::time::{Duration, Instant};

    // INPUT_RECORD with the KEY_EVENT_RECORD member of its union.
    #[repr(C)]
    struct Key {
        event_type: u16,
        down: i32,
        repeat: u16,
        virtual_key: u16,
        scan: u16,
        character: u16,
        modifiers: u32,
    }

    #[repr(C)]
    struct Coord {
        x: i16,
        y: i16,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn AllocConsole() -> i32;
        fn WriteConsoleInputW(
            input: RawHandle,
            keys: *const Key,
            len: u32,
            written: *mut u32,
        ) -> i32;
        fn GetNumberOfConsoleInputEvents(input: RawHandle, count: *mut u32) -> i32;
        fn ReadConsoleOutputCharacterW(
            output: RawHandle,
            buf: *mut u16,
            len: u32,
            start: Coord,
            read: *mut u32,
        ) -> i32;
    }

    fn check(ok: i32) {
        assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
    }

    fn enter(input: RawHandle, text: &str) {
        let keys: Vec<_> = text
            .encode_utf16()
            .chain([13])
            .map(|character| Key {
                event_type: 1, // KEY_EVENT
                down: 1,
                repeat: 1,
                virtual_key: if character == 13 { 13 } else { 0xe7 }, // VK_RETURN or VK_PACKET
                scan: 0,
                character,
                modifiers: 0,
            })
            .collect();
        let mut written = 0;
        // SAFETY: keys and the count remain live throughout this call.
        check(unsafe { WriteConsoleInputW(input, keys.as_ptr(), keys.len() as u32, &mut written) });
        assert_eq!(written as usize, keys.len());
    }

    fn exercise_console() {
        // DETACHED_PROCESS ensures we never inject keys into the caller's console.
        assert!(Terminal::open().is_err());
        // SAFETY: allocates a console only for this child, released on exit.
        check(unsafe { AllocConsole() });
        let mut terminal = Terminal::open().unwrap();
        // Independent handles keep the test driver separate from the reader's access rights.
        let input = OpenOptions::new()
            .read(true)
            .write(true)
            .open("CONIN$")
            .unwrap();
        let output = OpenOptions::new().read(true).open("CONOUT$").unwrap();
        enter(input.as_raw_handle(), "stale");
        let answer = thread::spawn(move || terminal.ask(["Preview café", "Approve?"]));
        // Wait for the queued events to disappear instead of racing the flush.
        loop {
            let mut pending = 0;
            // SAFETY: input is open and pending is writable.
            check(unsafe { GetNumberOfConsoleInputEvents(input.as_raw_handle(), &mut pending) });
            if pending == 0 || answer.is_finished() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let mut buf = [0; 4096];
        let mut read = 0;
        // SAFETY: the screen buffer handle is live and buf holds len UTF-16 units.
        check(unsafe {
            ReadConsoleOutputCharacterW(
                output.as_raw_handle(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                Coord { x: 0, y: 0 },
                &mut read,
            )
        });
        let screen = String::from_utf16_lossy(&buf[..read as usize]);
        assert!(
            screen
                .split_once("Preview café")
                .is_some_and(|(_, rest)| rest.contains("Approve?")),
            "{screen:?}"
        );
        enter(input.as_raw_handle(), "français");
        assert_eq!(answer.join().unwrap().unwrap(), "français");
    }

    #[test]
    fn real_console_discards_queued_input_and_reads_unicode() {
        const CHILD: &str = "OMGS_CONSENT_TEST_CHILD";
        const DETACHED_PROCESS: u32 = 8;
        if let Some(marker) = std::env::var_os(CHILD) {
            exercise_console();
            std::fs::File::create_new(marker).unwrap();
            return;
        }
        let dir = platform::temp_root().unwrap().join(format!(
            "omgs-consent-{}",
            platform::random_nonce().unwrap()
        ));
        platform::create_private_dir_new(&dir).unwrap();
        let marker = dir.join("completed");
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", thread::current().name().unwrap(), "--nocapture"])
            .env(CHILD, &marker)
            .creation_flags(DETACHED_PROCESS)
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                child.wait().unwrap();
                let _ = std::fs::remove_dir_all(&dir);
                panic!("console child timed out");
            }
            thread::sleep(Duration::from_millis(20));
        };
        let completed = marker.is_file();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(status.success(), "console child exited with {status}");
        assert!(
            completed,
            "console child exited successfully without completing the test; --exact may have matched no tests"
        );
    }
}

#[test]
fn scanner_plan_is_offline_and_pipes_cannot_consent() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let home = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(omgs::platform::random_nonce().unwrap());
    for flag in [None, Some("--yes"), Some("--dry-run"), Some("--remove")] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_omgs"))
            .args(["setup", "--scanners"])
            .args(flag)
            .env("OMGS_HOME", &home)
            .env_remove("OMGS_SEMGREP_CONFIG")
            .env_remove("OMGS_OSV_DB")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = child.stdin.take().unwrap().write_all(b"yes\nyes\n");
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.success(), flag == Some("--dry-run"));
        if out.status.success() {
            assert!(String::from_utf8_lossy(&out.stdout).contains("Semgrep Rules License"));
        }
        assert!(!home.exists());
    }
}

#[test]
fn scanner_plan_preserves_operator_tools_and_data() {
    use std::{fs, process::Command};
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(omgs::platform::random_nonce().unwrap());
    omgs::platform::create_private_dir_new(&root).unwrap();
    let bin = root.join("scanners");
    omgs::platform::create_private_dir_new(&bin).unwrap();
    let tool = bin.join(format!("gitleaks{}", std::env::consts::EXE_SUFFIX));
    omgs::platform::write_private_new(&tool, b"operator").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o700)).unwrap();
    }
    for remove in [false, true] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_omgs"));
        cmd.args(["setup", "--scanners", "--dry-run"])
            .env("OMGS_HOME", &root)
            .env("OMGS_OSV_DB", &root)
            .env("OMGS_SEMGREP_CONFIG", &root);
        if remove {
            cmd.arg("--remove");
        }
        let result = cmd.output().unwrap();
        assert!(result.status.success());
        let plan = String::from_utf8(result.stdout).unwrap();
        assert!(
            plan.contains("gitleaks | your copy (bundled), ready | skip"),
            "{plan}"
        );
        assert!(plan.contains("rules | your configuration | skip"));
        assert!(plan.contains("Go | your database selected | skip"));
        assert_eq!(fs::read(&tool).unwrap(), b"operator");
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn scanner_plan_ignores_empty_cache_and_flags_changed_managed_program() {
    use std::{fs, process::Command};
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(omgs::platform::random_nonce().unwrap());
    omgs::platform::create_private_dir_new(&root).unwrap();
    omgs::platform::create_private_dir_new(&root.join("osv-db")).unwrap();
    let dir = root.join("scanners/managed/gitleaks");
    omgs::platform::create_private_tree(&dir).unwrap();
    let tool = dir.join(format!("gitleaks{}", std::env::consts::EXE_SUFFIX));
    omgs::platform::write_private_new(&tool, b"changed").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o700)).unwrap();
    }
    omgs::platform::write_private_new(
        &dir.join(".receipt"),
        br#"{"name":"gitleaks","version":"v1","installed":1,"digest":"different"}"#,
    )
    .unwrap();
    for args in [vec!["doctor"], vec!["setup", "--scanners", "--dry-run"]] {
        let out = Command::new(env!("CARGO_BIN_EXE_omgs"))
            .args(&args)
            .env("OMGS_HOME", &root)
            .env_remove("OMGS_OSV_DB")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains(&format!("delete {} by hand", dir.display())),
            "{text}"
        );
        if args[0] == "setup" {
            assert!(
                text.contains("npm | missing | daily OSV database"),
                "{text}"
            );
        }
        assert_eq!(fs::read(&tool).unwrap(), b"changed");
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn doctor_and_setup_distinguish_operator_errors_from_managed_damage() {
    use omgs::{platform, sha256};
    use std::{fs, process::Command};
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(platform::random_nonce().unwrap());
    let scanners = root.join("scanners");
    let managed = scanners.join("managed/gitleaks");
    let rules = scanners.join("managed/rules");
    platform::create_private_tree(&managed).unwrap();
    platform::create_private_tree(&rules.join("security")).unwrap();
    let filename = format!("gitleaks{}", std::env::consts::EXE_SUFFIX);
    let operator = scanners.join(&filename);
    platform::create_private_dir_new(&operator).unwrap();
    platform::write_private_new(&managed.join(&filename), b"healthy").unwrap();
    let digest =
        sha256::digest(&serde_json::to_vec(&[(&filename, sha256::digest(b"healthy"))]).unwrap());
    for (dir, name, hash) in [
        (&managed, "gitleaks", digest.as_str()),
        (&rules, "rules", "wrong"),
    ] {
        let record = serde_json::json!({"name":name,"version":"1","installed":1,"digest":hash});
        platform::write_private_new(&dir.join(".receipt"), &serde_json::to_vec(&record).unwrap())
            .unwrap();
    }
    for args in [vec!["doctor"], vec!["setup", "--scanners", "--dry-run"]] {
        let check = || {
            let out = Command::new(env!("CARGO_BIN_EXE_omgs"))
                .args(&args)
                .env("OMGS_HOME", &root)
                .env_remove("OMGS_SEMGREP_CONFIG")
                .output()
                .unwrap();
            String::from_utf8(out.stdout).unwrap()
        };
        let text = check();
        assert!(
            text.contains(&format!("invalid bundled scanner {}", operator.display())),
            "{text}"
        );
        assert!(
            !text.contains(&format!("delete {}", managed.display())),
            "{text}"
        );
        assert!(
            text.contains(&format!("delete {} by hand", rules.display())),
            "{text}"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&scanners, fs::Permissions::from_mode(0o755)).unwrap();
            let text = check();
            fs::set_permissions(&scanners, fs::Permissions::from_mode(0o700)).unwrap();
            assert!(
                text.contains(&format!("check private folder {}", scanners.display())),
                "{text}"
            );
            assert!(!text.contains("delete "), "{text}");
        }
    }
    fs::remove_dir_all(root).unwrap();
}
