#[cfg(unix)]
#[test]
fn consent_follows_the_controlling_terminal() {
    let status = std::process::Command::new("python3")
        .args([
            "-c",
            r#"
import fcntl, json, os, pathlib, pty, select, subprocess, sys, tempfile, termios

def exercise(root, mode, setup):
    home = root / mode
    home.mkdir(mode=0o700)
    env = dict(os.environ, HOME=str(home), OMGS_HOME=str(home))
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
            os.write(master, b'\n')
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
