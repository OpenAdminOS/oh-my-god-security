#![cfg(unix)]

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
