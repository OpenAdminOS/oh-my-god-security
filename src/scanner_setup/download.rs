use super::*;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const ASSETS: &str = "https://release-assets.githubusercontent.com/";
// One minute for connection setup plus transfer at 1 Mbit/s, across both hops.
fn limit(bytes: u64) -> Duration {
    Duration::from_secs((60 + bytes.div_ceil(125_000)).min(3600))
}

fn command(exe: &Path) -> Command {
    let mut cmd = Command::new(exe);
    cmd.env_clear();
    #[cfg(windows)]
    {
        // curl() resolves System32 through GetSystemDirectoryW, never PATH.
        let root = exe.parent().unwrap().parent().unwrap();
        cmd.env("SystemRoot", root).env("WINDIR", root);
    }
    cmd.args(["-q", "--silent", "--globoff", "--noproxy", "*"]);
    cmd
}

fn redirect(from: &str, to: &str) -> io::Result<()> {
    if !from.starts_with("https://github.com/")
        || !to.starts_with(ASSETS)
        || to.bytes().any(|b| b.is_ascii_control() || b == b'\\')
    {
        return Err(invalid("unexpected download redirect"));
    }
    Ok(())
}

pub(super) fn curl() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetSystemDirectoryW(buf: *mut u16, size: u32) -> u32;
        }
        let mut buf = [0u16; 512];
        // SAFETY: the buffer holds the advertised number of UTF-16 units.
        let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), 512) } as usize;
        if n == 0 || n >= buf.len() {
            return None;
        }
        let path = PathBuf::from(std::ffi::OsString::from_wide(&buf[..n])).join("curl.exe");
        (path.is_absolute() && path.is_file()).then_some(path)
    }
    #[cfg(unix)]
    {
        ["/usr/bin/curl", "/bin/curl"]
            .into_iter()
            .map(PathBuf::from)
            .find(|path| {
                use std::os::unix::fs::MetadataExt;
                path.metadata().is_ok_and(|m| {
                    m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0 && m.mode() & 0o111 != 0
                })
            })
    }
}

// Read curl's HTTP headers and body through one bounded pipe. Older versions
// only enforce --max-filesize when the server supplies a Content-Length.
fn response(
    mut input: impl BufRead,
    out: &mut fs::File,
    pin: Pin,
    deadline: Instant,
) -> io::Result<Option<String>> {
    let mut headers = Vec::new();
    let mut bounded = input.by_ref().take(64 * 1024);
    let mut informational = 0;
    let (status, lines) = loop {
        headers.clear();
        while !headers.ends_with(b"\r\n\r\n") {
            if bounded.read_until(b'\n', &mut headers)? == 0 {
                return Err(invalid("invalid response headers"));
            }
        }
        let text =
            std::str::from_utf8(&headers).map_err(|_| invalid("invalid response headers"))?;
        let mut lines = text.lines();
        let status = lines
            .next()
            .and_then(|line| line.split_ascii_whitespace().nth(1));
        if !matches!(status, Some(code) if matches!(code.as_bytes(), [b'1', b'0'..=b'9', b'0'..=b'9']))
        {
            break (status, lines);
        }
        informational += 1;
        if informational > 4 {
            return Err(invalid("too many informational responses"));
        }
    };
    if matches!(status, Some("301" | "302" | "303" | "307" | "308")) {
        let location = lines
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.eq_ignore_ascii_case("location"))
            .map(|(_, v)| v.trim())
            .ok_or_else(|| invalid("missing redirect"))?;
        return Ok(Some(location.into()));
    }
    if status != Some("200") {
        return Err(invalid("unexpected HTTP status"));
    }
    let n = transfer(input, &mut *out, pin.size, deadline)?;
    if !pin.hash.is_empty() && n != pin.size {
        return Err(invalid("incomplete download"));
    }
    out.sync_all()?;
    Ok(None)
}

pub(super) fn fetch(pin: Pin, file: &Path) -> io::Result<()> {
    let exe = curl().ok_or_else(|| invalid("system curl missing"))?;
    let deadline = Instant::now() + limit(pin.size);
    let mut out = new_file(file)?;
    let mut url = pin.url.to_owned();
    loop {
        crate::supervise::check_interrupted()?;
        // Never use PATH, .curlrc, cookies, inherited credentials or proxies.
        // --location is deliberately absent. Validate the first hop ourselves.
        let mut child = command(&exe)
            .current_dir(file.parent().unwrap())
            .args([
                "--proto",
                "=https",
                "--connect-timeout",
                "15",
                "--max-time",
                &deadline
                    .saturating_duration_since(Instant::now())
                    .as_secs()
                    .max(1)
                    .to_string(),
                "--speed-limit",
                "1024",
                "--speed-time",
                "20",
                "--max-filesize",
                &pin.size.to_string(),
                "--include",
                "--url",
                &url,
            ])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()?;
        let result = response(
            BufReader::new(child.stdout.take().unwrap()),
            &mut out,
            pin,
            deadline,
        );
        if !matches!(result, Ok(None)) {
            let _ = child.kill();
        }
        let status = child.wait();
        crate::supervise::check_interrupted()?;
        let status = status?;
        if status.code() == Some(28) || Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match result? {
            Some(next) => {
                redirect(&url, &next)?;
                url = next;
            }
            None if status.success() => return Ok(()),
            None => return Err(invalid("curl failed")),
        }
    }
}

fn transfer(
    mut input: impl Read,
    mut output: impl Write,
    limit: u64,
    deadline: Instant,
) -> io::Result<u64> {
    let mut buf = [0; 65536];
    let mut count = 0;
    loop {
        let n = input.read(&mut buf)?;
        crate::supervise::check_interrupted()?;
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if n == 0 {
            return Ok(count);
        }
        count += n as u64;
        if count > limit {
            return Err(invalid("download too large"));
        }
        output.write_all(&buf[..n])?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn size_budget() {
        assert_eq!(limit(60_000_000).as_secs(), 540);
        assert!(limit(384 << 20).as_secs() > 3200);
        assert_eq!(limit(u64::MAX).as_secs(), 3600);
    }

    #[test]
    fn system_curl_can_connect_without_inherited_environment() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let end = Instant::now() + Duration::from_secs(10);
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream
                            .set_read_timeout(Some(Duration::from_secs(5)))
                            .unwrap();
                        let mut request = String::new();
                        let mut reader = BufReader::new(&stream);
                        while !request.ends_with("\r\n\r\n") {
                            assert!(
                                request.len() < 4096 && reader.read_line(&mut request).unwrap() > 0
                            );
                        }
                        stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                            .unwrap();
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < end => {
                        std::thread::sleep(Duration::from_millis(10))
                    }
                    Err(e) => panic!("curl did not connect: {e}"),
                }
            }
        });
        let result = command(&curl().expect("system curl"))
            .args(["--max-time", "10", &url])
            .output()
            .unwrap();
        assert!(result.status.success(), "curl exited {}", result.status);
        server.join().unwrap();
        assert_eq!(result.stdout, b"ok");
    }

    #[test]
    fn curl_responses_are_bounded_and_fail_closed() {
        let dir = super::super::tests::scratch();
        let file = dir.0.join("body");
        let mut out = new_file(&file).unwrap();
        let pin = Pin {
            name: "fixture",
            version: "1",
            license: "MIT",
            url: "https://github.com/x",
            size: 3,
            hash: "fixed",
        };
        let deadline = Instant::now() + limit(3);
        let redirect=response(&b"HTTP/2 302\r\nLocation: https://release-assets.githubusercontent.com/x\r\n\r\nignored"[..],&mut out,pin,deadline).unwrap();
        assert_eq!(
            redirect.as_deref(),
            Some("https://release-assets.githubusercontent.com/x")
        );
        for bad in [
            "HTTP/2 404\r\n\r\nabc",
            "HTTP/2 200\r\n\r\nabcd",
            "HTTP/2 200\r\n\r\nab",
            "HTTP/2 302\r\n\r\n",
        ] {
            assert!(response(bad.as_bytes(), &mut out, pin, deadline).is_err());
        }
        let many = "HTTP/2 103\r\n\r\n".repeat(5) + "HTTP/2 200\r\n\r\nabc";
        assert!(response(many.as_bytes(), &mut out, pin, deadline).is_err());
        let mut good = new_file(&dir.0.join("good")).unwrap();
        assert!(response(
            &b"HTTP/2 103\r\n\r\nHTTP/2 100\r\n\r\nHTTP/2 200\r\n\r\nabc"[..],
            &mut good,
            pin,
            deadline
        )
        .unwrap()
        .is_none());
        assert_eq!(fs::read(dir.0.join("good")).unwrap(), b"abc");
    }
    #[test]
    fn only_release_assets() {
        let src = "https://github.com/x";
        redirect(src, &format!("{ASSETS}file")).unwrap();
        for bad in [
            "http://release-assets.githubusercontent.com/x",
            "https://release-assets.githubusercontent.com@host/",
            "https://release-assets.githubusercontent.com.evil/x",
            "/relative",
        ] {
            assert!(redirect(src, bad).is_err());
        }
        assert!(redirect(ASSETS, ASSETS).is_err());
    }
    struct Failed(io::ErrorKind);
    impl Read for Failed {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(self.0.into())
        }
    }
    impl Write for Failed {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(self.0.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn interrupted_and_full_disk() {
        let end = Instant::now() + limit(3);
        let interrupted = io::ErrorKind::Interrupted;
        let full = io::ErrorKind::StorageFull;
        assert_eq!(
            transfer(Failed(interrupted), io::sink(), 10, end)
                .unwrap_err()
                .kind(),
            interrupted
        );
        assert_eq!(
            transfer(&b"abc"[..], Failed(full), 10, end)
                .unwrap_err()
                .kind(),
            full
        );
    }

    #[test]
    fn bounded_stream() {
        let end = Instant::now() + limit(3);
        let mut bytes = Vec::new();
        assert_eq!(transfer(&b"abc"[..], &mut bytes, 3, end).unwrap(), 3);
        assert!(transfer(&b"abcd"[..], io::sink(), 3, end).is_err());
        assert!(transfer(&b"a"[..], io::sink(), 3, Instant::now()).is_err());
        assert!(transfer(&b"a"[..], &mut [][..], 3, end).is_err());
    }
}
