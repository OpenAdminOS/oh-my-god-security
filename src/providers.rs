//! Explicit provider selection. Discovery never launches a coding CLI.
use crate::{platform, supervise};
use serde_json::{json, Value};
use std::{
    io::{Read, Write},
    net::TcpStream,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
type Result<T> = std::result::Result<T, String>;
const LOCAL: [(&str, u16); 2] = [("ollama", 11434), ("lm-studio", 1234)];
pub(crate) const OUTPUT: usize = 2048;
pub(crate) fn limits(wall_ms: u64) -> supervise::Limits {
    supervise::Limits {
        wall_ms,
        cpu_secs: None,
        file_size_bytes: None,
        open_files: None,
        memory_bytes: None,
        tasks: None,
        output_cap_bytes: 65536,
    }
}
fn remaining(end: Instant) -> Result<Duration> {
    supervise::check_interrupted().map_err(|e| e.to_string())?;
    end.checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or("runtime timeout".into())
}

fn http(port: u16, path: &str, data: Option<Value>, end: Instant) -> Result<Value> {
    let mut socket = TcpStream::connect_timeout(
        &([127, 0, 0, 1], port).into(),
        remaining(end)?.min(Duration::from_millis(300)),
    )
    .map_err(|_| "not listening")?;
    let method = if data.is_some() { "POST" } else { "GET" };
    let body = data.map(|v| v.to_string()).unwrap_or_default();
    let req=format!("{method} {path} HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",body.len());
    let mut bytes = Vec::new();
    let mut pending = req.as_bytes();
    loop {
        let timeout = Some(remaining(end)?.min(Duration::from_millis(150)));
        let mut buf = [0; 8192];
        let writing = !pending.is_empty();
        let result = if writing {
            socket
                .set_write_timeout(timeout)
                .and_then(|_| socket.write(pending))
        } else {
            socket
                .set_read_timeout(timeout)
                .and_then(|_| socket.read(&mut buf))
        };
        match result {
            Ok(0) => break,
            Ok(n) if writing => pending = &pending[n..],
            Ok(n) => {
                bytes.extend_from_slice(&buf[..n]);
                if bytes.len() > 1 << 20 {
                    return Err("oversize response".into());
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue
            }
            Err(_) => return Err("runtime I/O error".into()),
        }
    }
    remaining(end)?;
    let (headers, body) = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|s| s.split_once("\r\n\r\n"))
        .ok_or("invalid HTTP")?;
    let mut lines = headers.split("\r\n");
    let mut status = lines.next().unwrap_or_default().split_whitespace();
    if !matches!(status.next(), Some("HTTP/1.0" | "HTTP/1.1")) || status.next() != Some("200") {
        return Err("HTTP request refused".into());
    }
    let mut length = None;
    for line in lines {
        let (name, v) = line.split_once(':').ok_or("invalid header")?;
        match name.trim().to_ascii_lowercase().as_str() {
            "transfer-encoding" => return Err("unsupported transfer encoding".into()),
            "content-length" => {
                if length.is_some() {
                    return Err("duplicate length".into());
                }
                length = Some(v.trim().parse::<usize>().map_err(|_| "invalid length")?)
            }
            _ => (),
        }
    }
    if length.is_some_and(|n| body.len() != n) {
        return Err("wrong body length".into());
    }
    crate::shape::strict_json(body).map_err(|_| "invalid JSON".into())
}
#[derive(serde::Serialize, Debug)]
struct Model {
    name: String,
    context: Option<usize>,
}
fn cloud(name: &str) -> bool {
    let s = name.trim().to_ascii_lowercase();
    s == "cloud" || s.ends_with(":cloud") || s.ends_with("-cloud") || s.ends_with("-cloud:latest")
}
fn models(id: &str, port: u16, end: Instant) -> Result<Vec<Model>> {
    let ollama = id == "ollama";
    let (response, legacy) = if ollama {
        let v = http(port, "/api/version", None, end)?;
        v["version"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or("invalid version")?;
        (http(port, "/api/tags", None, end)?, false)
    } else {
        match http(port, "/api/v0/models", None, end) {
            Ok(v) if v["data"].is_array() => (v, false),
            Err(e) if e == "not listening" => return Err(e),
            _ => (http(port, "/v1/models", None, end)?, true),
        }
    };
    let mut list = Vec::new();
    let mut names = std::collections::BTreeSet::new();
    for m in response[if ollama { "models" } else { "data" }]
        .as_array()
        .ok_or("invalid model list")?
    {
        let name = m[if ollama { "name" } else { "id" }]
            .as_str()
            .filter(|s| !s.trim().is_empty() && s.len() <= 256 && !s.contains(char::is_control))
            .ok_or("invalid model name")?;
        if !names.insert(name.to_ascii_lowercase()) {
            return Err("duplicate model".into());
        }
        if ollama {
            let bert = |v: &Value| {
                v.as_str()
                    .is_some_and(|s| s.to_ascii_lowercase().contains("bert"))
            };
            if cloud(name)
                || bert(&m["details"]["family"])
                || m["details"]["families"]
                    .as_array()
                    .is_some_and(|families| families.iter().any(bert))
                || ["remote_host", "remote_model"]
                    .iter()
                    .any(|k| m.get(k).is_some_and(|v| v != ""))
                || m.get("model").is_some_and(|v| v != name)
            {
                continue;
            }
        } else if !legacy && (!m["state"].is_string() || !m["type"].is_string()) {
            return Err("invalid runtime model metadata".into());
        } else if (!legacy
            && (m["state"] != "loaded" || !matches!(m["type"].as_str(), Some("llm" | "vlm"))))
            || m["type"] == "embeddings"
            || m["type"] == "embedding"
        {
            continue;
        }
        if name.to_ascii_lowercase().contains("embed") {
            continue;
        }
        let context = m
            .get("loaded_context_length")
            .map(|v| {
                v.as_u64()
                    .and_then(|n| usize::try_from(n).ok())
                    .ok_or("invalid context")
            })
            .transpose()?;
        list.push(Model {
            name: name.into(),
            context,
        });
    }
    list.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(list)
}
fn probe(id: &str, port: u16, end: Instant) -> Result<Vec<Model>> {
    models(id, port, end).map_err(|e| {
        if e == "not listening" {
            e
        } else {
            format!("port answers but is not a usable {id} service ({e})")
        }
    })
}
fn cli(id: &str) -> &'static str {
    if platform::which(id).is_some() {
        return "found";
    }
    #[cfg(windows)]
    if std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).any(|p| {
        p.is_absolute()
            && ["cmd", "bat"]
                .iter()
                .any(|ext| p.join(format!("{id}.{ext}")).is_file())
    }) {
        return "shim found, not runnable";
    }
    "not found"
}
pub fn diagnostics(as_json: bool, doctor: bool) {
    let mut report = json!({});
    let mut lines = vec![];
    for id in ["claude", "codex"] {
        let status = cli(id);
        report[id] = json!(status);
        lines.push(format!("{id}: {status}"));
    }
    for (id, port) in LOCAL {
        match probe(id, port, Instant::now() + Duration::from_millis(750)) {
            Ok(list) => {
                lines.push(format!(
                    "{id}: {} usable ({})",
                    list.len(),
                    list.iter()
                        .take(3)
                        .map(|m| platform::escape_controls(&m.name))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
                report[id] = json!({"models":list});
            }
            Err(e) => {
                lines.push(format!("{id}: {e}"));
                report[id] = json!({"error":e});
            }
        }
    }
    if doctor {
        crate::out::line(&format!("Providers (optional)  {}", lines.join(" | ")));
        return;
    }
    let hw = crate::hardware::detect();
    if as_json {
        report["hardware"] = hw;
        let _ = crate::out::json(&report);
        return;
    }
    for line in lines {
        crate::out::line(&line)
    }
    let memory = |key: &str| {
        hw[key].as_u64().map_or_else(
            || "unknown".into(),
            |bytes| format!("{:.1} GiB", bytes as f64 / 1073741824.0),
        )
    };
    let basis = hw["basis"].as_str().unwrap_or_default();
    let vram = if basis == "unified memory" {
        "shared".into()
    } else {
        memory("largest_vram_bytes")
    };
    crate::out::line(&format!(
        "RAM {}, largest VRAM {vram}. Recommendation based on {basis}: {}",
        memory("ram_bytes"),
        hw["advice"].as_str().unwrap_or_default()
    ));
    for cmd in hw["commands"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        crate::out::line(&format!("Suggested command: {cmd}"))
    }
}

pub(crate) struct Request<'a> {
    pub id: &'a str,
    pub model: Option<&'a str>,
    pub consent: bool,
    pub tokens: usize,
    pub timeout: u64,
    pub out: &'a Path,
}
impl Request<'_> {
    pub fn generate(
        &self,
        prompt: impl FnOnce(usize, &str, Option<&str>) -> Result<String>,
    ) -> Result<String> {
        let _guard = supervise::interruption::Guard::install().map_err(|e| e.to_string())?;
        if matches!(self.id, "claude" | "codex") {
            if !self.consent {
                return Err(
                    "hosted service sends content externally and requires --allow-external".into(),
                );
            }
            let binary = platform::which(self.id).ok_or("external coding CLI unavailable")?;
            return self.external(binary, &prompt(self.tokens, self.id, self.model)?);
        }
        self.local(prompt, &LOCAL)
    }
    fn local(
        &self,
        prompt: impl FnOnce(usize, &str, Option<&str>) -> Result<String>,
        runtime: &[(&str, u16)],
    ) -> Result<String> {
        let end = Instant::now() + Duration::from_millis(self.timeout);
        let mut errors = vec![];
        for &(id, port) in runtime {
            if self.id != "local" && id != self.id {
                continue;
            }
            let list = match probe(id, port, end.min(Instant::now() + Duration::from_secs(2))) {
                Ok(l) => l,
                Err(e) => {
                    errors.push(format!("{id}: {e}"));
                    continue;
                }
            };
            let Some(m) = list
                .into_iter()
                .find(|m| self.model.is_none_or(|n| n == m.name))
            else {
                errors.push(format!(
                    "{id}: no matching local model (cloud models refused)"
                ));
                continue;
            };
            let n = self.tokens.min(m.context.unwrap_or(self.tokens));
            let messages = json!([{"role":"user","content":prompt(n,id,Some(&m.name))?}]);
            let mut payload = json!({"model":m.name,"messages":messages,"stream":false});
            let (path, selector) = if id == "ollama" {
                payload["think"] = json!(false);
                payload["format"] = json!("json");
                payload["options"] = json!({"num_ctx":n,"num_predict":OUTPUT});
                ("/api/chat", "/message/content")
            } else {
                payload["max_tokens"] = json!(OUTPUT);
                ("/v1/chat/completions", "/choices/0/message/content")
            };
            let chat_error = |e: &str| format!("{id} model {}: {e}", m.name);
            let response = http(port, path, Some(payload), end).map_err(|e| chat_error(&e))?;
            let content = response
                .pointer(selector)
                .and_then(Value::as_str)
                .ok_or_else(|| chat_error("invalid chat response"))?;
            if content.trim().is_empty() {
                return Err(chat_error("empty message content"));
            }
            return Ok(content.to_owned());
        }
        Err(errors.join(", "))
    }
    fn external(&self, binary: PathBuf, prompt: &str) -> Result<String> {
        let root = self.out.join(platform::random_nonce().map_err(err)?);
        platform::create_private_dir_new(&root).map_err(err)?;
        let dir = Private(root);
        let work = dir.0.join("work");
        platform::create_private_dir_new(&work).map_err(err)?;
        let input = dir.0.join("prompt");
        platform::write_private_new(&input, prompt.as_bytes()).map_err(err)?;
        let stdin = std::fs::File::open(&input).map_err(err)?;
        // On Unix the inherited descriptor alone keeps the prompt alive.
        #[cfg(unix)]
        std::fs::remove_file(&input).map_err(err)?;
        let mut cmd = std::process::Command::new(binary);
        cmd.current_dir(&work).env_clear();
        for key in [
            "PATH",
            "HOME",
            "USERPROFILE",
            "USER",
            "LOGNAME",
            "TMP",
            "TEMP",
            "TMPDIR",
            "LANG",
            "LC_ALL",
            "LC_CTYPE",
            "APPDATA",
            "LOCALAPPDATA",
            "SystemRoot",
            "CLAUDE_CONFIG_DIR",
            "CODEX_HOME",
            "XDG_CACHE_HOME",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_STATE_HOME",
            "XDG_RUNTIME_DIR",
        ] {
            if let Some(value) = std::env::var_os(key) {
                cmd.env(key, value);
            }
        }
        let codex = self.id == "codex";
        if codex {
            cmd.args([
                "exec",
                "--ephemeral",
                "--ignore-user-config",
                "--ignore-rules",
                "--skip-git-repo-check",
                "--sandbox",
                "read-only",
                "--color",
                "never",
                "-c",
                "web_search=\"disabled\"",
            ]);
            for feature in [
                "shell_tool",
                "unified_exec",
                "apps",
                "image_generation",
                "view_image",
                "multi_agent",
                "code_mode",
            ] {
                cmd.args(["--disable", feature]);
            }
            cmd.args(["-o", "message"]);
        } else {
            cmd.args([
                "-p",
                "--output-format",
                "json",
                "--tools",
                "",
                "--strict-mcp-config",
                "--safe-mode",
                "--no-session-persistence",
            ]);
        }
        if let Some(name) = self.model {
            cmd.arg(format!("--model={name}"));
        }
        if codex {
            cmd.arg("-");
        }
        let r = supervise::run_with_stdin(cmd, &limits(self.timeout), stdin);
        if r.timed_out {
            return Err("external CLI timed out".into());
        }
        if r.interrupted {
            return Err("external CLI interrupted".into());
        }
        // Capture completeness means both pipes drained cleanly. The supervisor
        // retains a bounded prefix even when the CLI echoes a much larger prompt.
        if r.output_bytes_total > 65536 && (!codex || !r.success) {
            return Err("external CLI exceeded output limit".into());
        }
        if !r.success || !r.cleanup_complete || !r.capture_complete {
            let diagnostic = r.output.replace(prompt, "[prompt omitted]");
            let safe = platform::escape_controls(&crate::proof::redact(&diagnostic));
            let start = safe.char_indices().rev().nth(499).map_or(0, |(i, _)| i);
            return Err(format!("external CLI failed: {}", &safe[start..]));
        }
        if codex {
            return String::from_utf8(
                platform::read_bounded_in(&work, Path::new("message"), 65536).map_err(err)?,
            )
            .map_err(|_| "invalid message".into());
        }
        let v = crate::shape::strict_json(&r.stdout).map_err(|_| "invalid external response")?;
        if v["is_error"] == true {
            return Err("external generation failed".into());
        }
        v["result"]
            .as_str()
            .map(String::from)
            .ok_or("invalid external result".into())
    }
}
fn err(e: std::io::Error) -> String {
    e.to_string()
}
struct Private(PathBuf);
impl Drop for Private {
    fn drop(&mut self) {
        for attempt in 0..=3 {
            let _ = std::fs::remove_file(self.0.join("prompt"));
            match std::fs::remove_dir_all(&self.0) {
                Ok(()) => return,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
                Err(e) if attempt == 3 => crate::out::err(&format!(
                    "warning: could not remove private provider directory {}: {e}",
                    self.0.display()
                )),
                Err(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    fn serve(replies: Vec<String>, drip: bool) -> (u16, std::thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        (
            port,
            std::thread::spawn(move || {
                let mut requests = vec![];
                for reply in replies {
                    let (mut socket, _) = listener.accept().unwrap();
                    socket
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let mut request = vec![];
                    let mut b = [0];
                    while socket.read_exact(&mut b).is_ok() {
                        request.push(b[0]);
                        if request.ends_with(b"\r\n\r\n") {
                            let header = String::from_utf8_lossy(&request);
                            let n = header
                                .lines()
                                .find_map(|s| s.strip_prefix("Content-Length: "))
                                .unwrap()
                                .parse()
                                .unwrap();
                            let mut body = vec![0; n];
                            socket.read_exact(&mut body).unwrap();
                            request.extend(body);
                            break;
                        }
                    }
                    requests.push(String::from_utf8(request).unwrap());
                    if drip {
                        for b in reply.bytes() {
                            if socket.write_all(&[b]).is_err() {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(15));
                        }
                    } else {
                        let _ = socket.write_all(reply.as_bytes());
                    }
                }
                requests
            }),
        )
    }
    fn ok(body: Value) -> String {
        format!("HTTP/1.0 200 OK\r\n\r\n{body}")
    }
    #[test]
    fn http_bounds() {
        for reply in [
            "HTTP/1.0 302 Found\r\n\r\n{}".into(),
            "HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\n{}".into(),
            "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{}".into(),
            "HTTP/1.0 200 OK\r\n\r\ngarbage".into(),
            ok(json!("x".repeat(1 << 20))),
        ] {
            let (port, server) = serve(vec![reply], false);
            assert!(http(port, "/", None, Instant::now() + Duration::from_secs(2)).is_err());
            server.join().unwrap();
        }
        let (port, server) = serve(vec![ok(json!({"long":"x".repeat(200)}))], true);
        let start = Instant::now();
        assert!(http(port, "/", None, start + Duration::from_millis(110)).is_err());
        assert!(start.elapsed() < Duration::from_secs(2));
        server.join().unwrap();
    }
    #[test]
    fn legacy_list() {
        let (port, server) = serve(
            vec![
                "HTTP/1.0 404 Missing\r\n\r\n".into(),
                ok(json!({"data":[{"id":"text-embedding"},{"id":"chat"}]})),
            ],
            false,
        );
        let list = probe("lm-studio", port, Instant::now() + Duration::from_secs(2)).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "chat");
        assert!(server.join().unwrap()[1].starts_with("GET /v1/models"));
    }
    #[test]
    fn local_selection() {
        let version = ok(json!({"version":"1"}));
        let tags = ok(json!({"models":[
            {"name":"a:cloud"},{"name":"b-cloud"},{"name":"cloud"},
            {"name":"c","remote_model":"hosted"},{"name":"d","remote_host":"remote"},
            {"name":"nomic-EMBED-text:latest"},{"name":"bge-m3","details":{"family":"BERT"}},
            {"name":"all-minilm","details":{"families":[null,"other","nomic-bert"]}},
            {"name":"z","details":42}
        ]}));
        let req = Request {
            id: "local",
            model: None,
            consent: false,
            tokens: 8192,
            timeout: 3000,
            out: Path::new("."),
        };
        let (port, server) = serve(
            vec![
                version.clone(),
                tags.clone(),
                ok(json!({"message":{"content":"yes"}})),
            ],
            false,
        );
        assert_eq!(
            req.local(
                |_, id, model| {
                    assert_eq!((id, model), ("ollama", Some("z")));
                    Ok("hello".into())
                },
                &[("ollama", port)]
            )
            .unwrap(),
            "yes"
        );
        let requests = server.join().unwrap();
        assert!(requests[2].starts_with("POST /api/chat HTTP/1.0"));
        assert!(
            requests[2].contains("\"num_ctx\":8192") && requests[2].contains("\"model\":\"z\"")
        );
        assert!(
            requests[2].contains("\"think\":false") && requests[2].contains("\"format\":\"json\"")
        );
        for (reply, reason) in [
            (ok(json!({"message":{"content":""}})), "empty message"),
            (ok(json!({})), "invalid chat response"),
            ("HTTP/1.0 500 Error\r\n\r\n".into(), "HTTP request refused"),
        ] {
            let (port, server) = serve(vec![version.clone(), tags.clone(), reply], false);
            let error = req
                .local(|_, _, _| Ok("hello".into()), &[("ollama", port)])
                .unwrap_err();
            assert!(
                error.contains("model z:") && error.contains(reason),
                "{error}"
            );
            server.join().unwrap();
        }
        let (port, server) = serve(vec![version, tags], false);
        assert!(Request {
            model: Some("d"),
            ..req
        }
        .local(|_, _, _| panic!(), &[("ollama", port)])
        .is_err());
        server.join().unwrap();
        let (port, server) = serve(
            vec![
                ok(
                    json!({"data":[{"id":"a","type":"embedding","state":"loaded"},{"id":"b","state":"loaded","type":"llm","loaded_context_length":4096}]}),
                ),
                ok(json!({"choices":[{"message":{"content":"ok"}}]})),
            ],
            false,
        );
        assert_eq!(
            req.local(
                |n, _, _| {
                    assert_eq!(n, 4096);
                    Ok("hello".into())
                },
                &[("lm-studio", port)]
            )
            .unwrap(),
            "ok"
        );
        assert!(server.join().unwrap()[1].starts_with("POST /v1/chat/completions"));
    }
}
