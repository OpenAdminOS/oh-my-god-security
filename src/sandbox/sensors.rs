//! Installed scanners parse hostile source, so they use the proof executor too.
use super::*;
use std::collections::BTreeSet;

#[derive(Clone)]
pub struct SensorRequest<'a> {
    pub executable: &'a Path,
    pub args: Vec<String>,
    pub target: &'a Path,
    pub artifacts: &'a Path,
    pub readonly: Vec<PathBuf>,
    pub env: Vec<String>,
    pub limits: supervise::Limits,
    pub semgrep: bool,
    pub config: &'static str,
    /// Ignore files the scanner would honour; every copy is removed from
    /// the staged input, whatever its letter case.
    pub ignore_files: &'static [&'static str],
}

fn quote(arg: &str) -> Result<String, String> {
    if arg.contains(['\0', '\r', '\n']) {
        return Err("sensor argument contains a control character".into());
    }
    if cfg!(windows) {
        // cmd expands percent even inside quotes. Refuse rather than changing
        // a path or allowing a second command through a quoted argument.
        if arg.contains(['"', '%', '!']) {
            return Err("sensor argument cannot be quoted safely on Windows".into());
        }
        Ok(format!("\"{arg}\""))
    } else {
        Ok(format!("'{}'", arg.replace('\'', "'\"'\"'")))
    }
}

pub fn run_sensor(req: SensorRequest<'_>) -> Result<(String, i32, Vec<String>), String> {
    let scope = Scope::whole(req.target)?;
    run_scoped_sensor(&scope, req).map(|((output, code, _), gaps)| (output, code, gaps))
}

// Consume each bounded capture before starting the next scanner.
type Capture = (String, i32, &'static str);
type Output = Result<Capture, String>;
type Consumer<'a> = dyn FnMut(&[PathBuf], &BTreeSet<PathBuf>, Output) + 'a;

pub(crate) fn run_scoped_sensor(
    scope: &Scope,
    req: SensorRequest<'_>,
) -> Result<(Capture, Vec<String>), String> {
    let mut result = Err("sensor not run".into());
    let mut gaps = Vec::new();
    if let Err(reason) = scan(scope, req, Delivery::Single(&mut result), &mut gaps) {
        result = Err(reason);
    }
    match result {
        Ok(capture) => Ok((capture, gaps)),
        Err(reason) if gaps.is_empty() => Err(reason),
        Err(reason) => Err(format!(
            "{reason}; retained input coverage: {}",
            gaps.join("; ")
        )),
    }
}

enum Delivery<'a> {
    Single(&'a mut Output),
    Batches(&'a mut Consumer<'a>),
}
impl Delivery<'_> {
    fn send(&mut self, paths: &[PathBuf], oversized: &BTreeSet<PathBuf>, output: Output) {
        match self {
            Self::Single(slot) => **slot = output,
            Self::Batches(consume) => consume(paths, oversized, output),
        }
    }
}

pub(crate) fn scan_batches<'a>(
    scope: &Scope,
    req: SensorRequest<'_>,
    gaps: &mut Vec<String>,
    consume: &'a mut Consumer<'a>,
) -> Result<(), String> {
    scan(scope, req, Delivery::Batches(consume), gaps)
}

fn scan(
    scope: &Scope,
    mut req: SensorRequest<'_>,
    delivery: Delivery<'_>,
    gaps: &mut Vec<String>,
) -> Result<(), String> {
    let _signals = supervise::interruption::Guard::install()
        .map_err(|_| "cannot install sensor interruption guard")?;
    let _deadline = req
        .semgrep
        .then(|| supervise::Deadline::after(std::time::Duration::from_secs(600)));
    if scope.contracted() && overlaps_system(scope.target()) {
        return Err("readable sandbox root overlaps contracted target".into());
    }
    crate::scratch::recover()?;
    let backend::Ready {
        located,
        list_parents,
        gaps: backend_gaps,
        ..
    } = backend::status().availability.map_err(|e| match e.code {
        backend::Code::PolicyRefused | backend::Code::Misconfigured => e.reason,
        _ => "pinned MXC unavailable; sensor not run".to_string(),
    })?;
    gaps.extend(backend_gaps);
    let executable = std::fs::canonicalize(req.executable).map_err(|_| "cannot resolve scanner")?;
    let runtime = scanner_runtime_roots(&executable, req.semgrep)?;
    let mut readonly = runtime.roots;
    if let Some(python) = runtime.python {
        let python_grants = python_runtime_grants(scope, &req, &python)?;
        let sites: Vec<_> = python_grants
            .iter()
            .filter(|p| p.file_name().is_some_and(|n| n == "site-packages"))
            .map(|p| mxc_path(p))
            .collect();
        let path = std::env::join_paths(&sites)
            .map_err(|_| "cannot represent Python package search path; sensor not run")?
            .into_string()
            .map_err(|_| "invalid Python package search path; sensor not run")?;
        req.env.push(format!("PYTHONPATH={path}"));
        req.env.push("PYTHONNOUSERSITE=1".into());
        // Semgrep initializes TLS even offline. Use its own CA bundle without
        // granting access to the system keychain.
        #[cfg(target_os = "macos")]
        if let Some(bundle) = sites
            .iter()
            .map(|s| Path::new(s).join("certifi/cacert.pem"))
            .find(|p| p.is_file() && std::fs::canonicalize(p).is_ok_and(|path| path == *p))
        {
            req.env.push(format!("SSL_CERT_FILE={}", mxc_path(&bundle)));
        }
        readonly.extend(python_grants);
    }
    readonly.extend(req.readonly.iter().cloned());
    let homes: Vec<_> = ["HOME", "USERPROFILE"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .collect();
    validate_sensor_grants(&readonly, &homes, req.target, req.artifacts)?;

    let mut scratch = crate::scratch::Scratch::create_checked("sensor", |root| {
        if overlapping_root(req.target, &[root.to_path_buf()]).is_some() {
            return Err("private sensor scratch overlaps target; sensor not run".into());
        }
        if overlapping_root(req.artifacts, &[root.to_path_buf()]).is_some() {
            return Err("private sensor scratch overlaps artifacts; sensor not run".into());
        }
        if overlapping_root(root, &readonly).is_some() {
            return Err("private sensor scratch overlaps a readable grant; sensor not run".into());
        }
        Ok(())
    })?;
    let root = scratch.path();
    req.readonly = readonly;
    let batched = matches!(delivery, Delivery::Batches(_));
    let result = run_in_scratch(scope, req, &located, &root, list_parents, gaps, delivery);
    finish_scan(result, scratch.cleanup(), gaps, batched)
}

// The caller owns coverage even if preparation and cleanup both fail.
fn finish_scan(
    result: Result<(), String>,
    cleanup: Result<(), String>,
    gaps: &mut Vec<String>,
    batched: bool,
) -> Result<(), String> {
    if cleanup.is_err() {
        if let Err(reason) = result {
            gaps.push(if batched {
                format!("partial results; {reason}")
            } else {
                reason
            });
        }
        return Err("private sensor scratch cleanup failed; raw scanner data may remain in the OMGS data directory".into());
    }
    result
}

const BATCH_FILES: usize = 512;
const BATCH_BYTES: u64 = 8 << 20;
const MAX_BATCHES: usize = 12;

#[derive(Clone)]
struct InputFile {
    path: PathBuf,
    size: u64,
    priority: (bool, bool),
}

impl InputFile {
    fn new(scope: &Scope, path: PathBuf, size: u64) -> Self {
        let priority = (
            scope.classify(&path) != crate::paths::Class::Code,
            !crate::paths::is_source(&crate::paths::display(&path)),
        );
        Self {
            path,
            size,
            priority,
        }
    }
}

fn batches(mut files: Vec<InputFile>) -> Vec<Vec<PathBuf>> {
    files.sort_by_cached_key(|file| {
        (
            file.priority,
            file.path
                .extension()
                .unwrap_or_default()
                .to_ascii_lowercase(),
            file.path.clone(),
        )
    });
    let mut result = Vec::new();
    let mut current = Vec::new();
    let mut bytes = 0;
    for InputFile { path, size, .. } in files {
        if !current.is_empty() && (current.len() == BATCH_FILES || bytes + size > BATCH_BYTES) {
            result.push(std::mem::take(&mut current));
            bytes = 0;
        }
        bytes += size;
        current.push(path);
    }
    result.push(current);
    result
}

fn stage_batch(pool: &Path, target: &Path, paths: &[PathBuf]) -> Result<(), String> {
    platform::create_private_dir_new(target).map_err(|_| "cannot create batch target")?;
    for path in paths {
        supervise::check_interrupted().map_err(|_| "batch staging interrupted")?;
        let dest = target.join(path);
        std::fs::create_dir_all(dest.parent().unwrap())
            .and_then(|_| std::fs::rename(pool.join(path), dest))
            .map_err(|_| "cannot stage batch file")?;
    }
    Ok(())
}

#[derive(Debug)]
struct BatchPlan {
    batches: Vec<Vec<PathBuf>>,
    oversized: BTreeSet<PathBuf>,
}

fn prepare_input(
    scope: &Scope,
    target: &Path,
    semgrep: bool,
    ignore_files: &[&str],
    split: bool,
    gaps: &mut Vec<String>,
) -> Result<BatchPlan, String> {
    let mut budget = InputBudget {
        semgrep,
        ..Default::default()
    };
    let result = copy_input(scope, Path::new(""), target, &mut budget).and_then(|()| {
        remove_ignore_files(target, ignore_files, &mut |path| {
            budget.skip(
                path.strip_prefix(target).unwrap_or(path),
                "directory removed with scanner ignore files",
            );
        })
    });
    if budget.skipped > 0 {
        gaps.push(format!("{} input entries/subtrees skipped; {} manifest records omitted (16 MiB/file, 64 MiB total, 10000 staged files, 100000 enumerated entries, 64 directory levels)", budget.skipped, budget.skipped.saturating_sub(budget.manifest.len())));
        for record in &budget.manifest {
            gaps.push(format!("input skip: {record}"));
        }
    }
    if semgrep && budget.semgrep_oversized > 0 {
        gaps.push(format!(
            "{} input files exceed Semgrep's 1000000 byte target limit; not scanned by Semgrep",
            budget.semgrep_oversized
        ));
    }
    result?;
    if !split {
        return Ok(BatchPlan {
            batches: vec![Vec::new()],
            oversized: BTreeSet::new(),
        });
    }
    let mut files = Vec::new();
    let mut oversized = BTreeSet::new();
    for file in budget.files {
        if target
            .join(&file.path)
            .try_exists()
            .map_err(|_| "cannot inspect staged input")?
        {
            if file.size > crate::sensors::SEMGREP_MAX_TARGET_BYTES as u64 {
                oversized.insert(file.path);
            } else {
                files.push(file);
            }
        }
    }
    Ok(BatchPlan {
        batches: batches(files),
        oversized,
    })
}

fn run_in_scratch(
    scope: &Scope,
    req: SensorRequest<'_>,
    located: &Located,
    root: &Path,
    list_parents: bool,
    gaps: &mut Vec<String>,
    mut delivery: Delivery<'_>,
) -> Result<(), String> {
    let root = std::fs::canonicalize(root).map_err(|_| "cannot resolve sensor scratch")?;
    let executor = root.join(located.executor.file);
    std::fs::copy(&located.path, &executor).map_err(|_| "cannot stage sensor executor")?;
    if sha256::digest_file(&executor).map_err(|_| "cannot hash staged sensor executor")?
        != located.executor.sha256
    {
        return Err("staged sensor executor does not match pin".into());
    }
    let target = root.join("target");
    platform::create_private_dir_new(&target).map_err(|_| "cannot create sensor workspace")?;
    let BatchPlan {
        batches: plan,
        mut oversized,
    } = prepare_input(
        scope,
        &target,
        req.semgrep,
        req.ignore_files,
        matches!(delivery, Delivery::Batches(_)),
        gaps,
    )?;
    let split = plan.len() > 1;
    let pool = root.join("pool");
    if split {
        // Split batches never receive the oversized files.
        oversized.clear();
        std::fs::rename(&target, &pool).map_err(|_| "cannot partition staged input")?;
    }
    // Never reuse a grant path after uncertain workload or ACL cleanup.
    let mut safe = true;
    for (index, paths) in plan.iter().enumerate() {
        if supervise::interruption::pending() {
            return Err("sensor interrupted".into());
        }
        if !safe || index >= MAX_BATCHES || supervise::Deadline::expired() {
            let reason = if !safe {
                "previous batch cleanup incomplete"
            } else if index >= MAX_BATCHES {
                "batch count limit"
            } else {
                "overall deadline"
            };
            delivery.send(paths, &oversized, Err(reason.into()));
            continue;
        }
        let mut batch_gaps = Vec::new();
        let result = (|| {
            if split {
                stage_batch(&pool, &target, paths)?;
            }
            let nonce = platform::random_nonce().map_err(|_| "cannot create sensor nonce")?;
            run_one(
                req.clone(),
                located,
                &root,
                list_parents,
                &nonce,
                &mut batch_gaps,
                &mut safe,
            )
        })();
        if supervise::interruption::pending() {
            return Err("sensor interrupted".into());
        }
        for gap in batch_gaps {
            if !gaps.contains(&gap) {
                gaps.push(gap);
            }
        }
        delivery.send(paths, &oversized, result);
        if split && safe && index + 1 < plan.len() {
            for dir in [&target, &root.join("scratch")] {
                if let Err(e) = std::fs::remove_dir_all(dir) {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        safe = false;
                        gaps.push("partial results; batch directory cleanup failed".into());
                    }
                }
            }
        }
    }
    Ok(())
}

// Only macOS populates survivors. Its coalition sweep records processes
// before killing them, then certifies the anchor alone and finishes the job.
// A survivor still invalidates the batch, even after certified cleanup.
fn can_continue(run: &supervise::Supervised) -> bool {
    run.cleanup_complete && (cfg!(target_os = "macos") || run.survivors.is_empty())
}

fn run_one(
    req: SensorRequest<'_>,
    located: &Located,
    root: &Path,
    list_parents: bool,
    nonce: &str,
    gaps: &mut Vec<String>,
    safe: &mut bool,
) -> Output {
    let executor = &root.join(located.executor.file);
    let os = std::env::consts::OS;
    let target = root.join("target");
    let work = root.join("scratch");
    platform::create_private_dir_new(&work).map_err(|_| "cannot create sensor home")?;
    let executable = std::fs::canonicalize(req.executable).map_err(|_| "cannot resolve scanner")?;
    let mut readonly = req.readonly;
    if overlapping_root(root, &readonly).is_some() {
        // The private workspace is intentionally within root, but no granted
        // runtime/database/target may encompass the whole disposable directory.
        return Err("sensor scratch overlaps a readable runtime, database or target".into());
    }
    readonly.push(target.clone());
    #[cfg(target_os = "macos")]
    {
        let capture = supervise::capture_root().map_err(|_| "capture root unavailable")?;
        let mut grants = readonly.clone();
        grants.push(work.clone());
        supervise::validate_capture_grants(&capture, &grants)
            .map_err(|_| "sensor grants overlap private capture")?;
    }
    let config_file = root.join("empty.toml");
    std::fs::write(&config_file, req.config).map_err(|_| "cannot write empty sensor config")?;
    readonly.push(config_file.clone());
    let mut args = vec![quote(&mxc_path(&executable))?];
    let osv = req
        .args
        .iter()
        .any(|arg| arg == "--offline-vulnerabilities");
    let osv_or_trufflehog = osv || req.args.first().is_some_and(|arg| arg == "filesystem");
    let inventory = req.args.iter().any(|arg| arg == "--all-packages");
    for arg in req.args {
        // These placeholders are owned by OMGS, never target input.
        let arg = match arg.as_str() {
            "{target}" => mxc_path(&target),
            "{config}" => mxc_path(&config_file),
            _ => arg,
        };
        args.push(quote(&arg)?);
    }
    let command = args.join(" ");
    write_wrapper(os, &work, &command, nonce, None).map_err(|_| "cannot write sensor wrapper")?;
    if os == "windows" {
        // MXC redirects TEMP into USERPROFILE/Packages/<container>/AC/Temp,
        // but does not create the directory. Create it inside the container,
        // where MXC restricts writes to our disposable scratch root.
        let path = work.join(format!("{}.cmd", wrapper_name(&command, nonce, None)));
        let script = std::fs::read_to_string(&path).map_err(|_| "cannot read sensor wrapper")?;
        let script = script.replacen(
            "@echo off\r\n",
            "@echo off\r\nif not exist \"%TEMP%\\\" mkdir \"%TEMP%\"\r\n",
            1,
        );
        std::fs::write(path, script).map_err(|_| "cannot prepare redirected sensor temp")?;
    }
    let wrapped = wrapped_command(os, &command, nonce, None);
    let ownership = (os == "macos").then(|| supervise::MacOwnership {
        grants: readonly.iter().cloned().chain([work.clone()]).collect(),
    });
    let input = ConfigInput {
        contract: None,
        os,
        containment: located.executor.containment,
        command: &wrapped,
        timeout_ms: req.limits.wall_ms,
        workspace: &work,
        scratch: &work,
        readonly,
        denied: Vec::new(),
        rust: None,
        list_parents,
        screenshot: None,
    };
    let mut config = mxc_config(&input);
    // Only private scratch is writable. In particular, the target and rules
    // remain read-only even when the scanner tries to create sidecar files.
    config["filesystem"]["readwritePaths"] = serde_json::json!([mxc_path(&work)]);
    let env = config["process"]["env"].as_array_mut().unwrap();
    env.extend(req.env.into_iter().map(serde_json::Value::String));
    #[cfg(target_os = "macos")]
    crate::tcc::admit_config(&config).map_err(|e| {
        if !req.semgrep {
            e.to_string()
        } else if e.kind() == std::io::ErrorKind::PermissionDenied {
            "macOS denied access to a Semgrep sandbox path; check privacy protections and folder permissions".to_owned()
        } else {
            "cannot validate Semgrep sandbox configuration on macOS; check paths and local storage".to_owned()
        }
    })?;
    let path = root.join("mxc-config.json");
    std::fs::write(&path, serde_json::to_vec(&config).unwrap())
        .map_err(|_| "cannot write sensor config")?;
    #[cfg(windows)]
    let acl =
        preflight::WindowsAclSnapshot::capture([&work].into_iter().chain(input.readonly.iter()))
            .map_err(|e| {
                if req.semgrep {
                    "cannot verify Semgrep sandbox ACLs".to_owned()
                } else {
                    e
                }
            })?;
    let usage = crate::scratch::UsageMonitor::start(work.clone());
    #[allow(unused_mut)]
    let mut validation = preflight::dry_run(executor, &path, root);
    #[cfg(windows)]
    acl.verify(&mut validation);
    *safe = can_continue(&validation);
    if !*safe || !validation.success || !validation.capture_complete {
        return Err(
            "MXC sensor configuration rejected or preflight incomplete; sensor not run".into(),
        );
    }
    let cmd = preflight::workload_command(executor, &path, root);
    let mut limits = req.limits;
    limits.wall_ms = supervisor_timeout_ms(os, limits.wall_ms);
    limits.file_size_bytes = Some(
        limits
            .file_size_bytes
            .unwrap_or(crate::scratch::SENSOR_WRITE_BYTES)
            .min(crate::scratch::SENSOR_WRITE_BYTES),
    );
    #[allow(unused_mut)]
    let mut run =
        supervise::run_monitored(cmd, &limits, ownership.as_ref(), nonce, &usage.cancellation);
    #[cfg(windows)]
    acl.verify(&mut run);
    *safe = can_continue(&run);
    if let Err(reason) = usage.finish() {
        if !*safe {
            return Err(format!("{reason}; workload cleanup could not be verified"));
        }
        if req.semgrep {
            return Err(reason);
        }
        gaps.push(reason);
        return Ok((String::new(), 3, ""));
    }
    // Never retain executor diagnostics, scanner stderr, or survivor commands.
    if run.timed_out
        || run.interrupted
        || run.killed
        || run.executor_error
        || !run.command_started
        || !run.command_finished
        || !run.capture_complete
        || !run.cleanup_complete
        || !run.survivors.is_empty()
        || run.output_bytes_total > limits.output_cap_bytes as u64
    {
        let timed_out = run.timed_out
            || (!run.command_finished
                && run.duration_ms
                    >= limits
                        .wall_ms
                        .saturating_sub(if os == "windows" { 0 } else { 15000 }));
        return Err(format!("scan failed, timed out, or output incomplete (timeout={timed_out}, started={}, finished={}, cleanup={}, capture={})", run.command_started, run.command_finished, run.cleanup_complete, run.capture_complete));
    }
    if os == "linux"
        && !run
            .enforced
            .iter()
            .any(|s| s.starts_with("cgroup_memory_max="))
    {
        gaps.push("memory and task limits not applied: Linux cgroups required".into());
    }
    // The supervisor concatenates stdout then stderr. OSV writes JSON
    // to stdout and extraction diagnostics to stderr. Never search advisory
    // prose or use an untrusted diagnostic as positive package evidence.
    // Semgrep stdout is validated structurally. Scanning matched source
    // for diagnostic words would manufacture duplicate or false gaps.
    let stderr = run.output.strip_prefix(&run.stdout);
    let incomplete = run.decoded_capture_bytes > run.output.len() as u64 || stderr.is_none();
    if req.semgrep && incomplete {
        gaps.push("partial results; scanner diagnostics capture incomplete".into());
    }
    let diagnostics = if osv || req.semgrep {
        stderr.unwrap_or_default()
    } else {
        &run.output
    };
    if osv && matches!(run.exit_code, Some(0 | 1 | 128)) {
        let lower = diagnostics.to_ascii_lowercase();
        if !inventory && lower.contains("local/unscannable package") {
            gaps.push("local or unscannable packages were filtered out, including possible unpinned dependencies".into());
        }
        if incomplete
            || [
                "error running",
                "could not extract",
                "failed to determine version",
                "failed to parse",
                "error parsing",
                "failed to extract",
                "could not parse",
            ]
            .iter()
            .any(|s| lower.contains(s))
            || lower.contains(char::REPLACEMENT_CHARACTER)
        {
            if run.exit_code == Some(128) {
                return Err("package extraction failed; no dependencies checked".into());
            }
            gaps.push("partial dependency coverage; possible package extraction failure".into());
        } else if run.exit_code != Some(128) && lower.contains("found 0 packages") {
            gaps.push("partial dependency coverage; no packages extracted from some inputs".into());
        }
    }
    if diagnostics.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.contains("\"level\":\"error\"")
            || lower.contains("\"level\":\"warn\"")
            || lower.contains("skipping ")
            || lower.contains("skipped ")
    }) {
        let reason = "scanner reported diagnostics or skipped input; raw diagnostics discarded";
        gaps.push(if req.semgrep {
            format!("partial results; {reason}")
        } else {
            reason.into()
        });
    }
    let start = format!("OMGS_START_{nonce}\n");
    let end = format!("\nOMGS_END_{nonce}:");
    let normalized = run.stdout.replace("\r\n", "\n");
    let output = normalized
        .split_once(&start)
        .and_then(|(_, s)| s.rsplit_once(&end))
        .map(|(s, _)| s.to_owned())
        .ok_or("missing sensor output boundary")?;
    let code = run.exit_code.ok_or("missing sensor exit status")?;
    // Only completed captures reach here. Never forward the diagnostic itself.
    let advice = session_advice(
        crate::sensors::windows_background_session(),
        osv_or_trufflehog,
        req.semgrep,
        code,
        &output,
        stderr.filter(|_| !incomplete),
    );
    // A Python startup failure can exit 1, which also denotes findings.
    // Classify only an empty result and never retain the traceback.
    #[cfg(target_os = "macos")]
    if req.semgrep
        && output.trim().is_empty()
        && run.output.lines().any(|line| {
            line.starts_with("ImportError:") || line.starts_with("ModuleNotFoundError:")
        })
    {
        return Err("Python dependency unavailable inside MXC; use a self-contained CPython installation (such as uv-managed Python 3.13) with Semgrep and its dependencies in a dedicated venv; scan incomplete".into());
    }
    let output = output
        .lines()
        .map(|line| {
            // OSV and Semgrep produce one JSON document (possibly multiline), so
            // the full-document pass below handles those. TruffleHog is NDJSON.
            translate_paths(line, &target)
        })
        .collect::<Vec<_>>()
        .join("\n");
    let output = translate_paths(&output, &target);
    if osv && run.exit_code == Some(127) && !incomplete {
        // Only classify a known diagnostic. Never copy scanner text into a gap.
        const ECOSYSTEMS: &[&str] = &[
            "crates.io",
            "Go",
            "npm",
            "PyPI",
            "NuGet",
            "Maven",
            "RubyGems",
            "Packagist",
            "Pub",
            "Hex",
            "SwiftURL",
            "GitHub Actions",
        ];
        let mut missing = BTreeSet::new();
        for name in diagnostics.lines().filter_map(|line| {
            line.strip_prefix("could not load db for ")?.strip_suffix(
                " ecosystem: unable to fetch OSV database: no offline version of the OSV database is available",
            )
        }) {
            missing.insert(ECOSYSTEMS.iter().copied().find(|&allowed| allowed == name).unwrap_or("unknown ecosystem"));
        }
        if !missing.is_empty() {
            let names = missing.into_iter().collect::<Vec<_>>().join(", ");
            let gap = format!("partial dependency coverage; missing offline database for {names}");
            if output.trim().is_empty() {
                return Err(gap);
            }
            gaps.push(gap);
            // Allow normal strict OSV parsing while keeping verification blocked.
            return Ok((output, 0, ""));
        }
    }
    Ok((output, code, advice))
}

fn session_advice(
    background: bool,
    osv_or_trufflehog: bool,
    semgrep: bool,
    code: i32,
    stdout: &str,
    stderr: Option<&str>,
) -> &'static str {
    if !background || !(osv_or_trufflehog || semgrep) {
        return "";
    }
    const STATUS_DLL_INIT_FAILED: i32 = 0xC0000142_u32 as i32;
    // Python's platform.system() can fail delay-loading ole32 in session 0.
    // The status alone does not identify which DLL failed.
    const DELAY_LOAD_MODULE_NOT_FOUND: i32 = 0xC06D007E_u32 as i32;
    let user32 = osv_or_trufflehog
        && code == 2
        && stderr.is_some_and(|s| {
            s.lines()
                .any(|line| line.starts_with("panic: Failed to load user32"))
        });
    if code == STATUS_DLL_INIT_FAILED || user32 {
        "; Windows background session cannot run this scanner. Run omgs from a signed-in desktop session."
    } else if semgrep
        && code == DELAY_LOAD_MODULE_NOT_FOUND
        && stdout.trim().is_empty()
        && stderr.is_some_and(|s| s.trim().is_empty())
    {
        "; Semgrep could not load a required DLL. The Windows background session may be the cause. Run omgs from a signed-in desktop session."
    } else {
        ""
    }
}

/// Remove every staged file or directory named like one of `names`. Names
/// are compared without ASCII case, and then each directory is asked for
/// every name directly, so whatever a case- or normalization-insensitive
/// scratch volume resolves (such as `.SEMGREPIGNORE` or a Unicode fold) is
/// removed too. Links are removed, never followed.
fn remove_ignore_files(
    dir: &Path,
    names: &[&str],
    skipped: &mut impl FnMut(&Path),
) -> Result<(), String> {
    if names.is_empty() {
        return Ok(());
    }
    let remove = |path: &Path, meta: &std::fs::Metadata, skipped: &mut dyn FnMut(&Path)| {
        if meta.is_dir() && !platform::is_link(meta) {
            skipped(path);
            std::fs::remove_dir_all(path)
        } else {
            std::fs::remove_file(path)
        }
        .map_err(|_| "cannot remove a copied scanner ignore file")
    };
    for entry in std::fs::read_dir(dir).map_err(|_| "cannot inspect copied ignore files")? {
        let entry = entry.map_err(|_| "cannot inspect copied ignore entry")?;
        let meta = std::fs::symlink_metadata(entry.path())
            .map_err(|_| "cannot inspect copied ignore metadata")?;
        let name = entry.file_name();
        let ignored = name
            .to_str()
            .is_some_and(|n| names.iter().any(|i| i.eq_ignore_ascii_case(n)));
        if ignored {
            remove(&entry.path(), &meta, skipped)?;
        } else if meta.is_dir() && !platform::is_link(&meta) {
            remove_ignore_files(&entry.path(), names, skipped)?;
        }
    }
    for name in names {
        let path = dir.join(name);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) => remove(&path, &meta, skipped)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("cannot inspect copied ignore metadata".into()),
        }
        if std::fs::symlink_metadata(&path).is_ok() {
            return Err("a copied scanner ignore file still resolves after removal".into());
        }
    }
    Ok(())
}

fn translate_paths(output: &str, target: &Path) -> String {
    fn visit(v: &mut serde_json::Value, target: &Path) {
        match v {
            serde_json::Value::Object(map) => {
                for (key, value) in map {
                    if matches!(key.as_str(), "path" | "file" | "File") {
                        if let Some(file) = value.as_str() {
                            if let Ok(rel) = Path::new(file).strip_prefix(target) {
                                *value = serde_json::json!(platform::mxc_path(rel));
                            }
                        }
                    } else {
                        visit(value, target);
                    }
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    visit(item, target);
                }
            }
            _ => {}
        }
    }
    // Use strict JSON so translation cannot hide duplicate keys from parsers.
    match crate::shape::strict_json(output) {
        Ok(mut v) => {
            visit(&mut v, Path::new(&mxc_path(target)));
            serde_json::to_string(&v).unwrap()
        }
        Err(_) => output.to_string(),
    }
}

#[derive(Default)]
struct InputBudget {
    bytes: u64,
    entries: usize,
    staged: usize,
    skipped: usize,
    files: Vec<InputFile>,
    semgrep_oversized: usize,
    semgrep: bool,
    manifest: Vec<String>,
}
impl InputBudget {
    fn skip(&mut self, path: &Path, reason: &str) {
        self.skipped += 1;
        if self.manifest.len() < 128 {
            let path = if path.as_os_str().is_empty() {
                ".".into()
            } else {
                crate::paths::display(path)
            };
            let shortened: String = path.chars().take(1024).collect();
            self.manifest.push(
                serde_json::json!({
                    "path": shortened, "path_truncated": path.chars().count() > 1024,
                    "reason": reason,
                })
                .to_string(),
            );
        }
    }
}
fn copy_input(
    scope: &Scope,
    rel: &Path,
    dest: &Path,
    budget: &mut InputBudget,
) -> Result<(), String> {
    let mut files = Vec::new();
    inventory_input(scope, rel, budget, &mut files)?;
    let mut files: Vec<_> = files
        .into_iter()
        .map(|(path, size)| InputFile::new(scope, path, size))
        .collect();
    files.sort_by(|a, b| (a.priority, &a.path).cmp(&(b.priority, &b.path)));
    for InputFile {
        path,
        size,
        priority,
    } in files
    {
        supervise::check_interrupted().map_err(|_| "sensor input copy interrupted")?;
        let reason = if size > 16 << 20 {
            Some("file byte limit")
        } else if budget.staged >= 10000 {
            Some("staged file limit")
        } else if budget.bytes + size > 64 << 20 {
            Some("total byte limit")
        } else {
            None
        };
        if let Some(reason) = reason {
            budget.skip(&path, reason);
            continue;
        }
        match scope.inventory(&path, (16 << 20).min((64 << 20) - budget.bytes)) {
            Ok(bytes) => {
                if bytes.len() > crate::sensors::SEMGREP_MAX_TARGET_BYTES {
                    budget.semgrep_oversized += 1;
                    if budget.semgrep {
                        budget.skip(
                            &path,
                            "Semgrep target byte limit; file staged but not scanned",
                        );
                    }
                }
                if budget.semgrep {
                    budget.files.push(InputFile {
                        path: path.clone(),
                        size: bytes.len() as u64,
                        priority,
                    });
                }
                budget.bytes += bytes.len() as u64;
                budget.staged += 1;
                if let Some(parent) = dest.join(&path).parent() {
                    std::fs::create_dir_all(parent)
                        .map_err(|_| "cannot create sensor input directory")?;
                }
                std::fs::write(dest.join(&path), bytes).map_err(|_| "cannot copy sensor input")?;
            }
            Err(_) => budget.skip(&path, "unreadable, changed or unsafe file"),
        }
    }
    Ok(())
}
fn inventory_input(
    scope: &Scope,
    rel: &Path,
    budget: &mut InputBudget,
    files: &mut Vec<(PathBuf, u64)>,
) -> Result<(), String> {
    supervise::check_interrupted().map_err(|_| "sensor input inventory interrupted")?;
    if rel.components().count() > 64 {
        budget.skip(rel, "directory depth limit; subtree unenumerated");
        return Ok(());
    }
    if budget.entries >= 100000 {
        budget.skip(rel, "enumeration limit; subtree unenumerated");
        return Ok(());
    }
    if scope.executable() {
        let meta = std::fs::symlink_metadata(scope.target()).map_err(|e| e.to_string())?;
        files.push((
            scope.target().strip_prefix(scope.root()).unwrap().into(),
            meta.len(),
        ));
        return Ok(());
    }
    let entries = match scope.directory(&scope.root().join(rel)) {
        Ok(entries) => entries,
        Err(_) => {
            budget.skip(rel, "unreadable directory; subtree unenumerated");
            return Ok(());
        }
    };
    let mut dirs = Vec::new();
    for entry in entries {
        if budget.entries >= 100000 {
            budget.skip(
                rel,
                "enumeration limit; remaining directory entries unenumerated",
            );
            break;
        }
        budget.entries += 1;
        let Ok(entry) = entry else {
            budget.skip(rel, "unreadable directory entry; identity unavailable");
            continue;
        };
        let path = rel.join(entry.file_name());
        if !scope.visits(&path) {
            budget.skip(&path, "outside target scope");
            continue;
        }
        let meta = match std::fs::symlink_metadata(entry.path()) {
            Ok(meta) => meta,
            Err(_) => {
                budget.skip(&path, "unreadable metadata");
                continue;
            }
        };
        if platform::is_link(&meta) {
            budget.skip(&path, "link; not followed");
        } else if meta.is_dir() {
            dirs.push(path);
        } else if meta.is_file() {
            files.push((path, meta.len()));
        } else {
            budget.skip(&path, "special file");
        }
    }
    // Defer conventional bulk containers during bounded discovery. Staging then
    // sorts all discovered first-party code before assets and exclusions.
    dirs.sort_by_key(|p| {
        let name = p
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase();
        (
            [
                "public",
                "assets",
                "images",
                "node_modules",
                "vendor",
                ".git",
            ]
            .contains(&name.as_str()),
            p.clone(),
        )
    });
    for dir in dirs {
        inventory_input(scope, &dir, budget, files)?;
    }
    Ok(())
}

// A bin/Scripts name alone never establishes a directory grant.
struct ScannerRuntime {
    roots: Vec<PathBuf>,
    python: Option<PythonRuntime>,
}
struct PythonRuntime {
    interpreter: PathBuf,
    venv: Option<PathBuf>,
}
fn scanner_runtime_roots(executable: &Path, semgrep: bool) -> Result<ScannerRuntime, String> {
    use std::io::Read;
    let mut roots = vec![executable.to_path_buf()];
    let mut header = Vec::new();
    std::fs::File::open(executable)
        .and_then(|f| f.take(1024).read_to_end(&mut header))
        .map_err(|_| "cannot read installed scanner header")?;
    let mut interpreter = None;
    if header.starts_with(b"#!") {
        let header = String::from_utf8_lossy(&header);
        let name = header[2..]
            .split_whitespace()
            .next()
            .ok_or("missing scanner interpreter")?;
        let path = std::fs::canonicalize(name).map_err(|_| "scanner interpreter unavailable")?;
        roots.push(path);
        if semgrep {
            let name_path = Path::new(name);
            let file = name_path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_ascii_lowercase();
            if file.starts_with("python") {
                interpreter = Some(PathBuf::from(name));
            } else if file == "env" {
                return Err(
                    "Python runtime not proven: env interpreter is ambiguous; sensor not run"
                        .into(),
                );
            }
            // Other script runtimes use file-only grants, like native tools.
        }
    }
    let launcher_prefix = executable
        .parent()
        .and_then(Path::parent)
        .filter(|p| p.join("pyvenv.cfg").is_file());
    if cfg!(windows) && semgrep && interpreter.is_none() {
        if let Some(prefix) = launcher_prefix {
            let python = prefix.join("Scripts/python.exe");
            if !python.is_file() {
                return Err(
                    "Python runtime not proven: venv interpreter unavailable; sensor not run"
                        .into(),
                );
            }
            // MXC can hide siblings of a file grant even inside a granted venv.
            // The native launcher needs both files again after discovery.
            for path in [&python, &prefix.join("pyvenv.cfg")] {
                roots.push(
                    std::fs::canonicalize(path)
                        .map_err(|_| "cannot resolve scanner runtime file")?,
                );
            }
            // The core can delegate back to this optional sibling launcher.
            let fallback = executable.with_file_name("pysemgrep.exe");
            if let Ok(Some(_)) = platform::open_single_link(&fallback) {
                roots.push(fallback);
            }
            interpreter = Some(python);
        }
    }
    Ok(ScannerRuntime {
        roots,
        python: interpreter.map(|interpreter| {
            // A config beside the entry script can be stale or unrelated.
            // Only the selected interpreter's own configuration proves a venv.
            let venv = interpreter
                .parent()
                .and_then(Path::parent)
                .filter(|p| p.join("pyvenv.cfg").is_file())
                .map(Path::to_path_buf);
            PythonRuntime { interpreter, venv }
        }),
    })
}

// Installation metadata may be world-readable. It is not private run data,
// but links, special files and unbounded reads still cannot establish grants.
fn read_venv_config(prefix: &Path) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let file = platform::open_single_link(&prefix.join("pyvenv.cfg"))
        .map_err(|_| "cannot read scanner runtime configuration")?
        .ok_or("cannot read scanner runtime configuration")?;
    let mut config = Vec::new();
    file.take(16385)
        .read_to_end(&mut config)
        .map_err(|_| "cannot read scanner runtime configuration")?;
    if config.len() > 16384 {
        return Err("scanner runtime configuration exceeds byte limit".into());
    }
    Ok(config)
}

// macOS needs the standard library (and sometimes a framework dylib) before
// Python can report its base. Only recognize dedicated, versioned installs.
#[cfg(any(target_os = "macos", all(test, unix)))]
fn python_bootstrap(exe: &Path) -> Option<(&Path, &str)> {
    let name = exe.file_name()?.to_str()?;
    let minor = name.strip_prefix("python3.")?;
    if minor.is_empty() || !minor.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let bin = exe.parent()?;
    let base = bin.parent()?;
    let version = name.strip_prefix("python")?;
    let leaf = base.file_name()?.to_str()?;
    let framework = leaf == version
        && (base.ends_with(format!("Python.framework/Versions/{version}"))
            || base.ends_with(format!("Python3.framework/Versions/{version}")));
    if !exe.is_absolute()
        || !bin.ends_with("bin")
        || !(framework || leaf == name || leaf.starts_with(&format!("cpython-{version}.")))
    {
        return None;
    }
    let lib = base.join("lib").join(name);
    // No aliases through lib, the version directory or either landmark.
    for file in [
        exe.to_owned(),
        lib.join("os.py"),
        lib.join("encodings/__init__.py"),
    ] {
        if !file.is_file() || std::fs::canonicalize(&file).ok()? != file {
            return None;
        }
    }
    Some((base, version))
}

fn venv_version(config: &[u8], check_info: bool) -> Result<String, String> {
    let config = String::from_utf8_lossy(config);
    let mut version = None;
    let mut info = None;
    for (key, value) in config.lines().filter_map(|line| line.split_once('=')) {
        let slot = match key.trim() {
            "version" => &mut version,
            "version_info" if check_info => &mut info,
            _ => continue,
        };
        let invalid = "Python runtime not proven: invalid venv version; sensor not run";
        let parts: Vec<_> = value.trim().split('.').collect();
        let numeric = match parts.as_slice() {
            [major, minor, patch, "alpha" | "beta" | "candidate" | "final", serial]
                if key.trim() == "version_info" =>
            {
                vec![*major, *minor, *patch, *serial]
            }
            _ => parts.clone(),
        };
        if parts.len() < 2
            || !numeric
                .iter()
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
            || slot.replace(format!("{}.{}", parts[0], parts[1])).is_some()
        {
            return Err(invalid.into());
        }
    }
    let version = version
        .or_else(|| info.clone())
        .ok_or("Python runtime not proven: missing venv version; sensor not run")?;
    if info.is_some_and(|other| other != version) {
        return Err("Python runtime not proven: venv version mismatch; sensor not run".into());
    }
    Ok(version)
}

// A per-user CPython needs its DLL and stdlib before it can report sys.base_prefix.
#[cfg(any(windows, test))]
fn windows_python_bootstrap(config: &[u8]) -> Option<(PathBuf, String)> {
    let mut homes = std::str::from_utf8(config)
        .ok()?
        .lines()
        .filter_map(|line| line.split_once('='))
        .filter(|(key, _)| key.trim().eq_ignore_ascii_case("home"));
    let base = Path::new(homes.next()?.1.trim());
    if homes.next().is_some() {
        return None;
    }
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        // Reject UNC and device paths before even probing the configured home.
        match base.components().next()? {
            Component::Prefix(p)
                if matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)) => {}
            _ => return None,
        }
    }
    let leaf = base.file_name()?.to_str()?.to_ascii_lowercase();
    let minor = leaf.strip_prefix("python3")?;
    if !base.is_absolute() || minor.is_empty() || !minor.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let version = format!("3.{minor}");
    if venv_version(config, true).ok()? != version {
        return None;
    }
    // Check the Win32 spelling MXC receives, including its trailing-dot normalization.
    let canonical = std::fs::canonicalize(mxc_path(base)).ok()?;
    let normalized = |path: &Path| {
        mxc_path(path)
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase()
    };
    if normalized(&canonical) != normalized(base) {
        return None;
    }
    let lib = canonical.join("Lib");
    let encodings = lib.join("encodings");
    for dir in [&canonical, &lib, &encodings] {
        let meta = std::fs::symlink_metadata(dir).ok()?;
        if !meta.is_dir() || platform::is_link(&meta) {
            return None;
        }
    }
    for file in [
        canonical.join("python.exe"),
        canonical.join(format!("python3{minor}.dll")),
        lib.join("os.py"),
        encodings.join("__init__.py"),
    ] {
        platform::open_single_link(&file).ok()??;
    }
    Some((canonical, version))
}

fn python_runtime_grants(
    scope: &Scope,
    req: &SensorRequest<'_>,
    python: &PythonRuntime,
) -> Result<Vec<PathBuf>, String> {
    // -I excludes inherited Python configuration and -S prevents site/.pth
    // execution during discovery. All reported paths still pass grant policy.
    const DISCOVER: &str = "import sys,os; os.environ['HOME']=sys.argv[1]; os.environ['USERPROFILE']=sys.argv[1]; os.environ['APPDATA']=sys.argv[2]; import sysconfig,site,json; print(json.dumps({'base':sys.base_prefix,'prefix':sys.prefix,'sites':[sysconfig.get_path(k) for k in ('purelib','platlib')]+[site.getusersitepackages()]}))";
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .map(PathBuf::from)
        .ok_or("Python runtime not proven: user profile unavailable; sensor not run")?;
    let appdata = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join("AppData/Roaming"));
    let _config = python.venv.as_deref().map(read_venv_config).transpose()?;
    let interpreter = std::fs::canonicalize(&python.interpreter)
        .map_err(|_| "scanner interpreter unavailable")?;
    #[cfg(target_os = "macos")]
    let bootstrap = python_bootstrap(&interpreter);
    #[cfg(windows)]
    let windows_base = _config.as_deref().and_then(windows_python_bootstrap);
    #[cfg(windows)]
    let bootstrap = windows_base
        .as_ref()
        .map(|(base, version)| (base.as_path(), version.as_str()));
    #[cfg(not(any(windows, target_os = "macos")))]
    let bootstrap: Option<(&Path, &str)> = None;
    // run_scoped_sensor validates these grants before launching discovery.
    let readonly = python
        .venv
        .iter()
        .map(|p| p.join("pyvenv.cfg"))
        .chain(bootstrap.map(|(base, _)| base.to_owned()))
        .collect();
    let discovered = run_scoped_sensor(
        scope,
        SensorRequest {
            executable: &interpreter,
            args: vec![
                "-I".into(),
                "-S".into(),
                "-c".into(),
                DISCOVER.into(),
                mxc_path(&home),
                mxc_path(&appdata),
            ],
            target: req.target,
            artifacts: req.artifacts,
            readonly,
            env: Vec::new(),
            ignore_files: &[],
            limits: req.limits.clone(),
            semgrep: false,
            config: "",
        },
    );
    let failure = if cfg!(target_os = "macos") {
        "Python runtime not proven: MXC introspection failed; use a dedicated versioned CPython or Python framework installation; sensor not run"
    } else if bootstrap.is_some() {
        "Python runtime not proven: MXC introspection failed; sensor not run"
    } else {
        "Python runtime not proven: file-only MXC introspection failed; sensor not run"
    };
    let ((output, code, _), _) = discovered.map_err(|_| failure)?;
    if code != 0 {
        return Err(failure.into());
    }
    let data = crate::shape::strict_json(&output)
        .map_err(|_| "Python runtime not proven: invalid MXC introspection; sensor not run")?;
    python_grants_from_discovery(&data, python.venv.as_deref(), bootstrap)
}

fn python_grants_from_discovery(
    data: &serde_json::Value,
    venv: Option<&Path>,
    bootstrap: Option<(&Path, &str)>,
) -> Result<Vec<PathBuf>, String> {
    let mut roots = Vec::new();
    for key in ["base", "prefix"] {
        let path = data[key]
            .as_str()
            .map(Path::new)
            .filter(|p| p.is_absolute() && p.is_dir())
            .ok_or("Python runtime not proven: invalid interpreter prefix; sensor not run")?;
        roots.push(std::fs::canonicalize(path).map_err(|_| "cannot resolve Python prefix")?);
    }
    if bootstrap.is_some_and(|(base, _)| base != roots[0]) {
        return Err(
            "Python runtime not proven: bootstrap and discovered base differ; sensor not run"
                .into(),
        );
    }
    let sites = data["sites"]
        .as_array()
        .ok_or("Python runtime not proven: missing package paths; sensor not run")?;
    let mut candidates: Vec<PathBuf> = sites
        .iter()
        .filter_map(|p| p.as_str().map(PathBuf::from))
        .collect();
    if let Some(venv) = venv {
        // Resolve the venv's sys.prefix from its configuration, not bin's name.
        // Only the base interpreter runs during discovery, so read the version
        // from pyvenv.cfg to identify the venv's package directory.
        let config = read_venv_config(venv)?;
        let version = venv_version(&config, bootstrap.is_some())?;
        if bootstrap.is_some_and(|(_, expected)| expected != version) {
            return Err("Python runtime not proven: venv version mismatch; sensor not run".into());
        }
        roots.push(std::fs::canonicalize(venv).map_err(|_| "cannot resolve Python venv")?);
        candidates.push(venv.join(format!("lib/python{version}/site-packages")));
        candidates.push(venv.join("Lib/site-packages"));
    }
    // Do not grant a whole user installation or every package search path.
    // Only the specific site-packages containing the tool is needed.
    let mut found = false;
    for site in candidates {
        if site.is_absolute()
            && site.file_name().is_some_and(|n| n == "site-packages")
            && site.join("semgrep").is_dir()
        {
            roots.push(
                std::fs::canonicalize(site)
                    .map_err(|_| "cannot resolve Python package directory")?,
            );
            found = true;
        }
    }
    if !found {
        return Err(
            "Python runtime not proven: Semgrep site-packages unavailable; sensor not run".into(),
        );
    }
    roots.sort();
    roots.dedup();
    Ok(roots)
}

fn validate_sensor_grants(
    grants: &[PathBuf],
    homes: &[PathBuf],
    target: &Path,
    artifacts: &Path,
) -> Result<(), String> {
    let normalize = |p: &Path| {
        let p = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        if cfg!(windows) {
            PathBuf::from(mxc_path(&p).to_lowercase())
        } else {
            p
        }
    };
    let mut shared: Vec<PathBuf> = ["APPDATA", "LOCALAPPDATA", "XDG_DATA_HOME"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .collect();
    let mut secrets: Vec<PathBuf> = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .into_iter()
        .collect();
    if cfg!(target_os = "macos") {
        secrets.extend([
            PathBuf::from("/Library/Keychains"),
            PathBuf::from("/System/Library/Keychains"),
        ]);
    }
    for home in homes {
        for sub in [
            ".ssh",
            ".aws",
            ".config",
            ".gnupg",
            ".azure",
            ".kube",
            ".docker",
            "Library/Keychains",
            "AppData/Roaming/Microsoft/Credentials",
            "AppData/Roaming/Microsoft/Protect",
            "AppData/Local/Microsoft/Credentials",
            "AppData/Local/Microsoft/Vault",
        ] {
            secrets.push(home.join(sub));
        }
        shared.push(home.join(".local"));
        shared.extend(
            [
                ".local/share",
                ".local/state",
                ".cache",
                "Library",
                "AppData",
                "Application Data",
                "Documents",
                "Desktop",
                "Downloads",
            ]
            .map(|sub| home.join(sub)),
        );
    }
    for grant in grants {
        let normalized = normalize(grant);
        if homes.iter().any(|h| normalize(h).starts_with(&normalized)) {
            return Err("sensor runtime grant exposes HOME or user profile; sensor not run".into());
        }
        if secrets.iter().any(|p| {
            let secret = normalize(p);
            normalized.starts_with(&secret) || secret.starts_with(&normalized)
        }) {
            return Err("sensor runtime grant exposes a secret location; sensor not run".into());
        }
        // Refuse each shared root and its ancestors. Descendants are permitted
        // only when selected explicitly by the caller (rules/database) or
        // verified by Python discovery or a dedicated macOS bootstrap base.
        if shared.iter().any(|p| normalize(p).starts_with(&normalized)) {
            return Err(
                "sensor runtime grant exposes a shared user-data prefix; sensor not run".into(),
            );
        }
        if overlapping_root(target, std::slice::from_ref(grant)).is_some()
            || overlapping_root(artifacts, std::slice::from_ref(grant)).is_some()
        {
            return Err(
                "sensor runtime grant overlaps original target or artifacts; sensor not run".into(),
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn runtime_grants_refuse_profiles_targets_artifacts_and_aliases() {
        let root = std::env::temp_dir().join(format!(
            "omgs-runtime-{}",
            &platform::random_nonce().unwrap()[..16]
        ));
        std::fs::create_dir_all(root.join("home/bin")).unwrap();
        std::fs::create_dir_all(root.join("profile")).unwrap();
        std::fs::create_dir_all(root.join("target/src")).unwrap();
        std::fs::create_dir_all(root.join("run")).unwrap();
        let _cleanup = Scratch(root.clone());
        let homes = vec![root.join("home"), root.join("profile")];
        let check = |grant: PathBuf| {
            validate_sensor_grants(&[grant], &homes, &root.join("target"), &root.join("run"))
        };
        for grant in [
            &root,
            &homes[0],
            &homes[1],
            &root.join("target"),
            &root.join("target/src"),
            &root.join("run"),
        ] {
            assert!(check(grant.clone()).is_err(), "{}", grant.display());
        }
        assert!(check(root.join("home/bin")).is_ok());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&homes[0], root.join("alias")).unwrap();
            assert!(check(root.join("alias")).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn bootstrap_requires_a_dedicated_versioned_install_without_aliases() {
        use std::fs;
        use std::os::unix::fs::symlink;
        let temp = std::env::temp_dir().join(platform::random_nonce().unwrap());
        fs::create_dir(&temp).unwrap();
        let _cleanup = Scratch(temp.clone());
        let root = fs::canonicalize(temp).unwrap();
        for path in ["/", "/usr", "/usr/local", "/opt/homebrew", "/opt/local"] {
            assert!(python_bootstrap(&Path::new(path).join("bin/python3.13")).is_none());
        }
        for layout in [
            "python3.13",
            "cpython-3.13.16-macos-aarch64-none",
            "Python.framework/Versions/3.13",
            "Python3.framework/Versions/3.13",
            "shared",
        ] {
            let base = root.join(layout);
            let exe = base.join("bin/python3.13");
            let lib = base.join("lib/python3.13");
            fs::create_dir_all(base.join("bin")).unwrap();
            fs::write(&exe, "").unwrap();
            assert!(python_bootstrap(&exe).is_none());
            fs::create_dir_all(lib.join("encodings")).unwrap();
            fs::write(lib.join("os.py"), "").unwrap();
            assert!(python_bootstrap(&exe).is_none());
            fs::write(lib.join("encodings/__init__.py"), "").unwrap();
            if layout == "shared" {
                assert!(python_bootstrap(&exe).is_none());
                continue;
            }
            assert_eq!(python_bootstrap(&exe), Some((base.as_path(), "3.13")));
            fs::rename(lib.join("os.py"), base.join("other")).unwrap();
            symlink(base.join("other"), lib.join("os.py")).unwrap();
            assert!(python_bootstrap(&exe).is_none());
        }
    }

    #[test]
    fn session_advice_requires_specific_failure_evidence() {
        let panic = "panic: Failed to load user32: private details";
        let go = |code, stderr| session_advice(true, true, false, code, "", Some(stderr));
        let semgrep = |out, err| session_advice(true, false, true, -1066598274, out, err);
        let definite = go(2, panic);
        assert!(definite.contains("cannot run this scanner"));
        assert!(!definite.contains("private details"));
        assert_eq!(
            session_advice(true, false, true, -1073741502, "", None),
            definite
        );
        assert!(semgrep("", Some("")).contains("may be the cause"));
        assert_eq!(session_advice(true, false, true, 1, "", Some("")), "");
        assert_eq!(session_advice(false, true, false, 2, "", Some(panic)), "");
        assert_eq!(
            session_advice(false, false, true, -1066598274, "", Some("")),
            ""
        );
        assert_eq!(
            session_advice(true, false, false, -1073741502, "", Some(panic)),
            ""
        );
        assert_eq!(session_advice(true, true, false, 2, panic, Some("")), "");
        assert_eq!(go(2, "configuration error"), "");
        assert_eq!(go(1, panic), "");
        assert_eq!(semgrep("malformed", Some("")), "");
        assert_eq!(semgrep("", Some("invalid rule")), "");
        assert_eq!(semgrep("", None), "");
    }

    #[cfg(windows)]
    #[test]
    fn windows_launcher_keeps_interpreter_and_config_for_scan() {
        use std::fs;
        let root = std::env::temp_dir().join(platform::random_nonce().unwrap());
        let _cleanup = Scratch(root.clone());
        let scripts = root.join("Scripts");
        fs::create_dir_all(&scripts).unwrap();
        let exe = scripts.join("semgrep.exe");
        let python = scripts.join("python.exe");
        let config = root.join("pyvenv.cfg");
        for file in [&exe, &python, &config] {
            fs::write(file, "").unwrap();
        }
        let exe = fs::canonicalize(exe).unwrap();
        let fallback = exe.with_file_name("pysemgrep.exe");
        let runtime = scanner_runtime_roots(&exe, true).unwrap();
        assert!(!runtime.roots.contains(&fallback));
        fs::write(&fallback, "").unwrap();
        let runtime = scanner_runtime_roots(&exe, true).unwrap();
        for file in [exe, python, config, fallback] {
            assert!(runtime.roots.contains(&fs::canonicalize(file).unwrap()));
        }
    }

    #[test]
    fn windows_bootstrap_requires_a_canonical_matching_cpython_layout() {
        use std::fs;
        let temp = std::env::temp_dir().join(platform::random_nonce().unwrap());
        fs::create_dir(&temp).unwrap();
        let _cleanup = Scratch(temp.clone());
        let root = fs::canonicalize(temp).unwrap();
        let base = root.join("Python314");
        let lib = base.join("Lib");
        let encodings = lib.join("encodings");
        fs::create_dir_all(&encodings).unwrap();
        let exe = base.join("python.exe");
        let config = format!("home = {}\nversion = 3.14.7", mxc_path(&base));
        let bootstrap = |cfg: &str| windows_python_bootstrap(cfg.as_bytes());
        let files = [
            exe.clone(),
            base.join("python314.dll"),
            lib.join("os.py"),
            encodings.join("__init__.py"),
        ];
        fs::write(base.join("python313.dll"), "").unwrap();
        for file in &files {
            fs::write(file, "").unwrap();
        }
        let expected = Some((base.clone(), "3.14".to_owned()));
        assert_eq!(bootstrap(&config), expected);
        #[cfg(windows)]
        {
            for unc in [
                r"\\localhost\C$\repo\Python314",
                r"\\?\UNC\localhost\C$\repo\Python314",
            ] {
                assert!(bootstrap(&format!("home = {unc}\nversion = 3.14")).is_none());
            }
            let home =
                |path: &Path| bootstrap(&format!("home = {}\nversion = 3.14", path.display()));
            assert_eq!(home(&base), expected);
            // The verbatim parent exists literally, but MXC receives an ordinary Win32 path.
            let dotted = root.join("repo.").join("Python314");
            fs::create_dir(dotted.parent().unwrap()).unwrap();
            fs::rename(&base, &dotted).unwrap();
            assert!(dotted.join("python.exe").is_file());
            assert!(home(&dotted).is_none());
            fs::rename(&dotted, &base).unwrap();
            let spelling = mxc_path(&base).to_ascii_lowercase().replace('\\', "/");
            assert_eq!(
                bootstrap(&format!("home = {spelling}/\nversion = 3.14")),
                expected
            );
        }
        for bad in [
            "version = 3.14".into(),
            "home = Python314\nversion = 3.14".into(),
            format!("{config}\nHOME = other"),
            format!("{config}\nversion = 3.14"),
            config.replace("3.14.7", "3.13"),
            config.replace("3.14.7", "3.x"),
            config.replace("Python314", "Python314/../Python314"),
        ] {
            assert!(bootstrap(&bad).is_none(), "{bad}");
        }
        for file in &files {
            let other = root.join("other");
            fs::rename(file, &other).unwrap();
            assert!(bootstrap(&config).is_none());
            fs::hard_link(&other, file).unwrap();
            assert!(bootstrap(&config).is_none());
            fs::remove_file(other).unwrap();
        }
        for dir in [&lib, &encodings, &base] {
            let other = root.join("other");
            fs::rename(dir, &other).unwrap();
            link_dir(&other, dir).unwrap();
            assert!(bootstrap(&config).is_none());
            #[cfg(unix)]
            fs::remove_file(dir).unwrap();
            #[cfg(windows)]
            fs::remove_dir(dir).unwrap();
            fs::rename(other, dir).unwrap();
        }
        let shared = root.join("shared");
        fs::rename(base, &shared).unwrap();
        assert!(bootstrap(&format!("home = {}\nversion = 3.14", shared.display())).is_none());
    }

    #[test]
    fn bootstrap_must_match_discovered_base_and_venv_version() {
        let root = std::env::temp_dir().join(platform::random_nonce().unwrap());
        let _cleanup = Scratch(root.clone());
        let venv = root.join("venv");
        let site = venv.join("lib/python3.13/site-packages");
        std::fs::create_dir_all(site.join("semgrep")).unwrap();
        let base = std::fs::canonicalize(&root).unwrap();
        let data = serde_json::json!({"base":base, "prefix":base, "sites":[]});
        let config = venv.join("pyvenv.cfg");
        std::fs::write(&config, "version_info = 3.13.1").unwrap();
        let grants = |path: &Path, version: &str| {
            python_grants_from_discovery(&data, Some(&venv), Some((path, version)))
        };
        let roots = grants(&base, "3.13").unwrap();
        assert_eq!(roots.len(), 3);
        assert!(roots.contains(&base));
        assert!(roots.contains(&std::fs::canonicalize(site).unwrap()));
        assert!(grants(&venv, "3.13").is_err());
        assert!(grants(&base, "3.12").is_err());
        for suffix in ["", "\nversion = 3.13.16"] {
            std::fs::write(&config, format!("version_info = 3.13.16.final.0{suffix}")).unwrap();
            assert!(grants(&base, "3.13").is_ok());
        }
        std::fs::write(config, "version = 3.13.1\nversion_info = 3.12.1").unwrap();
        assert!(grants(&base, "3.13").is_err());
    }

    #[test]
    fn python_discovery_grants_only_reported_prefixes_and_tool_site() {
        let root = std::env::temp_dir().join(format!(
            "omgs-python-{}",
            &platform::random_nonce().unwrap()[..16]
        ));
        let _cleanup = Scratch(root.clone());
        let home = root.join("home");
        let base = root.join("python");
        let venv = home.join("venv");
        let site = home.join(".local/lib/python3.13/site-packages");
        let unrelated = home.join("other/site-packages");
        for path in [&base, &venv, &site.join("semgrep"), &unrelated] {
            std::fs::create_dir_all(path).unwrap();
        }
        std::fs::write(venv.join("pyvenv.cfg"), "version = 3.13.2\n").unwrap();
        let discovery = serde_json::json!({
            "base": base, "prefix": base, "sites": [site, unrelated]
        });
        let grants = python_grants_from_discovery(&discovery, Some(&venv), None).unwrap();
        assert_eq!(grants.len(), 3);
        for path in [&base, &venv, &site] {
            assert!(grants.contains(&std::fs::canonicalize(path).unwrap()));
        }
        validate_sensor_grants(
            &grants,
            std::slice::from_ref(&home),
            &root.join("target"),
            &root.join("run"),
        )
        .unwrap();
        // Public installation metadata is accepted, but aliases cannot turn
        // a private file into a readable bootstrap grant.
        let config = venv.join("pyvenv.cfg");
        let alias = root.join("config-alias");
        std::fs::rename(&config, &alias).unwrap();
        std::fs::hard_link(&alias, &config).unwrap();
        assert!(python_grants_from_discovery(&discovery, Some(&venv), None).is_err());
        for path in [
            home.join(".local"),
            home.join(".local/share"),
            home.join("Library"),
            home.join("AppData"),
        ] {
            std::fs::create_dir_all(&path).unwrap();
            let reason = validate_sensor_grants(
                &[path],
                std::slice::from_ref(&home),
                &root.join("target"),
                &root.join("run"),
            )
            .unwrap_err();
            // Library and AppData also contain denylisted secret locations.
            assert!(
                reason.contains("shared user-data") || reason.contains("secret location"),
                "{reason}"
            );
        }
        for sub in [".ssh", ".aws", ".config", "Library/Keychains"] {
            let secret = home.join(sub);
            std::fs::create_dir_all(secret.join("site-packages/semgrep")).unwrap();
            for path in [&secret, &secret.join("site-packages")] {
                assert!(validate_sensor_grants(
                    std::slice::from_ref(path),
                    std::slice::from_ref(&home),
                    &root.join("target"),
                    &root.join("run")
                )
                .unwrap_err()
                .contains("secret location"));
            }
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(home.join(".ssh"), root.join("alias")).unwrap();
            assert!(validate_sensor_grants(
                &[root.join("alias")],
                &[home],
                &root.join("target"),
                &root.join("run")
            )
            .is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn bin_and_scripts_names_never_prove_a_python_prefix() {
        let root = std::env::temp_dir().join(format!(
            "omgs-python-prefix-{}",
            &platform::random_nonce().unwrap()[..16]
        ));
        let _cleanup = Scratch(root.clone());
        for dir in ["home/.local/bin", "home/Scripts"] {
            let bin = root.join(dir);
            std::fs::create_dir_all(&bin).unwrap();
            let interpreter = bin.join("python3");
            std::fs::write(&interpreter, "native fixture").unwrap();
            let scanner = bin.join("semgrep");
            std::fs::write(&scanner, format!("#!{}\n", interpreter.display())).unwrap();
            let runtime = scanner_runtime_roots(&scanner, true).unwrap();
            assert_eq!(
                runtime.roots,
                vec![scanner, std::fs::canonicalize(interpreter).unwrap()]
            );
            assert!(runtime.python.unwrap().venv.is_none());
            let prefix = bin.parent().unwrap();
            std::fs::write(prefix.join("pyvenv.cfg"), "version = 3.13.2\n").unwrap();
            let proven = scanner_runtime_roots(&bin.join("semgrep"), true).unwrap();
            assert_eq!(proven.python.unwrap().venv.as_deref(), Some(prefix));
            assert!(proven.roots.iter().all(|p| p.is_file()));
        }
        let interpreter = root.join("python3");
        std::fs::write(&interpreter, "native fixture").unwrap();
        let prefix = root.join("home/unrelated");
        std::fs::create_dir_all(prefix.join("bin")).unwrap();
        std::fs::write(prefix.join("pyvenv.cfg"), "version = 3.13.2\n").unwrap();
        let scanner = prefix.join("bin/semgrep");
        std::fs::write(&scanner, format!("#!{}\n", interpreter.display())).unwrap();
        let runtime = scanner_runtime_roots(&scanner, true).unwrap();
        assert!(runtime.python.unwrap().venv.is_none());
        assert!(!runtime.roots.contains(&prefix));
    }
}

#[cfg(test)]
mod bounded_input_tests {
    use super::*;
    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn t47_source_stages_before_assets_and_skips_keep_bounded_reasons() {
        let root = crate::platform::temp_root()
            .unwrap()
            .join(format!("omgs-input-{}", platform::random_nonce().unwrap()));
        let _cleanup = Temp(root.clone());
        let input = root.join("input");
        let dest = root.join("dest");
        std::fs::create_dir_all(input.join("public")).unwrap();
        std::fs::create_dir_all(&dest).unwrap();
        std::fs::write(input.join("public/a.png"), b"image").unwrap();
        std::fs::write(input.join("public/z.ts"), b"export const decision = true;").unwrap();
        let mut budget = InputBudget {
            staged: 9999,
            ..Default::default()
        };
        copy_input(
            &Scope::whole(&input).unwrap(),
            Path::new(""),
            &dest,
            &mut budget,
        )
        .unwrap();
        assert!(dest.join("public/z.ts").is_file());
        assert!(!dest.join("public/a.png").exists());
        let skipped: serde_json::Value = serde_json::from_str(&budget.manifest[0]).unwrap();
        assert_eq!(skipped["path"], "public/a.png");
        assert_eq!(skipped["reason"], "staged file limit");
        for n in 0..200 {
            budget.skip(Path::new(&format!("public/{n}.png")), "file byte limit");
        }
        assert_eq!(budget.skipped, 201);
        assert_eq!(budget.manifest.len(), 128);
        let mut full = InputBudget {
            entries: 100000,
            ..Default::default()
        };
        inventory_input(
            &Scope::whole(&input).unwrap(),
            Path::new("public"),
            &mut full,
            &mut Vec::new(),
        )
        .unwrap();
        assert!(full.manifest[0].contains("subtree unenumerated"));
        assert!(full.manifest[0].contains("public"));
    }
    #[cfg(unix)]
    #[test]
    fn t47_links_have_path_reasons_without_following_them() {
        let root = crate::platform::temp_root().unwrap().join(format!(
            "omgs-link-input-{}",
            platform::random_nonce().unwrap()
        ));
        let _cleanup = Temp(root.clone());
        std::fs::create_dir_all(root.join("input")).unwrap();
        std::fs::create_dir_all(root.join("dest")).unwrap();
        std::os::unix::fs::symlink("/never/read", root.join("input/link")).unwrap();
        let mut budget = InputBudget::default();
        copy_input(
            &Scope::whole(&root.join("input")).unwrap(),
            Path::new(""),
            &root.join("dest"),
            &mut budget,
        )
        .unwrap();
        assert_eq!(budget.skipped, 1);
        assert!(budget.manifest[0].contains("link; not followed"));
        assert_eq!(std::fs::read_dir(root.join("dest")).unwrap().count(), 0);
    }
}

#[cfg(test)]
mod semgrep_input_tests {
    use super::*;
    fn fixture() -> PathBuf {
        let root = crate::platform::temp_root()
            .unwrap()
            .join(platform::random_nonce().unwrap());
        std::fs::create_dir(&root).unwrap();
        root
    }
    #[test]
    fn batch_ceiling_preserves_first_party_sources() {
        let root = fixture();
        let scope = Scope::whole(&root).unwrap();
        let mut files: Vec<_> = (0..6200)
            .map(|i| InputFile::new(&scope, format!("{i}.json").into(), 0))
            .collect();
        files.push(InputFile::new(&scope, "vendor/a.js".into(), 0));
        files.push(InputFile::new(&scope, "src/z.ts".into(), 0));
        let plan = batches(files);
        assert!(plan.len() > MAX_BATCHES);
        assert_eq!(plan[0][0], PathBuf::from("src/z.ts"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn deadline_aborts_staging() {
        let root = fixture();
        let scope = Scope::whole(&root).unwrap();
        std::fs::write(root.join("a.ts"), "fixture").unwrap();
        let _deadline = supervise::Deadline::after(std::time::Duration::ZERO);
        let reason = prepare_input(&scope, &root.join("dest"), true, &[], true, &mut Vec::new())
            .unwrap_err();
        assert!(reason.contains("interrupted"), "{reason}");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn staging_gaps_survive_run_and_cleanup_errors() {
        let root = fixture();
        let input = root.join("input");
        std::fs::create_dir_all(input.join(".semgrepignore")).unwrap();
        std::fs::write(input.join(".semgrepignore/a.ts"), "fixture").unwrap();
        std::fs::write(input.join("large.ts"), vec![0; 1_000_001]).unwrap();
        std::os::unix::fs::symlink("missing", input.join("link")).unwrap();
        let scope = Scope::whole(&input).unwrap();
        for (i, (run, cleanup)) in [
            (Err("run error".into()), Ok(())),
            (Ok(()), Err("cleanup".into())),
            (Err("run error".into()), Err("cleanup".into())),
        ]
        .into_iter()
        .enumerate()
        {
            let dest = root.join(i.to_string());
            std::fs::create_dir(&dest).unwrap();
            let mut gaps = Vec::new();
            prepare_input(&scope, &dest, true, &[".semgrepignore"], true, &mut gaps).unwrap();
            let error = finish_scan(run, cleanup, &mut gaps, true).unwrap_err();
            if i == 2 {
                assert!(gaps.iter().any(|g| g == "partial results; run error"));
            }
            assert!(error.contains(if i == 0 {
                "run error"
            } else {
                "cleanup failed"
            }));
            for reason in [
                "link; not followed",
                "large.ts",
                "exceed Semgrep",
                ".semgrepignore",
            ] {
                assert_eq!(
                    gaps.iter().filter(|g| g.contains(reason)).count(),
                    1,
                    "{gaps:?}"
                );
            }
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn deterministic_batches_at_byte_and_count_limits() {
        let root = fixture();
        let scope = Scope::whole(&root).unwrap();
        let mut files: Vec<_> = (0..BATCH_FILES)
            .map(|i| {
                InputFile::new(
                    &scope,
                    format!("{i:04}.rs").into(),
                    BATCH_BYTES / BATCH_FILES as u64,
                )
            })
            .collect();
        assert_eq!(batches(files.clone()).len(), 1);
        files[0].size += 1;
        assert_eq!(batches(files.clone())[1], [PathBuf::from("0511.rs")]);
        files[0].size -= 1;
        files.push(InputFile::new(&scope, "z.JS".into(), 0));
        let plan = batches(files.clone());
        assert_eq!(plan[0][0], PathBuf::from("z.JS"));
        assert_eq!(plan[1], [PathBuf::from("0511.rs")]);
        files.reverse();
        assert_eq!(batches(files), plan);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn t47_semgrep_size_skips_retain_the_source_identity() {
        let root = crate::platform::temp_root().unwrap().join(format!(
            "omgs-semgrep-bound-{}",
            platform::random_nonce().unwrap()
        ));
        let input = root.join("input");
        let dest = root.join("dest");
        std::fs::create_dir_all(&input).unwrap();
        std::fs::create_dir_all(&dest).unwrap();
        std::fs::write(
            input.join("large.ts"),
            vec![b' '; crate::sensors::SEMGREP_MAX_TARGET_BYTES + 1],
        )
        .unwrap();
        let mut budget = InputBudget {
            semgrep: true,
            ..Default::default()
        };
        copy_input(
            &Scope::whole(&input).unwrap(),
            Path::new(""),
            &dest,
            &mut budget,
        )
        .unwrap();
        assert!(dest.join("large.ts").is_file());
        assert_eq!(budget.skipped, 1);
        assert_eq!(budget.semgrep_oversized, 1);
        assert!(budget.manifest[0].contains("large.ts"));
        assert!(budget.manifest[0].contains("Semgrep target byte limit"));
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
#[test]
fn scope_filters_sensor_and_proof_copies_before_descent() {
    use crate::proof_inputs::{manifest, scoped_manifest, Selection};
    use std::fs;
    let d = crate::platform::temp_root()
        .unwrap()
        .join(platform::random_nonce().unwrap());
    let root = d.join("input");
    fs::create_dir_all(root.join("src/private")).unwrap();
    let root = fs::canonicalize(root).unwrap();
    fs::create_dir(root.join(".git")).unwrap();
    fs::create_dir(root.join("src/.git")).unwrap();
    for p in [
        "src/private/hidden",
        ".git/objects",
        "src/.git/object",
        "src/open",
        "other",
    ] {
        fs::write(root.join(p), p).unwrap()
    }
    fs::hard_link(root.join("other"), root.join("src/alias")).unwrap();
    let whole = Scope::whole(&root).unwrap();
    let all = manifest(&root, None).unwrap();
    assert_eq!(all, scoped_manifest(&whole, None).unwrap());
    let mut spec = whole.spec().clone();
    spec.include = vec![crate::contract::Rule::Path { path: "src".into() }];
    spec.exclude = vec![crate::contract::Rule::Path {
        path: "src/private".into(),
    }];
    let scope = Scope::pin(&root, spec).unwrap();
    assert!(scope.inventory(Path::new("src/alias"), 64).is_err());
    assert!(scope.read("src/alias").is_err());
    assert_eq!(
        scope.hash("src/alias").unwrap(),
        crate::sha256::digest(b"other")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(root.join("src/private"), fs::Permissions::from_mode(0o000)).unwrap();
    }
    let sensor = d.join("sensor");
    let proof = d.join("proof");
    let selected = d.join("selected");
    copy_input(&scope, Path::new(""), &sensor, &mut InputBudget::default()).unwrap();
    super::copy_scoped(&scope, &proof).unwrap();
    let selection = Selection {
        version: 1,
        paths: vec!["src".into()],
    };
    super::copy_selection(&scope, &selected, &selection).unwrap();
    for dest in [&proof, &sensor, &selected] {
        assert_eq!(fs::read(dest.join("src/open")).unwrap(), b"src/open");
        for p in ["src/private", ".git", "src/.git", "other"] {
            assert!(!dest.join(p).exists())
        }
    }
    assert!(!sensor.join("src/alias").exists());
    assert_eq!(fs::read(proof.join("src/alias")).unwrap(), b"other");
    assert_eq!(
        scoped_manifest(&scope, None).unwrap(),
        manifest(&proof, None).unwrap()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(root.join("src/private"), fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::remove_dir_all(d).unwrap()
}
