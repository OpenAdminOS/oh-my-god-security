use std::io::{self, Read};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Limits {
    pub wall_ms: u64,
    pub cpu_secs: Option<u64>,
    pub file_size_bytes: Option<u64>,
    pub open_files: Option<u64>,
    pub memory_bytes: Option<u64>,
    pub tasks: Option<u64>,
    pub output_cap_bytes: usize,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct MacOwnership {
    pub grants: Vec<PathBuf>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Survivor {
    pub pid: i32,
    pub command: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Supervised {
    pub exit_code: Option<i32>,
    /// Executor status is independent of the wrapper-reported workload status.
    pub executor_exit_code: Option<i32>,
    pub command_started: bool,
    pub command_finished: bool,
    pub test_reachable: Option<bool>,
    pub boundary_marker_seen: bool,
    pub authorized_control_seen: bool,
    pub marker_observations: Vec<crate::proof::MarkerObservation>,
    pub stream_bytes: [u64; 2],
    pub retained_stream_bytes: [u64; 2],
    pub decoded_capture_bytes: u64,
    pub enumerate_rejected: bool,
    pub success: bool,
    pub timed_out: bool,
    pub executor_error: bool,
    pub killed: bool,
    pub interrupted: bool,
    pub duration_ms: u64,
    pub output: String,
    pub stdout: String,
    /// Exact captured stdout, including non-UTF-8 Git blobs.
    pub stdout_bytes: Vec<u8>,
    pub output_bytes_total: u64,
    pub capture_complete: bool,
    /// Every group signal, reap and survivor scan succeeded. False means the
    /// run cannot vouch that nothing it started is still running.
    pub cleanup_complete: bool,
    pub survivors: Vec<Survivor>,
    pub enforced: Vec<String>,
    pub notes: Vec<String>,
}

const POLL: Duration = Duration::from_millis(10);
#[cfg(unix)]
const TERM_GRACE: Duration = Duration::from_millis(150);
const DRAIN: Duration = Duration::from_secs(2);

#[cfg(unix)]
pub mod interruption {
    use super::*;
    use std::sync::atomic::AtomicI32;
    use std::sync::{Mutex, MutexGuard};

    static SIGNAL: AtomicI32 = AtomicI32::new(0);
    static LOCK: Mutex<()> = Mutex::new(());
    thread_local! { static DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

    extern "C" fn handler(number: libc::c_int) {
        SIGNAL.store(number, Ordering::Relaxed);
    }

    pub fn pending() -> bool {
        DEPTH.with(|d| d.get() != 0) && SIGNAL.load(Ordering::Relaxed) != 0
    }

    pub struct Guard {
        previous: Vec<(libc::c_int, libc::sigaction)>,
        _lock: Option<MutexGuard<'static, ()>>,
    }

    impl Guard {
        pub fn install() -> io::Result<Self> {
            if DEPTH.with(|d| d.get() != 0) {
                DEPTH.with(|d| d.set(d.get() + 1));
                return Ok(Self {
                    previous: Vec::new(),
                    _lock: None,
                });
            }
            let lock = LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
            let mut guard = Self {
                previous: Vec::new(),
                _lock: Some(lock),
            };
            DEPTH.with(|d| d.set(1));
            SIGNAL.store(0, Ordering::Relaxed);
            for number in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
                // SAFETY: zero is a valid initial sigaction before its fields are set.
                let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
                // SAFETY: sigaction fills this initialized writable structure.
                let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
                action.sa_sigaction = handler as *const () as usize;
                // SAFETY: sa_mask is a valid writable signal set.
                unsafe { libc::sigemptyset(&mut action.sa_mask) };
                // SAFETY: both structures live through the call; handler only stores an atomic.
                if unsafe { libc::sigaction(number, &action, &mut old) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                guard.previous.push((number, old));
            }
            Ok(guard)
        }
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            DEPTH.with(|d| d.set(d.get() - 1));
            for (number, old) in &self.previous {
                // SAFETY: old is the saved action for this signal, protected by LOCK.
                unsafe { libc::sigaction(*number, old, std::ptr::null_mut()) };
            }
        }
    }
}

#[cfg(windows)]
pub mod interruption {
    use super::*;
    use std::sync::{Mutex, MutexGuard};
    static SIGNAL: AtomicBool = AtomicBool::new(false);
    static LOCK: Mutex<()> = Mutex::new(());
    thread_local! { static DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetConsoleCtrlHandler(
            handler: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
        fn GetConsoleCP() -> u32;
        fn AllocConsole() -> i32;
        fn FreeConsole() -> i32;
        fn GenerateConsoleCtrlEvent(event: u32, group: u32) -> i32;
    }
    unsafe extern "system" fn handler(event: u32) -> i32 {
        if matches!(event, 0 | 1 | 2 | 5 | 6) {
            SIGNAL.store(true, Ordering::Relaxed);
            1
        } else {
            0
        }
    }
    pub fn pending() -> bool {
        DEPTH.with(|d| d.get() != 0) && SIGNAL.load(Ordering::Relaxed)
    }
    pub struct Guard {
        _lock: Option<MutexGuard<'static, ()>>,
        allocated: bool,
    }
    impl Guard {
        pub fn install() -> io::Result<Self> {
            if DEPTH.with(|d| d.get() != 0) {
                DEPTH.with(|d| d.set(d.get() + 1));
                return Ok(Self {
                    _lock: None,
                    allocated: false,
                });
            }
            let lock = LOCK.lock().unwrap_or_else(|p| p.into_inner());
            // SSH and CI can lack a console; the executor must share one for Ctrl+Break.
            let allocated = unsafe { GetConsoleCP() == 0 };
            if allocated && unsafe { AllocConsole() } == 0 {
                return Err(io::Error::last_os_error());
            }
            if unsafe { SetConsoleCtrlHandler(Some(handler), 1) } == 0 {
                let error = io::Error::last_os_error();
                if allocated {
                    unsafe { FreeConsole() };
                }
                return Err(error);
            }
            SIGNAL.store(false, Ordering::Relaxed);
            DEPTH.with(|d| d.set(1));
            Ok(Self {
                _lock: Some(lock),
                allocated,
            })
        }
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            DEPTH.with(|d| d.set(d.get() - 1));
            if self._lock.is_some() {
                unsafe { SetConsoleCtrlHandler(Some(handler), 0) };
                if self.allocated {
                    unsafe { FreeConsole() };
                }
            }
        }
    }
    #[cfg(test)]
    pub(crate) fn request_for_test() {
        SIGNAL.store(true, Ordering::Relaxed);
    }

    pub fn stop(group: u32) -> io::Result<()> {
        if unsafe { GenerateConsoleCtrlEvent(1, group) } == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

// Assign the owner itself before spawning, so children inherit lifetime ownership
// from creation, including descendants in MXC's nested job. The unnamed handle is
// non-inheritable and retained until process teardown, never closed during a run.
#[cfg(windows)]
mod owner_job {
    use std::ffi::c_void;
    use std::sync::OnceLock;

    #[repr(C)]
    #[derive(Default)]
    struct BasicLimits {
        process_time: i64,
        job_time: i64,
        flags: u32,
        minimum_working_set: usize,
        maximum_working_set: usize,
        active_processes: u32,
        affinity: usize,
        priority: u32,
        scheduling: u32,
    }
    #[repr(C)]
    #[derive(Default)]
    struct ExtendedLimits {
        basic: BasicLimits,
        io_counters: [u64; 6],
        process_memory: usize,
        job_memory: usize,
        peak_process_memory: usize,
        peak_job_memory: usize,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateJobObjectW(attributes: *const c_void, name: *const u16) -> *mut c_void;
        fn SetInformationJobObject(
            job: *mut c_void,
            class: i32,
            info: *const c_void,
            size: u32,
        ) -> i32;
        fn AssignProcessToJobObject(job: *mut c_void, process: *mut c_void) -> i32;
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }

    pub fn ensure() -> Result<(), String> {
        static OWNER: OnceLock<Result<(), String>> = OnceLock::new();
        OWNER
            .get_or_init(|| {
                // Null security attributes make the sole job handle non-inheritable.
                let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
                if job.is_null() {
                    return Err(std::io::Error::last_os_error().to_string());
                }
                let mut limits = ExtendedLimits::default();
                limits.basic.flags = 0x2000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                let configured = unsafe {
                    SetInformationJobObject(
                        job,
                        9,
                        (&limits as *const ExtendedLimits).cast(),
                        std::mem::size_of::<ExtendedLimits>() as u32,
                    )
                };
                if configured == 0
                    || unsafe { AssignProcessToJobObject(job, GetCurrentProcess()) } == 0
                {
                    let error = std::io::Error::last_os_error().to_string();
                    unsafe { CloseHandle(job) };
                    return Err(error);
                }
                // Closing this handle would also kill OMGS. Process teardown closes
                // it even after TerminateProcess, killing all remaining descendants.
                Ok(())
            })
            .clone()
    }
}

thread_local! {
    static DEADLINE: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
}

/// One wall-clock budget shared by preparation and nested executor runs on
/// this thread. Cleanup deliberately keeps its independent bounded grace.
/// The guard cannot move to a different thread.
pub struct Deadline {
    previous: Option<Instant>,
    _thread: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl Deadline {
    pub fn after(budget: Duration) -> Self {
        let end = Instant::now() + budget;
        let previous = DEADLINE.with(|deadline| {
            let previous = deadline.get();
            deadline.set(Some(previous.map_or(end, |old| old.min(end))));
            previous
        });
        Self {
            previous,
            _thread: std::marker::PhantomData,
        }
    }

    pub fn expired() -> bool {
        DEADLINE.with(|deadline| deadline.get().is_some_and(|end| Instant::now() >= end))
    }
}

impl Drop for Deadline {
    fn drop(&mut self) {
        DEADLINE.with(|deadline| deadline.set(self.previous));
    }
}

/// Preparation loops cooperate with the same guard as executor supervision.
pub fn check_interrupted() -> io::Result<()> {
    if Deadline::expired() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "overall operation deadline exceeded",
        ));
    }
    #[cfg(any(unix, windows))]
    if interruption::pending() {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "proof interrupted before execution",
        ));
    }
    Ok(())
}

enum Message {
    Data(usize, Vec<u8>),
    Done(usize, Option<String>),
}

struct Capture {
    streams: [Vec<u8>; 2],
    done: [bool; 2],
    healthy: bool,
    total: u64,
    cap: usize,
    evidence: MarkerScan,
}

#[derive(Default)]
struct MarkerScan {
    nonce: Option<String>,
    expect_marker: Option<String>,
    boundary_marker_seen: bool,
    authorized_control_seen: bool,
    lines: [Vec<u8>; 2],
    overflow: [bool; 2],
    started: bool,
    finished: bool,
    exit_code: Option<i32>,
    test_reachable: Option<bool>,
    invalid: bool,
    enumerate_rejected: bool,
    observations: Vec<crate::proof::MarkerObservation>,
    offsets: [u64; 2],
    line_starts: [u64; 2],
}

impl MarkerScan {
    fn receive(&mut self, stream: usize, bytes: &[u8]) {
        for &byte in bytes {
            self.offsets[stream] += 1;
            if byte == b'\n' {
                self.line(stream);
                self.line_starts[stream] = self.offsets[stream];
            } else if self.lines[stream].len() < 4096 {
                self.lines[stream].push(byte);
            } else {
                self.overflow[stream] = true;
            }
        }
    }

    fn line(&mut self, stream: usize) {
        let bytes = std::mem::take(&mut self.lines[stream]);
        let overflow = std::mem::replace(&mut self.overflow[stream], false);
        if overflow {
            return;
        }
        let line = String::from_utf8_lossy(&bytes);
        let line = line.trim_end_matches('\r');
        if let (Some(marker), Some(nonce)) = (&self.expect_marker, &self.nonce) {
            let boundary = line == crate::proof::boundary_marker(marker, nonce);
            let control = line == crate::proof::control_marker(nonce);
            if (boundary && !self.boundary_marker_seen)
                || (control && !self.authorized_control_seen)
            {
                self.observations.push(crate::proof::MarkerObservation {
                    kind: if boundary { "boundary" } else { "control" }.into(),
                    stream,
                    start: self.line_starts[stream],
                    end: self.line_starts[stream] + line.len() as u64,
                });
            }
            self.boundary_marker_seen |= boundary;
            self.authorized_control_seen |= control;
        }
        let lower = line.to_ascii_lowercase();
        if stream == 1
            && lower.contains("enumeratepaths")
            && (lower.starts_with("request error")
                || lower.starts_with("error:")
                || lower.starts_with("{\"error\":"))
        {
            self.enumerate_rejected = true;
        }
        let Some(nonce) = &self.nonce else { return };
        if line == format!("OMGS_START_{nonce}") {
            self.invalid |= self.started || self.finished;
            self.started = true;
        }
        if let Some(value) = line.strip_prefix(&format!("OMGS_TEST_{nonce}:")) {
            self.invalid |= !self.started || self.finished || self.test_reachable.is_some();
            self.test_reachable = match value {
                "1" => Some(true),
                "0" => Some(false),
                _ => {
                    self.invalid = true;
                    None
                }
            };
        }
        if let Some(code) = line.strip_prefix(&format!("OMGS_END_{nonce}:")) {
            self.invalid |= !self.started || self.finished;
            self.finished = true;
            self.exit_code = code.parse::<i32>().ok();
            self.invalid |= self.exit_code.is_none();
        }
    }
}

impl Capture {
    fn receive(&mut self, message: Message, notes: &mut Vec<String>) {
        match message {
            Message::Data(stream, bytes) => {
                self.evidence.receive(stream, &bytes);
                self.total = self.total.saturating_add(bytes.len() as u64);
                // Retain the stdout prefix first, irrespective of reader scheduling.
                let available = if stream == 0 {
                    self.cap.saturating_sub(self.streams[0].len())
                } else {
                    self.cap
                        .saturating_sub(self.streams[0].len())
                        .saturating_sub(self.streams[1].len())
                };
                let keep = available.min(bytes.len());
                if self.streams[stream].try_reserve(keep).is_ok() {
                    self.streams[stream].extend_from_slice(&bytes[..keep]);
                } else {
                    if self.healthy {
                        notes.push("output capture allocation failed".into());
                    }
                    self.healthy = false;
                }
                if stream == 0 {
                    let remaining = self.cap.saturating_sub(self.streams[0].len());
                    self.streams[1].truncate(remaining);
                }
            }
            Message::Done(stream, error) => {
                self.done[stream] = true;
                if let Some(error) = error {
                    self.healthy = false;
                    notes.push(format!("output stream {stream}: {error}"));
                }
            }
        }
    }

    fn drain(&mut self, rx: &mpsc::Receiver<Message>, notes: &mut Vec<String>) {
        // A busy writer must not starve the wall clock check.
        for _ in 0..64 {
            match rx.try_recv() {
                Ok(message) => self.receive(message, notes),
                Err(_) => break,
            }
        }
    }

    fn text(mut self) -> (String, u64) {
        let mut bytes = std::mem::take(&mut self.streams[0]);
        bytes.extend_from_slice(&self.streams[1]);
        let mut text = String::from_utf8_lossy(&bytes).into_owned();
        let decoded_bytes = text.len() as u64;
        let mut end = self.cap.min(text.len());
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        (text, decoded_bytes)
    }
}

fn reader<R: Read + Send + 'static>(
    mut pipe: R,
    stream: usize,
    tx: mpsc::SyncSender<Message>,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    std::thread::Builder::new()
        .name(format!("omgs-capture-{stream}"))
        .spawn(move || {
            let mut buffer = [0u8; 8192];
            let error = loop {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                match pipe.read(&mut buffer) {
                    Ok(0) => break None,
                    Ok(n) => {
                        if tx
                            .send(Message::Data(stream, buffer[..n].to_vec()))
                            .is_err()
                        {
                            return;
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(POLL);
                    }
                    Err(error) => break Some(error.to_string()),
                }
            };
            let _ = tx.send(Message::Done(stream, error));
        })
        .map(|_| ())
}

// Ignore HOME, TMPDIR and OMGS_HOME: each may point into a readable grant.
// Darwin supplies a per-user directory that the pinned Seatbelt baseline denies.
#[cfg(target_os = "macos")]
pub(crate) fn capture_root() -> io::Result<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let mut bytes = vec![0u8; 4096];
    // SAFETY: confstr writes at most the supplied buffer length.
    let size = unsafe {
        libc::confstr(
            libc::_CS_DARWIN_USER_TEMP_DIR,
            bytes.as_mut_ptr().cast(),
            bytes.len(),
        )
    };
    if size == 0 || size > bytes.len() {
        return Err(io::Error::other(
            "Darwin private temp directory unavailable",
        ));
    }
    let base = std::fs::canonicalize(std::path::Path::new(std::ffi::OsStr::from_bytes(
        &bytes[..size - 1],
    )))?;
    // This allowlist excludes every baseline-readable root, including /opt and
    // /usr/local, and fails closed if Darwin changes its directory layout.
    if !base.starts_with("/private/var/folders") {
        return Err(io::Error::other(
            "Darwin private temp directory is outside /private/var/folders",
        ));
    }
    capture_root_with(&base, &mut crate::tcc::admit_path)
}

#[cfg(target_os = "macos")]
fn capture_root_with(
    base: &std::path::Path,
    admit: &mut impl FnMut(&std::path::Path) -> io::Result<()>,
) -> io::Result<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    admit(base)?;
    let dir = base.join("omgs-capture");
    admit(&dir)?;
    match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    admit(&dir)?;
    let meta = std::fs::symlink_metadata(&dir)?;
    // SAFETY: geteuid has no preconditions.
    if !meta.is_dir()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o777 != 0o700
        || std::fs::canonicalize(&dir)? != dir
    {
        return Err(io::Error::other(
            "unsafe capture directory ownership, mode or canonical location",
        ));
    }
    Ok(dir)
}

#[cfg(target_os = "macos")]
pub(crate) fn validate_capture_grants(
    root: &std::path::Path,
    grants: &[PathBuf],
) -> io::Result<()> {
    for grant in grants {
        let grant = std::fs::canonicalize(grant)?;
        if crate::tcc::overlaps(root, &grant) {
            return Err(io::Error::other(format!(
                "capture directory overlaps sandbox grant {}",
                grant.display()
            )));
        }
    }
    Ok(())
}

/// Capture names are chosen before submission, never invented by the anchor.
#[cfg(target_os = "macos")]
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CapturePlan {
    root: PathBuf,
    directories: [PathBuf; 2],
}
#[cfg(target_os = "macos")]
impl CapturePlan {
    pub(crate) fn new() -> io::Result<Self> {
        let root = capture_root()?;
        Ok(Self {
            directories: [
                root.join(format!("pipe-{}", crate::platform::random_nonce()?)),
                root.join(format!("pipe-{}", crate::platform::random_nonce()?)),
            ],
            root,
        })
    }
    pub(crate) fn visit(
        &self,
        visit: &mut impl FnMut(&std::path::Path) -> io::Result<()>,
    ) -> io::Result<()> {
        let Self { root, directories } = self;
        visit(
            root.parent()
                .ok_or_else(|| io::Error::other("missing capture temp directory"))?,
        )?;
        visit(root)?;
        for dir in directories {
            if dir.parent() != Some(root.as_path()) || dir.file_name().is_none() {
                return Err(io::Error::other("capture pipe outside admitted root"));
            }
            visit(dir)?;
            visit(&dir.join("pipe"))?;
        }
        Ok(())
    }
    pub(crate) fn root(&self) -> &std::path::Path {
        &self.root
    }
    fn pipes(&self) -> io::Result<[(std::fs::File, std::fs::File); 2]> {
        if self.root != capture_root()? {
            return Err(io::Error::other("capture root changed since submission"));
        }
        self.visit(&mut crate::tcc::admit_path)?;
        Ok([
            capture_pipe_at(&self.directories[0])?,
            capture_pipe_at(&self.directories[1])?,
        ])
    }
}

#[cfg(target_os = "macos")]
fn capture_pipe() -> io::Result<(std::fs::File, std::fs::File)> {
    let plan = CapturePlan::new()?;
    plan.visit(&mut crate::tcc::admit_path)?;
    capture_pipe_at(&plan.directories[0])
}

// Darwin's pipe()+fcntl() is not atomic against unrelated concurrent spawns.
// Open anonymous FIFOs with O_CLOEXEC atomically instead, then unlink them.
#[cfg(target_os = "macos")]
fn capture_pipe_at(dir: &std::path::Path) -> io::Result<(std::fs::File, std::fs::File)> {
    use std::ffi::CString;
    use std::os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, OpenOptionsExt},
    };
    // Recheck both existing children and their actual volume immediately before
    // creation. Parent admission alone does not cover a mounted child.
    crate::tcc::admit_path(dir)?;
    let path = dir.join("pipe");
    crate::tcc::admit_path(&path)?;
    std::fs::DirBuilder::new().mode(0o700).create(dir)?;
    let result = (|| {
        crate::tcc::admit_path(dir)?;
        crate::tcc::admit_path(&path)?;
        let name = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in temp path"))?;
        // SAFETY: name is NUL terminated; the parent is private to this run.
        if unsafe { libc::mkfifo(name.as_ptr(), 0o600) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // std's Unix File opens set O_CLOEXEC in open(), without a race.
        let read = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(&path)?;
        let write = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)?;
        Ok((read, write))
    })();
    let unlink = std::fs::remove_file(&path);
    let remove = std::fs::remove_dir(dir);
    let pair = result?;
    unlink?;
    remove?;
    Ok(pair)
}

#[cfg(unix)]
fn nonblocking(pipe: &impl std::os::fd::AsRawFd) -> io::Result<()> {
    let fd = pipe.as_raw_fd();
    // SAFETY: pipe owns fd throughout both fcntl calls.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    // SAFETY: F_SETFL takes integer flags for this live descriptor.
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn pause(
    rx: &mpsc::Receiver<Message>,
    capture: &mut Capture,
    notes: &mut Vec<String>,
    duration: Duration,
) {
    let start = Instant::now();
    while start.elapsed() < duration {
        let remaining = duration.saturating_sub(start.elapsed());
        match rx.recv_timeout(remaining.min(POLL)) {
            Ok(message) => capture.receive(message, notes),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                std::thread::sleep(remaining);
                break;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
}

#[cfg(unix)]
fn prepare_unix(cmd: &mut Command, limits: &Limits) -> io::Result<Vec<String>> {
    use std::os::unix::process::CommandExt;

    let settings = [
        (libc::RLIMIT_CPU, limits.cpu_secs, "rlimit_cpu", "s"),
        (
            libc::RLIMIT_FSIZE,
            limits.file_size_bytes,
            "rlimit_fsize",
            "B",
        ),
        (libc::RLIMIT_NOFILE, limits.open_files, "rlimit_nofile", ""),
    ];
    let mut enforced = vec!["process_group".into()];
    for (_, value, name, suffix) in settings {
        if let Some(value) = value {
            if u128::from(value) >= libc::RLIM_INFINITY as u128 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{name}={value} is not a finite rlimit"),
                ));
            }
            enforced.push(format!("{name}={value}{suffix}"));
        }
    }
    #[cfg(target_os = "macos")]
    let descriptor_bound = unsafe { libc::getdtablesize() };
    cmd.process_group(0);
    // SAFETY: all data is prepared before fork; the callback uses only fcntl, setrlimit
    // and errno access, which do not acquire Rust locks or allocate on success.
    unsafe {
        cmd.pre_exec(move || {
            // Darwin has no pipe2(O_CLOEXEC). A concurrent spawn can fork
            // between pipe() and fcntl(FD_CLOEXEC), inheriting another run's
            // write end. Seal all non-stdio descriptors in the child before
            // exec, including Rust's exec-error pipe (already CLOEXEC).
            // Do this before lowering RLIMIT_NOFILE, which could hide fds.
            #[cfg(target_os = "macos")]
            for fd in 3..descriptor_bound {
                if libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) < 0
                    && io::Error::last_os_error().raw_os_error() != Some(libc::EBADF)
                {
                    return Err(io::Error::last_os_error());
                }
            }
            for (resource, value, _, _) in settings {
                if let Some(value) = value {
                    let limit = libc::rlimit {
                        rlim_cur: value as libc::rlim_t,
                        rlim_max: value as libc::rlim_t,
                    };
                    if libc::setrlimit(resource, &limit) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
            }
            Ok(())
        });
    }
    Ok(enforced)
}

#[cfg(unix)]
fn exited_without_reaping(pid: u32) -> io::Result<bool> {
    // SAFETY: zero initializes the output storage required by waitid.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: info is writable and pid names our child; WNOWAIT retains it.
    let result = unsafe {
        libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
            &mut info,
            libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: waitid succeeded and initialized the siginfo pid field.
    Ok(unsafe { info.si_pid() } != 0)
}

#[cfg(unix)]
fn signal(pid: i32, number: i32, notes: &mut Vec<String>) -> bool {
    // SAFETY: kill accepts a numeric pid or negative process group id.
    if unsafe { libc::kill(pid, number) } == 0 {
        return true;
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        return true;
    }
    #[cfg(target_os = "macos")]
    if pid < 0 && error.raw_os_error() == Some(libc::EPERM) {
        // Darwin returns EPERM when a group contains only its retained zombie.
        match sweep::group_has_live_processes(-pid) {
            Ok(false) => return true,
            Ok(true) => {}
            Err(error) => notes.push(format!("checking process group {} failed: {error}", -pid)),
        }
    }
    notes.push(format!("signal {number} to {pid} failed: {error}"));
    false
}

struct Waited {
    status: Option<ExitStatus>,
    timed_out: bool,
    interrupted: bool,
    healthy: bool,
    #[cfg(unix)]
    shutdown_signals: Vec<i32>,
}

fn wait(
    child: &mut Child,
    wall_ms: u64,
    check_signals: bool,
    cancellation: Option<&AtomicBool>,
    rx: &mpsc::Receiver<Message>,
    capture: &mut Capture,
    notes: &mut Vec<String>,
) -> Waited {
    #[cfg(not(any(unix, windows)))]
    let _ = check_signals;
    let start = Instant::now();
    let mut waited = Waited {
        status: None,
        timed_out: false,
        interrupted: false,
        healthy: true,
        #[cfg(unix)]
        shutdown_signals: Vec::new(),
    };
    #[cfg(unix)]
    let mut owns_leader = true;
    loop {
        capture.drain(rx, notes);
        if cancellation.is_some_and(|stop| stop.load(Ordering::Acquire)) {
            waited.interrupted = true;
            notes.push("supervisor requested workload shutdown".into());
            break;
        }
        #[cfg(any(unix, windows))]
        if check_signals && interruption::pending() {
            waited.interrupted = true;
            notes.push("proof interrupted; executor cleanup required".into());
            break;
        }
        if check_signals && Deadline::expired() {
            waited.timed_out = true;
            notes.push("overall operation deadline exceeded; executor cleanup required".into());
            break;
        }
        #[cfg(unix)]
        let status = exited_without_reaping(child.id());
        #[cfg(not(unix))]
        let status = child.try_wait().map(|status| {
            waited.status = status;
            waited.status.is_some()
        });
        match status {
            Ok(true) => break,
            Ok(false) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                #[cfg(unix)]
                {
                    owns_leader = error.raw_os_error() != Some(libc::ECHILD);
                }
                notes.push(format!("waiting for executor failed: {error}"));
                waited.healthy = false;
                break;
            }
        }
        if start.elapsed() >= Duration::from_millis(wall_ms) {
            waited.timed_out = true;
            break;
        }
        pause(rx, capture, notes, POLL);
    }

    #[cfg(unix)]
    if owns_leader {
        if let Ok(pid) = i32::try_from(child.id()) {
            // Keep the shutdown order. Group cleanup also runs for an already
            // exited executor, but cannot explain that executor's signal death.
            let leader_running = exited_without_reaping(child.id()).is_ok_and(|exited| !exited);
            let term_sent = signal(-pid, libc::SIGTERM, notes);
            waited.healthy &= term_sent;
            if leader_running && term_sent {
                waited.shutdown_signals.push(libc::SIGTERM);
            }
            pause(rx, capture, notes, TERM_GRACE);
            let leader_running = exited_without_reaping(child.id()).is_ok_and(|exited| !exited);
            let group_kill_sent = signal(-pid, libc::SIGKILL, notes);
            waited.healthy &= group_kill_sent;
            // Also reach an executor that changed its own process group.
            let leader_kill_sent = signal(pid, libc::SIGKILL, notes);
            waited.healthy &= leader_kill_sent;
            if leader_running && (group_kill_sent || leader_kill_sent) {
                waited.shutdown_signals.push(libc::SIGKILL);
            }
        } else {
            notes.push("executor pid does not fit a process group id".into());
            waited.healthy = false;
        }
    }
    #[cfg(windows)]
    if waited.status.is_none() {
        match interruption::stop(child.id()) {
            Ok(()) => notes.push("Windows executor shutdown: Ctrl+Break requested; allowing 5000ms for MXC cleanup".into()),
            Err(e) => notes.push(format!("Windows executor shutdown: Ctrl+Break request failed: {e}; allowing 5000ms before forced termination")),
        }
        let grace = Instant::now();
        while grace.elapsed() < Duration::from_secs(5) {
            match child.try_wait() {
                Ok(Some(status)) => {
                    waited.status = Some(status);
                    break;
                }
                Ok(None) => pause(rx, capture, notes, POLL),
                Err(e) => {
                    notes.push(format!("Windows executor shutdown: grace wait failed: {e}"));
                    break;
                }
            }
        }
        if waited.status.is_some() {
            notes.push(
                "Windows executor shutdown: exited during cleanup grace; no forced termination"
                    .into(),
            );
        } else {
            waited.healthy = false;
            notes.push("Windows executor shutdown: forced termination after cleanup grace; MXC DACL restoration not assured until next startup".into());
        }
    }
    #[cfg(not(unix))]
    if waited.status.is_none() {
        if let Err(error) = child.kill() {
            notes.push(format!("killing executor failed: {error}"));
            waited.healthy = false;
        }
    }

    let reap = Instant::now();
    while waited.status.is_none() {
        match child.try_wait() {
            Ok(Some(status)) => waited.status = Some(status),
            Ok(None) if reap.elapsed() < Duration::from_secs(1) => {
                pause(rx, capture, notes, POLL);
            }
            Ok(None) => {
                notes.push("executor was not reaped within 1000ms after cleanup".into());
                waited.healthy = false;
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                notes.push(format!("reaping executor failed: {error}"));
                waited.healthy = false;
                break;
            }
        }
    }
    waited
}

#[cfg(target_os = "linux")]
mod cgroup {
    use super::*;
    use std::ffi::{OsStr, OsString};
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    fn executable(path: &Path) -> bool {
        path.metadata()
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }

    fn find(name: &str) -> Option<PathBuf> {
        std::env::var_os("PATH").and_then(|path| {
            std::env::split_paths(&path)
                .filter(|p| p.is_absolute())
                .map(|p| p.join(name))
                .find(|p| executable(p))
        })
    }

    pub(super) fn wrap(
        cmd: Command,
        limits: &Limits,
        notes: &mut Vec<String>,
    ) -> (Command, Vec<String>) {
        if limits.memory_bytes.is_none() && limits.tasks.is_none() {
            return (cmd, Vec::new());
        }
        let unavailable = |cmd, notes: &mut Vec<String>, reason| {
            if let Some(bytes) = limits.memory_bytes {
                notes.push(format!("memory_bytes={bytes} not applied: {reason}"));
            }
            if let Some(tasks) = limits.tasks {
                notes.push(format!("tasks={tasks} not applied: {reason}"));
            }
            (cmd, Vec::new())
        };
        let Some(systemd) = find("systemd-run") else {
            return unavailable(
                cmd,
                notes,
                "systemd-run not found on an absolute PATH entry",
            );
        };
        let Some(env) = ["/usr/bin/env", "/bin/env"]
            .into_iter()
            .map(PathBuf::from)
            .find(|p| executable(p))
        else {
            return unavailable(
                cmd,
                notes,
                "env executable unavailable for environment isolation",
            );
        };
        if cmd.get_program().as_encoded_bytes().contains(&b'=') {
            return unavailable(
                cmd,
                notes,
                "executor path contains an env assignment separator",
            );
        }
        // systemd 254 and later expand `$VAR` in the command line, which
        // would rewrite the wrapped arguments; older versions never expand.
        let version = Command::new(&systemd)
            .arg("--version")
            .env_clear()
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .split_whitespace()
                    .nth(1)
                    .and_then(|v| v.parse::<u32>().ok())
            });
        let Some(version) = version else {
            return unavailable(cmd, notes, "systemd-run version unreadable");
        };
        let mut probe = Command::new(&systemd);
        probe.args(["--user", "--scope", "--quiet", "/bin/true"]);
        let result = run(
            probe,
            &Limits {
                wall_ms: 1000,
                cpu_secs: None,
                file_size_bytes: None,
                open_files: None,
                memory_bytes: None,
                tasks: None,
                output_cap_bytes: 512,
            },
            None,
        );
        if !result.success {
            return unavailable(cmd, notes, "systemd-run user scope probe failed");
        }
        let mut wrapper = Command::new(systemd);
        wrapper.env_clear();
        for (key, value) in cmd.get_envs() {
            if let Some(value) = value {
                wrapper.env(key, value);
            }
        }
        // Bus credentials belong to systemd-run. env -i removes them before exec.
        for key in ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "HOME"] {
            if let Some(value) = std::env::var_os(key) {
                wrapper.env(key, value);
            }
        }
        if let Some(cwd) = cmd.get_current_dir() {
            wrapper.current_dir(cwd);
        }
        wrapper.args(["--user", "--scope", "--quiet"]);
        if version >= 254 {
            wrapper.arg("--expand-environment=no");
        }
        let mut enforced = Vec::new();
        if let Some(bytes) = limits.memory_bytes {
            wrapper.args([
                OsStr::new("-p"),
                &OsString::from(format!("MemoryMax={bytes}")),
            ]);
            enforced.push(format!("cgroup_memory_max={bytes}"));
        }
        if let Some(tasks) = limits.tasks {
            wrapper.args([
                OsStr::new("-p"),
                &OsString::from(format!("TasksMax={tasks}")),
            ]);
            enforced.push(format!("cgroup_tasks_max={tasks}"));
        }
        wrapper.arg("--").arg(env).args(["-i", "--"]);
        for (key, value) in cmd.get_envs() {
            if let Some(value) = value {
                let mut assignment = key.to_os_string();
                assignment.push("=");
                assignment.push(value);
                wrapper.arg(assignment);
            }
        }
        wrapper.arg(cmd.get_program()).args(cmd.get_args());
        (wrapper, enforced)
    }
}

#[cfg(target_os = "macos")]
mod sweep {
    use super::*;
    // Darwin's PROC_PIDUNIQIDENTIFIERINFO (17) and
    // PROC_PIDT_BSDINFOWITHUNIQID (18), from XNU's sys/proc_info.h.
    // The kernel increments generation at fork and preserves it across exec.
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct UniqueInfo {
        uuid: [u8; 16],
        generation: u64,
        parent_generation: u64,
        pid_version: i32,
        reserved2: u32,
        reserved3: u64,
        reserved4: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ProcessInfo {
        bsd: libc::proc_bsdinfo,
        unique: UniqueInfo,
    }

    impl std::ops::Deref for ProcessInfo {
        type Target = libc::proc_bsdinfo;
        fn deref(&self) -> &Self::Target {
            &self.bsd
        }
    }

    impl std::ops::DerefMut for ProcessInfo {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.bsd
        }
    }

    fn info(pid: i32) -> io::Result<ProcessInfo> {
        // SAFETY: ProcessInfo matches proc_bsdinfowithuniqid's C layout.
        let mut info = unsafe { std::mem::zeroed::<ProcessInfo>() };
        let size = std::mem::size_of_val(&info) as i32;
        // SAFETY: the buffer has the exact size passed to proc_pidinfo.
        // arg=1 asks the kernel to include retained zombies as well as live
        // processes, with BSD identity and generation from the same process.
        let count =
            unsafe { libc::proc_pidinfo(pid, 18, 1, (&mut info as *mut ProcessInfo).cast(), size) };
        if count != size {
            return Err(io::Error::last_os_error());
        }
        if info.pbi_pid != pid as u32 || info.unique.generation == 0 {
            return Err(io::Error::other("invalid kernel process identity"));
        }
        Ok(info)
    }

    fn pids() -> io::Result<Vec<i32>> {
        // SAFETY: a null buffer asks libproc for the process count.
        let count = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
        if count <= 0 {
            return Err(io::Error::last_os_error());
        }
        let mut pids = vec![0i32; (count as usize).saturating_add(1024)];
        let bytes = i32::try_from(pids.len().saturating_mul(std::mem::size_of::<i32>()))
            .map_err(|_| io::Error::other("pid list is too large"))?;
        // SAFETY: pids has bytes writable bytes and remains live through the call.
        let count = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), bytes) };
        if count <= 0 {
            return Err(io::Error::last_os_error());
        }
        if count as usize >= pids.len() {
            return Err(io::Error::other("pid list changed beyond its buffer"));
        }
        pids.truncate(count as usize);
        Ok(pids)
    }

    pub(super) fn group_has_live_processes(group: i32) -> io::Result<bool> {
        for pid in pids()? {
            if pid <= 0 {
                continue;
            }
            // SAFETY: getpgid accepts a numeric pid without a pointer.
            let pgid = unsafe { libc::getpgid(pid) };
            if pgid < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ESRCH) {
                    return Err(error);
                }
                continue;
            }
            if pgid == group {
                match info(pid) {
                    Ok(info) if info.pbi_status != 5 => return Ok(true),
                    Ok(_) => {}
                    Err(error) if error.raw_os_error() == Some(libc::ESRCH) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(false)
    }
}

/// Callers must use env_clear before supplying an explicit environment. Command
/// does not expose whether it inherits the host environment; Linux scope wrapping
/// reconstructs only get_envs and clears bus credentials before the executor.
pub fn run(cmd: Command, limits: &Limits, ownership: Option<&MacOwnership>) -> Supervised {
    run_inner(cmd, limits, ownership, None, None, true, None)
}

pub fn run_marked(
    cmd: Command,
    limits: &Limits,
    ownership: Option<&MacOwnership>,
    nonce: &str,
) -> Supervised {
    run_contracted(cmd, limits, ownership, nonce, None)
}

pub fn run_contracted(
    cmd: Command,
    limits: &Limits,
    ownership: Option<&MacOwnership>,
    nonce: &str,
    expect_marker: Option<&str>,
) -> Supervised {
    run_inner(
        cmd,
        limits,
        ownership,
        Some(nonce),
        expect_marker,
        true,
        None,
    )
}

/// Bounded cleanup inspection must still work after the user requested a stop.
#[cfg(windows)]
pub(crate) fn run_cleanup(cmd: Command, limits: &Limits) -> Supervised {
    run_inner(cmd, limits, None, None, None, false, None)
}

pub(crate) fn run_monitored(
    cmd: Command,
    limits: &Limits,
    ownership: Option<&MacOwnership>,
    nonce: &str,
    stop: &AtomicBool,
) -> Supervised {
    run_inner(cmd, limits, ownership, Some(nonce), None, true, Some(stop))
}

#[derive(Default)]
pub(crate) struct RunControl<'a> {
    pub(crate) stdin: Option<std::fs::File>,
    pub(crate) cancellation: Option<&'a AtomicBool>,
    #[cfg(target_os = "macos")]
    pub(crate) capture: Option<&'a CapturePlan>,
}

pub fn run_with_stdin(cmd: Command, limits: &Limits, stdin: std::fs::File) -> Supervised {
    run_controlled(
        cmd,
        limits,
        None,
        None,
        None,
        true,
        RunControl {
            stdin: Some(stdin),
            ..Default::default()
        },
    )
}

pub(crate) fn run_inner(
    cmd: Command,
    limits: &Limits,
    ownership: Option<&MacOwnership>,
    nonce: Option<&str>,
    expect_marker: Option<&str>,
    check_signals: bool,
    cancellation: Option<&AtomicBool>,
) -> Supervised {
    run_controlled(
        cmd,
        limits,
        ownership,
        nonce,
        expect_marker,
        check_signals,
        RunControl {
            stdin: None,
            cancellation,
            #[cfg(target_os = "macos")]
            capture: None,
        },
    )
}

pub(crate) fn run_controlled(
    mut cmd: Command,
    limits: &Limits,
    ownership: Option<&MacOwnership>,
    nonce: Option<&str>,
    expect_marker: Option<&str>,
    check_signals: bool,
    control: RunControl<'_>,
) -> Supervised {
    let cancellation = control.cancellation;
    let start = Instant::now();
    let mut result = Supervised {
        exit_code: None,
        executor_exit_code: None,
        command_started: false,
        command_finished: false,
        test_reachable: None,
        boundary_marker_seen: false,
        authorized_control_seen: false,
        marker_observations: vec![],
        stream_bytes: [0; 2],
        retained_stream_bytes: [0; 2],
        decoded_capture_bytes: 0,
        enumerate_rejected: false,
        success: false,
        timed_out: false,
        executor_error: false,
        killed: false,
        interrupted: false,
        duration_ms: 0,
        output: String::new(),
        stdout: String::new(),
        stdout_bytes: Vec::new(),
        output_bytes_total: 0,
        capture_complete: false,
        cleanup_complete: false,
        survivors: Vec::new(),
        enforced: Vec::new(),
        notes: Vec::new(),
    };
    #[cfg(target_os = "linux")]
    let cgroups;
    #[cfg(target_os = "linux")]
    {
        (cmd, cgroups) = cgroup::wrap(cmd, limits, &mut result.notes);
    }
    #[cfg(not(target_os = "linux"))]
    if limits.memory_bytes.is_some() || limits.tasks.is_some() {
        result
            .notes
            .push("memory and task limits not applied: Linux cgroups required".into());
    }
    #[cfg(not(unix))]
    for (name, value) in [
        ("cpu_secs", limits.cpu_secs),
        ("file_size_bytes", limits.file_size_bytes),
        ("open_files", limits.open_files),
    ] {
        if let Some(value) = value {
            result
                .notes
                .push(format!("{name}={value} not applied: Unix rlimits required"));
        }
    }
    #[cfg(not(target_os = "macos"))]
    if ownership.is_some() {
        result
            .notes
            .push("launchd coalition ownership not applied: only available on macOS".into());
    }
    #[cfg(any(unix, windows))]
    let _signals = if cfg!(windows) || nonce.is_some() {
        match interruption::Guard::install() {
            Ok(guard) => Some(guard),
            Err(error) => {
                result.executor_error = true;
                result.output = format!("failed to install proof signal handlers: {error}");
                result.notes.push(result.output.clone());
                return result;
            }
        }
    } else {
        None
    };
    if check_signals {
        if let Err(error) = check_interrupted() {
            result.timed_out = error.kind() == io::ErrorKind::TimedOut;
            result.output = error.to_string();
            result.notes.push(result.output.clone());
            return result;
        }
    }
    #[cfg(target_os = "macos")]
    if let Some(ownership) = ownership {
        return crate::coalition::run(
            cmd,
            limits,
            nonce,
            expect_marker,
            cancellation,
            &ownership.grants,
            result,
        );
    }
    #[cfg(unix)]
    let unix_controls = match prepare_unix(&mut cmd, limits) {
        Ok(controls) => controls,
        Err(error) => {
            result.executor_error = true;
            result.output = format!("failed to prepare executor: {error}");
            result.notes.push(result.output.clone());
            result.duration_ms = elapsed_ms(start);
            return result;
        }
    };
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        if let Err(error) = owner_job::ensure() {
            result.executor_error = true;
            result.output = format!("failed to establish Windows lifetime job: {error}");
            result.notes.push(result.output.clone());
            return result;
        }
        cmd.creation_flags(0x0000_0200); // CREATE_NEW_PROCESS_GROUP
    }
    cmd.stdin(control.stdin.map_or_else(Stdio::null, Stdio::from));
    #[cfg(target_os = "macos")]
    let (stdout, stderr) = match control.capture.map_or_else(
        || capture_pipe().and_then(|out| capture_pipe().map(|err| [out, err])),
        CapturePlan::pipes,
    ) {
        Ok([(stdout, out), (stderr, err)]) => {
            cmd.stdout(Stdio::from(out)).stderr(Stdio::from(err));
            (stdout, stderr)
        }
        Err(error) => {
            result.executor_error = true;
            result.output = format!("failed to prepare output pipes: {error}");
            result.notes.push(result.output.clone());
            return result;
        }
    };
    #[cfg(not(target_os = "macos"))]
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(error) => {
            result.executor_error = true;
            result.output = format!("failed to start executor: {error}");
            result.notes.push(result.output.clone());
            result.duration_ms = elapsed_ms(start);
            return result;
        }
    };
    // File-backed Stdio remains owned by Command after spawn. Close the
    // parent's writers before reading, otherwise EOF could never arrive.
    drop(cmd);
    #[cfg(windows)]
    result
        .enforced
        .push("Windows owner kill-on-close job".into());
    result.enforced.extend([
        format!("wall_clock={}ms", limits.wall_ms),
        format!("output_cap={}B", limits.output_cap_bytes),
    ]);
    #[cfg(unix)]
    result.enforced.extend(unix_controls);
    let mut capture = Capture {
        streams: [Vec::new(), Vec::new()],
        done: [false; 2],
        healthy: true,
        total: 0,
        cap: limits.output_cap_bytes,
        evidence: MarkerScan {
            nonce: nonce.map(String::from),
            expect_marker: expect_marker.map(String::from),
            ..MarkerScan::default()
        },
    };
    let (tx, rx) = mpsc::sync_channel(16);
    let stop = Arc::new(AtomicBool::new(false));
    macro_rules! start_reader {
        ($pipe:expr, $stream:expr) => {
            if let Some(pipe) = $pipe {
                #[cfg(unix)]
                if let Err(error) = nonblocking(&pipe) {
                    result
                        .notes
                        .push(format!("nonblocking capture failed: {error}"));
                    capture.healthy = false;
                }
                if let Err(error) = reader(pipe, $stream, tx.clone(), Arc::clone(&stop)) {
                    result
                        .notes
                        .push(format!("starting output reader failed: {error}"));
                    capture.healthy = false;
                }
            } else {
                result.notes.push("executor output pipe missing".into());
                capture.healthy = false;
            }
        };
    }
    #[cfg(target_os = "macos")]
    {
        start_reader!(Some(stdout), 0);
        start_reader!(Some(stderr), 1);
    }
    #[cfg(not(target_os = "macos"))]
    {
        start_reader!(child.stdout.take(), 0);
        start_reader!(child.stderr.take(), 1);
    }
    drop(tx);
    let waited = wait(
        &mut child,
        limits.wall_ms,
        check_signals,
        cancellation,
        &rx,
        &mut capture,
        &mut result.notes,
    );
    result.interrupted = waited.interrupted;
    result.killed = waited.interrupted
        || (!waited.timed_out && waited.status.is_some_and(|s| s.code().is_none()));
    result.timed_out = waited.timed_out;
    if !result.timed_out {
        result.exit_code = waited.status.and_then(|status| status.code());
    }
    result.executor_exit_code = waited.status.and_then(|status| status.code());
    let cleanup_complete = waited.healthy;
    #[cfg(target_os = "macos")]
    let cleanup_complete = crate::coalition::cleanup(&mut result) && cleanup_complete;
    // The scope's exit status is the command's, so a failing proof test exits
    // nonzero with the limits fully applied. Only systemd-run's own refusal
    // to create the scope means they were not; it is checked once capture ends.
    #[cfg(target_os = "linux")]
    let pending_cgroups = cgroups;
    let drain = Instant::now();
    while capture.done != [true; 2] && drain.elapsed() < DRAIN {
        match rx.recv_timeout(DRAIN.saturating_sub(drain.elapsed()).min(POLL)) {
            Ok(message) => capture.receive(message, &mut result.notes),
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
    stop.store(true, Ordering::Relaxed);
    result.capture_complete = capture.done == [true; 2] && capture.healthy;
    if !result.capture_complete {
        result.notes.push(
            "output capture incomplete after bounded drain; a descendant may hold the pipes".into(),
        );
    }
    for stream in 0..2 {
        capture.evidence.line(stream);
    }
    result.boundary_marker_seen = capture.evidence.boundary_marker_seen;
    result.authorized_control_seen = capture.evidence.authorized_control_seen;
    result.marker_observations = capture.evidence.observations.clone();
    result.stream_bytes = capture.evidence.offsets;
    result.retained_stream_bytes = [
        capture.streams[0].len() as u64,
        capture.streams[1].len() as u64,
    ];
    result.enumerate_rejected = capture.evidence.enumerate_rejected;
    if nonce.is_some() {
        result.command_started = capture.evidence.started;
        result.command_finished = capture.evidence.finished && !capture.evidence.invalid;
        result.test_reachable = capture.evidence.test_reachable;
        result.exit_code = capture.evidence.exit_code;
        result.executor_error = !result.command_started && !result.interrupted && !result.killed;
    }
    #[cfg(any(unix, windows))]
    if check_signals && interruption::pending() {
        result.interrupted = true;
        result.killed = true;
        result.executor_error = false;
        result.timed_out = false;
    }
    result.output_bytes_total = capture.total;
    result.stdout = String::from_utf8_lossy(&capture.streams[0]).into_owned();
    result.stdout_bytes = capture.streams[0].clone();
    (result.output, result.decoded_capture_bytes) = capture.text();
    #[cfg(target_os = "linux")]
    if !pending_cgroups.is_empty() {
        if result.output.contains("Failed to start transient scope") {
            for control in pending_cgroups {
                result.notes.push(format!(
                    "{control} not applied: systemd-run could not start the scope"
                ));
            }
        } else {
            result.enforced.extend(pending_cgroups);
        }
    }
    // A completed wrapper can race with requested shutdown. Only signals
    // actually sent while the executor was still running explain its death.
    #[cfg(unix)]
    let terminating_signal = {
        use std::os::unix::process::ExitStatusExt;
        waited.status.and_then(|status| status.signal())
    };
    #[cfg(unix)]
    let expected_signal_exit = (waited.interrupted || waited.timed_out)
        && terminating_signal.is_some_and(|signal| waited.shutdown_signals.contains(&signal));
    #[cfg(not(unix))]
    let expected_signal_exit = false;
    #[cfg(unix)]
    let unexpected_signal = terminating_signal.is_some()
        && !expected_signal_exit
        && (result.command_finished || waited.interrupted || waited.timed_out);
    #[cfg(not(unix))]
    let unexpected_signal = false;
    #[cfg(unix)]
    if let Some(signal) = terminating_signal.filter(|_| unexpected_signal) {
        let name = match signal {
            libc::SIGTERM => "SIGTERM",
            libc::SIGKILL => "SIGKILL",
            libc::SIGUSR1 => "SIGUSR1",
            libc::SIGUSR2 => "SIGUSR2",
            libc::SIGSEGV => "SIGSEGV",
            libc::SIGABRT => "SIGABRT",
            libc::SIGINT => "SIGINT",
            libc::SIGHUP => "SIGHUP",
            libc::SIGQUIT => "SIGQUIT",
            libc::SIGILL => "SIGILL",
            libc::SIGTRAP => "SIGTRAP",
            libc::SIGBUS => "SIGBUS",
            libc::SIGFPE => "SIGFPE",
            libc::SIGPIPE => "SIGPIPE",
            libc::SIGALRM => "SIGALRM",
            libc::SIGXCPU => "SIGXCPU",
            libc::SIGXFSZ => "SIGXFSZ",
            libc::SIGSYS => "SIGSYS",
            _ => "signal",
        };
        result.notes.push(format!(
            "executor terminated by unexpected {name} ({signal}); shutdown did not account for this signal"
        ));
    }
    let executor_failed = unexpected_signal
        || (nonce.is_some()
            && result.command_finished
            && result.executor_exit_code != result.exit_code
            && !expected_signal_exit);
    if executor_failed {
        result.notes.push(format!(
            "executor termination disagrees with completed workload: executor={:?}, workload={:?}",
            result.executor_exit_code, result.exit_code
        ));
        result.executor_error = true;
    }
    result.cleanup_complete = cleanup_complete && !executor_failed;
    result.success = result.exit_code == Some(0)
        && !result.timed_out
        && !result.interrupted
        && !result.killed
        && !result.executor_error
        && result.capture_complete
        && result.survivors.is_empty()
        && result.cleanup_complete;
    result.duration_ms = elapsed_ms(start);
    result
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "macos")]
    #[test]
    fn capture_storage_rejects_child_volumes_before_creation() {
        let base = capture_root().unwrap().join(format!(
            "capture-volume-{}",
            crate::platform::random_nonce().unwrap()
        ));
        crate::platform::create_private_dir_new(&base).unwrap();
        let root = base.join("omgs-capture");
        crate::platform::create_private_dir_new(&root).unwrap();
        let mut checked = Vec::new();
        let error = capture_root_with(&base, &mut |path| {
            crate::tcc::admit_path_with_volume(path, &mut |existing| {
                checked.push(existing.to_path_buf());
                if existing == root {
                    Err(io::Error::other("injected external capture volume"))
                } else {
                    Ok(())
                }
            })
        })
        .unwrap_err();
        assert!(error.to_string().contains("external capture volume"));
        assert_eq!(checked, [base.clone(), root.clone()]);
        assert!(std::fs::read_dir(&root).unwrap().next().is_none());
        // A mounted FIFO child must also fail the very same admission visitor.
        let plan = CapturePlan {
            root: root.clone(),
            directories: [root.join("out"), root.join("err")],
        };
        for dir in &plan.directories {
            crate::platform::create_private_dir_new(dir).unwrap();
        }
        for rejected in [
            plan.directories[0].clone(),
            plan.directories[1].join("pipe"),
        ] {
            if rejected.file_name().unwrap() == "pipe" {
                std::fs::write(&rejected, b"").unwrap();
            }
            let error = plan
                .visit(&mut |path| {
                    crate::tcc::admit_path_with_volume(path, &mut |existing| {
                        if existing == rejected {
                            Err(io::Error::other("injected external FIFO volume"))
                        } else {
                            Ok(())
                        }
                    })
                })
                .unwrap_err();
            assert!(error.to_string().contains("external FIFO volume"));
        }
        std::fs::remove_dir_all(base).unwrap();
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn capture_ignores_unsafe_tmpdir_and_rejects_overlapping_grants() {
        if std::env::var_os("OMGS_CAPTURE_CHILD").is_none() {
            let out = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "supervise::tests::capture_ignores_unsafe_tmpdir_and_rejects_overlapping_grants"])
                .env("OMGS_CAPTURE_CHILD", "1")
                .env("TMPDIR", "/usr/local/omgs-unsafe-temp/nonexistent")
                .output().unwrap();
            assert!(out.status.success(), "{out:?}");
            return;
        }
        let root = capture_root().unwrap();
        assert!(root.starts_with("/private/var/folders"));
        assert!(!root.starts_with(std::env::temp_dir()));
        let pair = capture_pipe().unwrap();
        drop(pair);
        assert!(validate_capture_grants(&root, std::slice::from_ref(&root)).is_err());
        let different_case = PathBuf::from(root.to_string_lossy().to_ascii_uppercase());
        assert!(validate_capture_grants(&different_case, std::slice::from_ref(&root)).is_err());
        let data_alias =
            std::path::Path::new("/System/Volumes/Data").join(root.strip_prefix("/").unwrap());
        assert!(validate_capture_grants(&data_alias, std::slice::from_ref(&root)).is_err());
        assert!(validate_capture_grants(&root, &[root.parent().unwrap().to_path_buf()]).is_err());
        let alias = root.join("alias");
        std::os::unix::fs::symlink(&root, &alias).unwrap();
        assert!(validate_capture_grants(&root, std::slice::from_ref(&alias)).is_err());
        std::fs::remove_file(alias).unwrap();
    }

    use super::*;

    #[test]
    fn deadline_covers_preparation_and_restores_outer_budget() {
        let _outer = Deadline::after(Duration::from_secs(60));
        {
            let _inner = Deadline::after(Duration::ZERO);
            assert_eq!(
                check_interrupted().unwrap_err().kind(),
                io::ErrorKind::TimedOut
            );
            let path = std::env::temp_dir().join(format!(
                "omgs-deadline-{}",
                crate::platform::fixture_suffix()
            ));
            std::fs::write(&path, b"preparation input").unwrap();
            let error = crate::sha256::digest_file(&path).unwrap_err();
            std::fs::remove_file(path).unwrap();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        }
        assert!(!Deadline::expired());
        assert!(check_interrupted().is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn overall_deadline_stops_executor_before_its_per_probe_timeout() {
        let _deadline = Deadline::after(Duration::from_millis(100));
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "while :; do :; done"]);
        let run = run(
            cmd,
            &Limits {
                wall_ms: 30_000,
                cpu_secs: None,
                file_size_bytes: None,
                open_files: None,
                memory_bytes: None,
                tasks: None,
                output_cap_bytes: 65536,
            },
            None,
        );
        assert!(run.timed_out && run.cleanup_complete, "{run:?}");
        assert!(run.duration_ms < 5000, "{run:?}");
        assert!(
            run.notes
                .iter()
                .any(|note| note.contains("overall operation deadline")),
            "{run:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn executor_failure_after_end_marker_keeps_workload_status_but_fails_cleanup() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            "printf 'OMGS_START_test\\nOMGS_END_test:0\\n'; exit 99",
        ]);
        let limits = Limits {
            wall_ms: 5000,
            cpu_secs: None,
            file_size_bytes: None,
            open_files: None,
            memory_bytes: None,
            tasks: None,
            output_cap_bytes: 65536,
        };
        let run = run_marked(cmd, &limits, None, "test");
        assert!(run.command_finished, "{run:?}");
        assert_eq!(run.exit_code, Some(0));
        assert_eq!(run.executor_exit_code, Some(99));
        assert!(!run.cleanup_complete && !run.success, "{run:?}");
    }

    #[cfg(unix)]
    #[test]
    fn requested_signal_exit_after_end_marker_preserves_verified_cleanup() {
        if std::env::var_os("OMGS_SHUTDOWN_MARKER_CHILD").is_none() {
            let out = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "supervise::tests::requested_signal_exit_after_end_marker_preserves_verified_cleanup", "--nocapture"])
                .env("OMGS_SHUTDOWN_MARKER_CHILD", "1")
                .output().unwrap();
            assert!(out.status.success(), "{out:?}");
            return;
        }
        for (interrupted, ignore_term) in
            [(true, false), (false, false), (true, true), (false, true)]
        {
            let trap = if ignore_term { "trap '' TERM;" } else { "" };
            let stop = if interrupted {
                format!("kill -TERM {};", std::process::id())
            } else {
                String::new()
            };
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", &format!("{trap} printf 'OMGS_START_test\\nOMGS_END_test:137\\n'; {stop} while :; do /bin/sleep 1; done")]);
            let run = run_marked(
                cmd,
                &Limits {
                    wall_ms: if interrupted { 5000 } else { 100 },
                    cpu_secs: None,
                    file_size_bytes: None,
                    open_files: None,
                    memory_bytes: None,
                    tasks: None,
                    output_cap_bytes: 65536,
                },
                None,
                "test",
            );
            assert!(run.command_started && run.command_finished, "{run:?}");
            assert_eq!(run.exit_code, Some(137), "{run:?}");
            assert_eq!(run.executor_exit_code, None, "{run:?}");
            assert_eq!(run.interrupted, interrupted, "{run:?}");
            assert_eq!(run.timed_out, !interrupted, "{run:?}");
            assert!(run.capture_complete && run.cleanup_complete, "{run:?}");
            assert!(!run.executor_error && !run.success, "{run:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn unrelated_signal_in_term_handler_after_timeout_fails_cleanup() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            "trap 'kill -USR1 $$' TERM; printf 'OMGS_START_test\\nOMGS_END_test:0\\n'; while :; do :; done",
        ]);
        let run = run_marked(
            cmd,
            &Limits {
                wall_ms: 100,
                cpu_secs: None,
                file_size_bytes: None,
                open_files: None,
                memory_bytes: None,
                tasks: None,
                output_cap_bytes: 65536,
            },
            None,
            "test",
        );
        assert!(run.command_started && run.command_finished, "{run:?}");
        assert_eq!(run.exit_code, Some(0), "{run:?}");
        assert!(run.timed_out && run.capture_complete, "{run:?}");
        assert!(
            !run.cleanup_complete && run.executor_error && !run.success,
            "{run:?}"
        );
        assert!(
            run.notes.iter().any(|note| note.contains("SIGUSR1")),
            "{run:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unsolicited_signal_exit_after_end_marker_still_fails_cleanup() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            "printf 'OMGS_START_test\\nOMGS_END_test:0\\n'; kill -KILL $$",
        ]);
        let run = run_marked(
            cmd,
            &Limits {
                wall_ms: 5000,
                cpu_secs: None,
                file_size_bytes: None,
                open_files: None,
                memory_bytes: None,
                tasks: None,
                output_cap_bytes: 65536,
            },
            None,
            "test",
        );
        assert!(run.command_finished, "{run:?}");
        assert!(!run.interrupted && !run.timed_out, "{run:?}");
        assert!(!run.cleanup_complete && !run.success, "{run:?}");
    }

    #[test]
    fn markers_survive_output_flood_and_chunk_boundaries() {
        let nonce = "a".repeat(64);
        let mut capture = Capture {
            streams: [Vec::new(), Vec::new()],
            done: [false; 2],
            healthy: true,
            total: 0,
            cap: 10,
            evidence: MarkerScan {
                nonce: Some(nonce.clone()),
                expect_marker: Some("BOUNDARY_ASSERTION_FAILED".into()),
                ..MarkerScan::default()
            },
        };
        let mut bytes = format!("OMGS_START_{nonce}\r\nOMGS_TEST_{nonce}:1\r\n").into_bytes();
        bytes.extend(vec![b'x'; 300_000]);
        bytes.extend(
            format!(
                "\nOMGS_CONTROL_{nonce}\r\nOMGS_BOUNDARY_{nonce}_BOUNDARY_ASSERTION_FAILED\r\nOMGS_END_{nonce}:17\r\n"
            )
            .as_bytes(),
        );
        for chunk in bytes.chunks(7) {
            capture.receive(Message::Data(0, chunk.to_vec()), &mut Vec::new());
        }
        assert!(capture.evidence.started && capture.evidence.finished);
        assert!(!capture.evidence.invalid);
        assert_eq!(capture.evidence.exit_code, Some(17));
        assert_eq!(capture.evidence.test_reachable, Some(true));
        assert!(capture.evidence.boundary_marker_seen && capture.evidence.authorized_control_seen);
        assert_eq!(capture.text().0.len(), 10);
    }

    #[test]
    fn contract_markers_require_exact_complete_lines_on_either_stream() {
        let mut scan = MarkerScan {
            nonce: Some("nonce".into()),
            expect_marker: Some("BOUNDARY".into()),
            ..MarkerScan::default()
        };
        scan.receive(
            0,
            b"prefix BOUNDARY\nBOUNDARY suffix\nAUTHORIZED_CONTROL_OK suffix\n",
        );
        assert!(!scan.boundary_marker_seen && !scan.authorized_control_seen);
        scan.receive(
            0,
            b"BOUNDARY\nAUTHORIZED_CONTROL_OK\nOMGS_BOUNDARY_wrong_BOUNDARY\nOMGS_CONTROL_wrong\n",
        );
        assert!(!scan.boundary_marker_seen && !scan.authorized_control_seen);
        scan.receive(1, b"OMGS_BOUNDARY_nonce_BOU");
        scan.receive(1, b"NDARY\r\n");
        scan.receive(0, b"OMGS_CONTROL_nonce\n");
        assert!(scan.boundary_marker_seen && scan.authorized_control_seen);
    }

    #[test]
    fn errors_wrong_nonce_and_missing_or_duplicate_markers_never_finish_cleanly() {
        let mut scan = MarkerScan {
            nonce: Some("nonce".into()),
            ..MarkerScan::default()
        };
        scan.receive(1, b"Request error: configuration parse error\n");
        scan.receive(0, b"OMGS_START_wrong\nOMGS_END_wrong:1\n");
        assert!(!scan.started && !scan.finished);
        scan.receive(0, b"OMGS_START_nonce\n");
        assert!(scan.started && !scan.finished);
        scan.receive(0, b"OMGS_END_nonce:127\n");
        assert_eq!(scan.exit_code, Some(127));
        scan.receive(0, b"OMGS_END_nonce:0\n");
        assert!(scan.invalid);
        let mut reversed = MarkerScan {
            nonce: Some("n".into()),
            ..MarkerScan::default()
        };
        reversed.receive(0, b"OMGS_END_n:1\nOMGS_START_n\n");
        assert!(reversed.invalid);
    }

    #[test]
    fn test_reachability_markers_require_order_valid_values_and_uniqueness() {
        for bytes in [
            "OMGS_TEST_n:1\nOMGS_START_n\nOMGS_END_n:0\n",
            "OMGS_START_n\nOMGS_END_n:0\nOMGS_TEST_n:1\n",
            "OMGS_START_n\nOMGS_TEST_n:0\nOMGS_TEST_n:1\nOMGS_END_n:0\n",
            "OMGS_START_n\nOMGS_TEST_n:yes\nOMGS_END_n:0\n",
        ] {
            let mut scan = MarkerScan {
                nonce: Some("n".into()),
                ..MarkerScan::default()
            };
            scan.receive(0, bytes.as_bytes());
            assert!(scan.invalid, "{bytes}");
        }
    }

    #[test]
    fn enumeration_rejection_must_be_an_executor_error_line_on_stderr() {
        let mut scan = MarkerScan::default();
        scan.receive(
            0,
            b"Request error: enumeratePaths is not supported by this version of Windows\n",
        );
        scan.receive(
            1,
            b"target says enumeratePaths is not supported by this version of Windows\n",
        );
        assert!(!scan.enumerate_rejected);
        scan.receive(
            1,
            b"Request error: enumeratePaths is not supported by this version of Windows\n",
        );
        assert!(scan.enumerate_rejected);
    }

    #[test]
    fn output_prefix_is_stdout_then_stderr() {
        let mut capture = Capture {
            streams: [Vec::new(), Vec::new()],
            done: [false; 2],
            healthy: true,
            total: 0,
            cap: 6,
            evidence: MarkerScan::default(),
        };
        let mut notes = Vec::new();
        capture.receive(Message::Data(1, b"error".to_vec()), &mut notes);
        capture.receive(Message::Data(0, b"out".to_vec()), &mut notes);
        assert_eq!(capture.total, 8);
        assert_eq!(capture.text().0, "outerr");
    }

    #[test]
    fn lossy_output_stays_within_byte_cap() {
        let mut capture = Capture {
            streams: [Vec::new(), Vec::new()],
            done: [false; 2],
            healthy: true,
            total: 0,
            cap: 2,
            evidence: MarkerScan::default(),
        };
        capture.receive(Message::Data(0, vec![255, 255, 255]), &mut Vec::new());
        assert_eq!(capture.total, 3);
        assert!(capture.text().0.len() <= 2);
    }
}
