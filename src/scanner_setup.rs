//! Optional interactive provisioning. Discovery never calls the downloader.
mod archive;
mod download;

use crate::{approval::Terminal, platform, sensors::SCANNERS, sha256};
use std::{
    fs,
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
};

fn invalid(reason: &'static str) -> io::Error {
    io::Error::other(reason)
}
fn new_file(path: &Path) -> io::Result<fs::File> {
    #[cfg(windows)]
    {
        platform::open_private_write(path, true)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
    }
}
#[derive(Clone, Copy)]
struct Pin {
    name: &'static str,
    version: &'static str,
    license: &'static str,
    url: &'static str,
    size: u64,
    hash: &'static str,
}
fn releases() -> Vec<Pin> {
    let target = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
    include_str!("scanner_setup/releases.tsv")
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<_> = line.split('\t').collect();
            let [os, name, version, license, url, size, hash] = fields[..] else {
                panic!("invalid scanner table")
            };
            (os == "*" || os == target).then(|| Pin {
                name,
                version,
                license,
                url,
                size: size.parse().unwrap(),
                hash,
            })
        })
        .collect()
}
const DBS: [(&str, u64, &str); 6] = [
    (
        "crates.io",
        4,
        "https://osv-vulnerabilities.storage.googleapis.com/crates.io/all.zip",
    ),
    (
        "Go",
        13,
        "https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip",
    ),
    (
        "npm",
        226,
        "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip",
    ),
    (
        "PyPI",
        39,
        "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip",
    ),
    (
        "Maven",
        11,
        "https://osv-vulnerabilities.storage.googleapis.com/Maven/all.zip",
    ),
    (
        "NuGet",
        3,
        "https://osv-vulnerabilities.storage.googleapis.com/NuGet/all.zip",
    ),
];
fn db(name: &str) -> bool {
    DBS.iter().any(|(n, ..)| *n == name)
}
fn folder(root: &Path, name: &str) -> PathBuf {
    if db(name) {
        root.join("osv-db/osv-scalibr").join(name)
    } else {
        root.join(name)
    }
}
fn binary(name: &str) -> String {
    format!("{name}{}", std::env::consts::EXE_SUFFIX)
}
pub(crate) fn root() -> Option<PathBuf> {
    Some(platform::data_dir()?.join("scanners/managed"))
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Receipt {
    name: String,
    version: String,
    installed: u64,
    digest: String,
    #[serde(default)]
    pending: Option<String>,
}
fn receipt(dir: &Path, name: &str) -> Option<Receipt> {
    let record: Receipt = serde_json::from_slice(
        &platform::read_private_bounded_in(dir, Path::new(".receipt"), 4096).ok()?,
    )
    .ok()?;
    (record.name == name
        && ((db(name) && record.version == "daily OSV database")
            || record
                .version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b))))
    .then_some(record)
}
pub(crate) fn managed(name: &str) -> io::Result<Option<PathBuf>> {
    let Some(root) = root() else { return Ok(None) };
    let dir = root.join(name);
    match fs::symlink_metadata(&dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        result => result?,
    };
    platform::check_private_dir(&root)?;
    platform::check_private_dir(&dir)?;
    if receipt(&dir, name).is_none() {
        return Err(invalid("missing setup receipt"));
    }
    Ok(Some(dir))
}
// Diagnose storage independently of executable selection. An invalid
// operator-supplied file must never trigger deletion advice for a managed one.
fn managed_damage(name: &str) -> Option<String> {
    let root = root()?;
    let scanners = root.parent()?;
    for parent in [scanners.parent()?, scanners, &root] {
        if matches!(fs::symlink_metadata(parent), Err(e) if e.kind() == io::ErrorKind::NotFound) {
            return None;
        }
        if let Err(e) = platform::check_private_dir(parent) {
            return Some(format!("check private folder {} ({e})", parent.display()));
        }
    }
    let dir = root.join(name);
    if matches!(fs::symlink_metadata(&dir), Err(e) if e.kind() == io::ErrorKind::NotFound) {
        return None;
    }
    let valid = platform::check_private_dir(&dir).is_ok()
        && receipt(&dir, name)
            .is_some_and(|record| fingerprint(&dir).is_ok_and(|hash| hash == record.digest));
    (!valid).then(|| repair(&dir))
}

pub fn rules_damage() -> Option<String> {
    managed_damage("rules")
}

pub fn damage(scanner: crate::sensors::Scanner) -> Option<String> {
    if let Some(problem) = managed_damage(scanner.name()) {
        return Some(problem);
    }
    let home = platform::data_dir()?;
    let error = scanner.bundled(&home).err()?;
    let filename = binary(scanner.name());
    let path = home.join("scanners").join(&filename);
    let path = if matches!(fs::symlink_metadata(&path), Err(e) if e.kind() == io::ErrorKind::NotFound)
    {
        root()?.join(scanner.name()).join(filename)
    } else {
        path
    };
    Some(format!(
        "invalid bundled scanner {} ({error})",
        path.display()
    ))
}

fn repair(dir: &Path) -> String {
    format!("OMGS copy changed or damaged. Check your files, delete {} by hand and run omgs setup --scanners", dir.display())
}

pub fn version(name: &str) -> Option<String> {
    Some(receipt(&managed(name).ok()??, name)?.version)
}
pub fn ages() -> Vec<String> {
    let Some(root) = root() else { return vec![] };
    DBS.iter()
        .filter_map(|(name, ..)| {
            let dir = folder(&root, name);
            let date = dir.join("all.zip").metadata().ok()?.modified().ok()?;
            receipt(&dir, name)?;
            Some(format!(
                "{name} {} days old",
                date.elapsed().ok()?.as_secs() / 86400
            ))
        })
        .collect()
}

fn fingerprint(dir: &Path) -> io::Result<String> {
    fn walk(dir: &Path, prefix: &str, entries: &mut Vec<(String, String)>) -> io::Result<()> {
        platform::check_private_dir(dir)?;
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| invalid("invalid file name"))?;
            if prefix.is_empty() && name == ".receipt" {
                continue;
            }
            let key = format!("{prefix}{name}");
            let meta = fs::symlink_metadata(&path)?;
            if platform::is_link(&meta) || entries.len() > 60000 || key.matches('/').count() > 48 {
                return Err(invalid("unexpected installation entry"));
            }
            if meta.is_dir() {
                entries.push((key.clone(), String::new()));
                walk(&path, &format!("{key}/"), entries)?;
            } else {
                let file =
                    platform::open_single_link(&path)?.ok_or_else(|| invalid("file missing"))?;
                platform::check_private_file(&file)?;
                entries.push((key, sha256::digest_file(&path)?));
            }
        }
        Ok(())
    }
    let mut entries = Vec::new();
    walk(dir, "", &mut entries)?;
    entries.sort();
    Ok(sha256::digest(&serde_json::to_vec(&entries)?))
}
struct Stage(PathBuf);
impl Drop for Stage {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const PREFIX: &str = ".omgs-stage-";
const MARKER: &str = ".omgs-lease";

// Create and lock the marker while holding the setup lock. A process killed
// during download automatically releases the lease, even on Windows.
fn stage(root: &Path) -> io::Result<(Stage, fs::File)> {
    let nonce = platform::random_nonce()?;
    let path = root.join(format!("{PREFIX}{nonce}"));
    platform::create_private_dir_new(&path)?;
    let dir = Stage(path);
    let mut lease = new_file(&dir.0.join(MARKER))?;
    lease.write_all(nonce.as_bytes())?;
    lease.try_lock()?;
    Ok((dir, lease))
}

fn cleanup(root: &Path) -> io::Result<()> {
    platform::check_private_dir(root)?;
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(nonce) = name.to_str().and_then(|s| s.strip_prefix(PREFIX)) else {
            continue;
        };
        let path = entry.path();
        if nonce.len() != 64
            || !nonce.bytes().all(|b| b.is_ascii_hexdigit())
            || platform::check_private_dir(&path).is_err()
            || !platform::read_private_bounded_in(&path, Path::new(MARKER), 64)
                .is_ok_and(|v| v == nonce.as_bytes())
        {
            continue;
        }
        let Ok(Some(lease)) = platform::open_single_link(&path.join(MARKER)) else {
            continue;
        };
        if lease.try_lock().is_ok() {
            drop(lease);
            if let Err(e) = fs::remove_dir_all(&path) {
                crate::out::line(&format!(
                    "Warning: could not clear interrupted setup folder {} ({e})",
                    path.display()
                ));
            }
        }
    }
    Ok(())
}

fn mb(bytes: u64) -> String {
    if bytes < 10_000 {
        return "<0.01 MB".into();
    }
    format!("{:.2} MB", bytes as f64 / 1_000_000.0)
}

struct Item {
    name: &'static str,
    purpose: &'static str,
    pins: Vec<Pin>,
    state: String,
    offer: bool,
    extra: bool,
}
impl Pin {
    fn host(self) -> &'static str {
        self.url.split('/').nth(2).unwrap()
    }
    fn size_label(self) -> String {
        if let Some((_, estimate, _)) = DBS.iter().find(|(name, ..)| *name == self.name) {
            format!(
                "about {estimate} MB (safety limit {} MB)",
                self.size.div_ceil(1_000_000)
            )
        } else {
            mb(self.size)
        }
    }
    fn detail(self) -> String {
        let filename = self.url.rsplit('/').next().unwrap();
        format!(
            "{} {} ({filename}) | {} | {} | {}",
            self.name,
            self.version,
            self.host(),
            self.size_label(),
            self.license
        )
    }
}
const ASK: &str = "Download? Type yes, list for file details, or press Enter to skip.";
impl Item {
    fn size(&self) -> String {
        let n = self.pins.len();
        if n == 1 {
            return format!("1 file, {}", self.pins[0].size_label());
        }
        format!("{n} files, {}", mb(self.pins.iter().map(|p| p.size).sum()))
    }
    fn label(&self) -> String {
        if self.name == "rules" {
            let (commit, date) = self.version().split_once('+').unwrap();
            format!("{} ({date})", &commit[..8])
        } else {
            self.version().into()
        }
    }
    fn prompt(&self, root: &Path) -> String {
        let mut hosts = Vec::new();
        for p in &self.pins {
            if !hosts.contains(&p.host()) {
                hosts.push(p.host());
                if p.host() == "github.com" {
                    hosts.push("release-assets.githubusercontent.com");
                }
            }
        }
        let title = match self.name {
            "semgrep" => "Semgrep",
            "rules" => "Semgrep security rules",
            "osv-scanner" => "OSV-Scanner",
            "gitleaks" => "Gitleaks",
            "trufflehog" => "TruffleHog",
            other => other,
        };
        let license = if self.name == "semgrep" {
            let python = self.pins.iter().find(|p| p.name == "Python").unwrap();
            let semgrep = self.pins.iter().find(|p| p.name == "semgrep").unwrap();
            format!(
                "{}; Python {} ({}); {} packages under MIT, BSD, Apache, MPL-2.0 (certifi) and other licences",
                semgrep.license,
                python.version,
                python.license,
                self.pins.len() - 2
            )
        } else {
            self.pins[0].license.into()
        };
        let note = if db(self.name) {
            "\nThis archive changes daily and has no fixed checksum."
        } else if self.name == "semgrep" {
            "\nSemgrep needs local rules. Setup offers them separately if missing."
        } else {
            ""
        };
        let path = folder(root, self.name);
        format!(
            "{title} {} for {}\n{} | {}\nLicence: {license}\nFolder: {}{note}\n{ASK}",
            self.label(),
            self.purpose,
            hosts.join(", "),
            self.size(),
            platform::escape_controls(&path.to_string_lossy())
        )
    }
    fn confirm(&self, root: &Path, terminal: &mut Terminal, remove: bool) -> Result<bool, String> {
        let prompt = if remove {
            format!(
                "Remove the OMGS copy of {}? Type yes or press Enter to skip.",
                self.name
            )
        } else {
            self.prompt(root)
        };
        let mut details = Vec::new();
        loop {
            let answer = terminal.ask(details.iter().map(String::as_str).chain(prompt.lines()))?;
            match answer.trim_end_matches(['\r', '\n']) {
                "yes" => return Ok(true),
                "list" if !remove => details = self.pins.iter().map(|p| p.detail()).collect(),
                _ => return Ok(false),
            }
        }
    }
    fn version(&self) -> &str {
        self.pins
            .iter()
            .find(|p| p.name == self.name)
            .map_or("daily", |p| p.version)
    }
}

fn python_path(dest: &Path) -> io::Result<String> {
    let python = dest.join("python3.12/bin/python3.12");
    let text = python.to_str().ok_or_else(|| invalid("Python path"))?;
    if text.contains(char::is_whitespace) || text.len() > 240 {
        return Err(invalid("unsupported Python path"));
    }
    Ok(text.into())
}

fn matches_project(name: &str, project: &Path) -> bool {
    let files: &[&str] = match name {
        "crates.io" => &["Cargo.lock"],
        "Go" => &["go.sum", "go.mod"],
        "npm" => &[
            "package-lock.json",
            "yarn.lock",
            "pnpm-lock.yaml",
            "npm-shrinkwrap.json",
            "bun.lock",
        ],
        "PyPI" => &[
            "poetry.lock",
            "Pipfile.lock",
            "uv.lock",
            "requirements.txt",
            "pdm.lock",
        ],
        "Maven" => &["pom.xml", "gradle.lockfile"],
        "NuGet" => &["packages.lock.json", "packages.config"],
        _ => &[],
    };
    files.iter().any(|file| {
        fs::symlink_metadata(project.join(file))
            .is_ok_and(|m| m.is_file() && !platform::is_link(&m))
    })
}

fn plan(root: &Path, remove: bool) -> Vec<Item> {
    let pins = releases();
    let mut items = Vec::new();
    for (scanner, purpose) in SCANNERS.into_iter().zip([
        "finding exposed secrets",
        "Semgrep code checks",
        "finding more secret types",
        "checking dependencies",
    ]) {
        let name = scanner.name();
        let files: Vec<_> = pins
            .iter()
            .copied()
            .filter(|p| {
                p.name == name
                    || (name == "semgrep" && (p.name == "Python" || p.url.ends_with(".whl")))
            })
            .collect();
        let resolved = scanner.resolve();
        let installed = matches!(&resolved, Ok(Some(_)));
        let (mut state, mut offer) = match resolved {
            Ok(Some(s)) => (
                if s.source == "OMGS" {
                    format!("OMGS {}", version(name).unwrap_or_default())
                } else {
                    format!("your copy ({})", s.source)
                },
                false,
            ),
            Ok(None) => ("missing".into(), true),
            Err(e) => (e.into(), false),
        };
        if files.is_empty() && offer {
            state.push_str(if name == "semgrep" {
                ", install Semgrep in a dedicated Python environment and put its launcher on PATH"
            } else {
                ", no verified build for this platform"
            });
            offer = false;
        }
        if offer && name == "semgrep" && python_path(&root.join(name)).is_err() {
            state.push_str(", Python needs a shorter data path without spaces");
            offer = false;
        }
        if remove {
            offer = receipt(&folder(root, name), name).is_some();
        }
        if let Some(problem) = damage(scanner) {
            state = problem;
            offer = false;
        } else if let Some(reason) = scanner.missing_prerequisite() {
            state.push_str(&format!(", needs {reason}"));
        } else if installed {
            state.push_str(", ready");
        }
        items.push(Item {
            name,
            purpose,
            pins: files,
            state,
            offer,
            extra: false,
        });
    }
    let existing = std::env::var_os("OMGS_SEMGREP_CONFIG").is_some();
    let rules = root.join("rules");
    items.push(Item {
        name: "rules",
        purpose: "offline code checks",
        pins: pins.iter().copied().filter(|p| p.name == "rules").collect(),
        state: if existing {
            "your configuration"
        } else if rules.exists() {
            "installed"
        } else {
            "missing"
        }
        .into(),
        extra: false,
        offer: !existing && !rules.exists(),
    });
    let external = std::env::var_os("OMGS_OSV_DB").is_some()
        || platform::data_dir().is_some_and(|d| crate::sensors::has_osv_archive(&d.join("osv-db")));
    let project = std::env::current_dir().ok();
    for (name, _, url) in DBS {
        let exists = folder(root, name).exists();
        items.push(Item {
            name,
            purpose: "offline OSV dependency checks",
            pins: vec![Pin {
                name,
                url,
                version: "daily OSV database",
                license: "varies by advisory source (osv.dev)",
                hash: "",
                size: 384 << 20,
            }],
            state: if external {
                "your database selected"
            } else if exists {
                "refresh available"
            } else {
                "missing"
            }
            .into(),
            extra: !remove && !project.as_ref().is_some_and(|p| matches_project(name, p)),
            offer: !external,
        });
    }
    for item in items.iter_mut().filter(|i| db(i.name) || i.name == "rules") {
        let dest = folder(root, item.name);
        let record = receipt(&dest, item.name);
        if remove {
            item.offer = record.is_some();
        }
        if item.name == "rules" {
            if let Some(problem) = rules_damage() {
                item.state = problem;
                item.offer = false;
            }
        } else if dest.exists() && (record.is_none() || !dest.join("all.zip").is_file()) {
            item.state = repair(&dest);
            item.offer = false;
        }
    }
    items.sort_by_key(|item| match item.name {
        "gitleaks" => 0,
        "osv-scanner" => 1,
        "trufflehog" => 3,
        "semgrep" => 4,
        "rules" => 5,
        _ if item.extra => 6,
        _ => 2,
    });
    items
}

pub fn run(dry: bool, remove: bool) -> Result<(), String> {
    let root = root().ok_or("OMGS data directory unavailable")?;
    let items = plan(&root, remove);
    crate::out::line("Scanner / data | Local status | Proposed action");
    for item in &items {
        let action = if !item.offer {
            "skip".into()
        } else if remove {
            "remove OMGS copy".into()
        } else {
            format!(
                "{} ({}){}",
                item.label(),
                item.size(),
                if item.extra { " on request" } else { "" }
            )
        };
        crate::out::line(&format!("{} | {} | {action}", item.name, item.state));
        if dry && item.offer && !remove {
            for pin in &item.pins {
                crate::out::line(&format!("  {}", pin.detail()));
            }
        }
    }
    if dry {
        return Ok(());
    }
    if !io::stdin().is_terminal() {
        return Err("scanner setup needs an interactive terminal".into());
    }
    let mut terminal = Terminal::open()?;
    if !remove && download::curl().is_none() {
        return Err("System curl is missing. Install curl before setting up scanners.".into());
    }
    if root.exists() {
        platform::check_private_dir(&root).map_err(|_| "check private scanner storage")?;
        crate::runmeta::with_lock_file(&root.join(".setup.lock"), || {
            cleanup(&root).map_err(|_| "could not clear interrupted setup".into())
        })?;
    }
    let mut failed = false;
    let mut asked_extra = false;
    for item in items.into_iter().filter(|i| i.offer) {
        if item.extra && !asked_extra {
            asked_extra = true;
            if terminal
                .ask(["Show other OSV ecosystems? Type more or press Enter to skip."])?
                .trim_end_matches(['\r', '\n'])
                != "more"
            {
                break;
            }
        }
        if !item.confirm(&root, &mut terminal, remove)? {
            continue;
        }
        let _guard = crate::supervise::interruption::Guard::install()
            .map_err(|_| "cannot monitor interruption")?;
        let result = change(&root, &item, remove);
        if crate::supervise::interruption::pending() {
            return Err("scanner setup interrupted".into());
        }
        if let Err(e) = result {
            failed = true;
            crate::out::line(&format!("{}: {e}", item.name));
            if e == "download interrupted" {
                return Err(e);
            }
        }
    }
    if failed {
        Err("some scanner changes failed, run omgs doctor".into())
    } else {
        Ok(())
    }
}

fn change(root: &Path, item: &Item, remove: bool) -> Result<(), String> {
    let storage = "check private scanner storage and free space";
    for path in [
        root.parent().unwrap().parent().unwrap(),
        root.parent().unwrap(),
        root,
    ] {
        platform::create_private_tree(path).map_err(|_| storage)?;
    }
    let dest = folder(root, item.name);
    let (stage, _lease) = crate::runmeta::with_lock_file(&root.join(".setup.lock"), || {
        stage(root).map_err(|_| storage.to_string())
    })?;
    let payload = stage.0.join("payload");
    if !remove {
        platform::create_private_dir_new(&payload).map_err(|_| storage)?;
        for (i, pin) in item.pins.iter().copied().enumerate() {
            crate::out::line(&format!(
                "Downloading {} of {} ({})…",
                i + 1,
                item.pins.len(),
                pin.size_label()
            ));
            let file = stage.0.join("download");
            download::fetch(pin, &file).map_err(|e| match e.kind() {
                io::ErrorKind::Interrupted => "download interrupted",
                io::ErrorKind::TimedOut => {
                    "download timed out, check your connection and try again"
                }
                io::ErrorKind::StorageFull => "disk full",
                _ => "download failed, check HTTPS, size limits and disk space",
            })?;
            prepare(pin, &file, &payload, item.name).map_err(|e| match e.kind() {
                io::ErrorKind::Interrupted => "download interrupted",
                io::ErrorKind::InvalidData if item.name == "rules" => {
                    "rules archive check failed, a newer OMGS version is needed"
                }
                io::ErrorKind::InvalidData => "SHA-256 or archive check failed",
                _ => "cannot unpack safely, check archive and free space",
            })?;
            if file.exists() {
                fs::remove_file(file).map_err(|_| storage)?;
            }
        }
        finish(item, &payload, &dest)
            .map_err(|_| "cannot finish installation, check private storage and executable")?;
    }
    crate::runmeta::with_lock_file(&root.join(".setup.lock"), || {
        publish(&payload, &dest, item.name, remove).map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                "already installed by another setup".to_string()
            } else if e.kind() == io::ErrorKind::InvalidData {
                repair(&dest)
            } else {
                "cannot publish change, check storage or another setup".to_string()
            }
        })
    })?;
    crate::out::line(&format!(
        "{} {}",
        item.name,
        if remove { "removed" } else { "installed" }
    ));
    Ok(())
}

fn prepare(pin: Pin, file: &Path, payload: &Path, name: &str) -> io::Result<()> {
    if !pin.hash.is_empty() && sha256::digest_file(file)? != pin.hash {
        return Err(io::ErrorKind::InvalidData.into());
    }
    if db(name) {
        archive::zip(file, payload, "database")?;
        fs::rename(file, payload.join("all.zip"))
    } else if name == "osv-scanner" {
        archive::executable(&fs::File::open(file)?)?;
        fs::rename(file, payload.join(binary(name)))
    } else if pin.name == "Python" {
        archive::tar(file, &payload.join("python3.12"), "Python")
    } else if pin.url.ends_with(".whl") {
        archive::zip(
            file,
            &payload.join("python3.12/lib/python3.12/site-packages"),
            "wheel",
        )
    } else if pin.url.ends_with(".zip") {
        archive::zip(file, payload, &binary(name))
    } else if name == "rules" {
        platform::create_private_dir_new(&payload.join("security"))?;
        archive::tar(file, &payload.join("security"), "rules")
    } else {
        archive::tar(file, payload, &binary(name))
    }
}
fn finish(item: &Item, payload: &Path, dest: &Path) -> io::Result<()> {
    let name = item.name;
    if name == "semgrep" {
        let text = python_path(dest)?;
        if !payload.join("python3.12/bin/python3.12").is_file() {
            return Err(invalid("missing Python executable"));
        }
        let mut launcher = new_file(&payload.join(binary(name)))?;
        writeln!(
            launcher,
            "#!{text} -IB\nimport os, sys\nfrom semgrep.console_scripts.pysemgrep import main\nif __name__ == '__main__':\n    rules = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'rules', 'security')\n    if '--config' in sys.argv and sys.argv[sys.argv.index('--config') + 1:][:1] == [rules]:\n        sys.argv.insert(2, '--x-rule-validation=none')\n    main()"
        )?;
        archive::executable(&launcher)?;
        launcher.sync_all()?;
    }
    if !db(name) && name != "rules" && !payload.join(binary(name)).is_file() {
        return Err(invalid("missing executable"));
    }
    let record = Receipt {
        name: name.into(),
        version: item.version().into(),
        installed: crate::runmeta::now_ms(),
        digest: fingerprint(payload)?,
        pending: None,
    };
    platform::write_private_new(&payload.join(".receipt"), &serde_json::to_vec(&record)?)
}
fn publish(payload: &Path, dest: &Path, name: &str, remove: bool) -> io::Result<()> {
    platform::create_private_tree(dest.parent().unwrap())?;
    crate::supervise::check_interrupted()?;
    if !remove && matches!(fs::symlink_metadata(dest),Err(e) if e.kind()==io::ErrorKind::NotFound) {
        return fs::rename(payload, dest);
    }
    let mut record = receipt(dest, name).ok_or_else(|| invalid("no receipt"))?;
    let current = fingerprint(dest)?;
    if current != record.digest && record.pending.as_ref() != Some(&current) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    if remove {
        return fs::rename(dest, payload);
    }
    if !db(name) {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    // Pre-commit both allowed hashes. An interruption on either side of the
    // atomic ZIP replacement leaves a removable, valid generation. The ZIP
    // mtime is the download date and travels with the active generation.
    let new = receipt(payload, name).ok_or_else(|| invalid("no receipt"))?;
    record.digest = current;
    record.pending = Some(new.digest);
    crate::runmeta::write_atomic_bytes(&dest.join(".receipt"), &serde_json::to_vec(&record)?)?;
    fs::rename(payload.join("all.zip"), dest.join("all.zip"))
}

#[cfg(test)]
mod tests {
    use super::*;
    pub(super) fn scratch() -> Stage {
        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(platform::random_nonce().unwrap());
        platform::create_private_dir_new(&dir).unwrap();
        Stage(dir)
    }
    #[test]
    fn plan_shows_escaped_destinations_and_estimates() {
        let dir = scratch();
        let items = plan(&dir.0, false);
        let prompt = |name| {
            items
                .iter()
                .find(|item| item.name == name)
                .unwrap()
                .prompt(Path::new("a\nb"))
        };
        assert!(prompt("npm").contains("about 226 MB (safety limit 403 MB)"));
        let rules = prompt("rules");
        assert!(rules.contains("a\\nb"));
        assert!(rules.contains("internal business purposes only"));
        assert!(rules.contains("58d30412 (2026-12-30)"));
    }

    #[test]
    fn release_table() {
        for line in include_str!("scanner_setup/releases.tsv").lines().skip(1) {
            let fields: Vec<_> = line.split('\t').collect();
            assert_eq!(fields.len(), 7);
            assert!(fields[4].starts_with("https://"));
            assert!(fields[5].parse::<u64>().unwrap() > 0);
            assert_eq!(fields[6].len(), 64);
            assert!(fields[6].bytes().all(|b| b.is_ascii_hexdigit()));
            assert!(!fields[3].is_empty() && fields[3] != "?");
        }
    }
    #[test]
    fn tampered_or_truncated_download_never_activates() {
        let dir = scratch();
        let file = dir.0.join("download");
        let pin = Pin {
            name: "osv-scanner",
            version: "test",
            license: "test",
            url: "https://github.com/test",
            size: 3,
            hash: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        };
        for bad in ["ab", "abd", "abcd"] {
            fs::write(&file, bad).unwrap();
            assert!(prepare(pin, &file, &dir.0, pin.name).is_err());
            assert!(!dir.0.join(binary(pin.name)).exists());
        }
        fs::write(&file, "abc").unwrap();
        prepare(pin, &file, &dir.0, pin.name).unwrap();
        assert_eq!(fs::read(dir.0.join(binary(pin.name))).unwrap(), b"abc");
    }
    #[test]
    fn refresh_and_removal_preserve_user_files() {
        let dir = scratch();
        let dest = dir.0.join("active");
        let item = Item {
            name: "Go",
            purpose: "test",
            pins: vec![],
            state: String::new(),
            offer: true,
            extra: false,
        };
        for n in ["one", "two"] {
            let payload = dir.0.join(n);
            platform::create_private_dir_new(&payload).unwrap();
            platform::write_private_new(&payload.join("all.zip"), n.as_bytes()).unwrap();
            finish(&item, &payload, &dest).unwrap();
            publish(&payload, &dest, "Go", false).unwrap();
            assert_eq!(fs::read_to_string(dest.join("all.zip")).unwrap(), n);
        }
        let removed = dir.0.join("removed");
        let extra = dest.join("mine");
        platform::write_private_new(&extra, b"user").unwrap();
        assert!(publish(&removed, &dest, "Go", true).is_err());
        assert_eq!(fs::read(&extra).unwrap(), b"user");
        fs::remove_file(extra).unwrap();
        publish(&removed, &dest, "Go", true).unwrap();
        assert!(!dest.exists());
    }
    #[test]
    fn component_plan_groups_dependencies_and_orders_local_databases() {
        let dir = scratch();
        fs::write(dir.0.join("Cargo.lock"), []).unwrap();
        assert!(matches_project("crates.io", &dir.0));
        assert!(!matches_project("npm", &dir.0));
        let items = plan(&dir.0, false);
        let at = items.iter().position(|i| i.name == "semgrep").unwrap();
        assert_eq!(items[at + 1].name, "rules");
        if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
            let text = items[at].prompt(&dir.0);
            let files = &items[at].pins;
            let bytes = files.iter().map(|p| p.size).sum::<u64>();
            assert!(text.contains(&format!("{} files, {}", files.len(), mb(bytes))));
            assert!(text.contains(&format!("{} packages", files.len() - 2)));
            for label in [
                "github.com",
                "release-assets.githubusercontent.com",
                "files.pythonhosted.org",
                "LGPL",
                "Python",
            ] {
                assert!(text.contains(label), "{text}");
            }
        }
    }

    #[test]
    fn rules_fixture() {
        let Ok(file) = std::env::var("OMGS_LOCAL_RULES_FIXTURE") else {
            return;
        };
        let dir = scratch();
        let pin = releases().into_iter().find(|p| p.name == "rules").unwrap();
        prepare(pin, Path::new(&file), &dir.0, "rules").unwrap();
        assert!(dir.0.join("LICENSE").is_file());
        assert_eq!(fs::read_dir(dir.0.join("security")).unwrap().count(), 1677);
    }

    #[test]
    fn a_completed_installation_wins_a_publication_race() {
        let dir = scratch();
        let dest = dir.0.join("active");
        let payload = dir.0.join("payload");
        platform::create_private_dir_new(&payload).unwrap();
        let item = plan(&dir.0, false)
            .into_iter()
            .find(|i| i.name == "gitleaks")
            .unwrap();
        platform::write_private_new(&payload.join(binary(item.name)), b"winner").unwrap();
        finish(&item, &payload, &dest).unwrap();
        publish(&payload, &dest, item.name, false).unwrap();
        assert_eq!(
            publish(&payload, &dest, item.name, false)
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(dest.join(binary(item.name))).unwrap(), b"winner");
    }

    #[test]
    fn concurrent_publication_has_one_winner() {
        let dir = scratch();
        let dest = dir.0.join("active");
        let winners = std::thread::scope(|scope| {
            let workers = ["first", "second"].map(|v| {
                let root = &dir.0;
                let dest = &dest;
                scope.spawn(move || {
                    let src = root.join(v);
                    platform::create_private_dir_new(&src).unwrap();
                    platform::write_private_new(&src.join("marker"), v.as_bytes()).unwrap();
                    crate::runmeta::with_lock_file(&root.join(".lock"), || {
                        publish(&src, dest, "tool", false).map_err(|e| e.to_string())
                    })
                    .is_ok()
                })
            });
            workers
                .into_iter()
                .map(|t| usize::from(t.join().unwrap()))
                .sum::<usize>()
        });
        assert_eq!(winners, 1);
        assert!(dest.join("marker").is_file());
    }
    #[test]
    fn native_tar_extracts_only_the_binary_and_rejects_links() {
        use flate2::{write::GzEncoder, Compression};
        for link in [false, true] {
            let dir = scratch();
            let file = dir.0.join("archive");
            let mut tar = tar::Builder::new(GzEncoder::new(
                new_file(&file).unwrap(),
                Compression::fast(),
            ));
            for name in ["README", "gitleaks"] {
                let mut header = tar::Header::new_gnu();
                header.set_mode(0o777);
                header.set_size(4);
                header.set_cksum();
                tar.append_data(&mut header, name, &b"fake"[..]).unwrap();
            }
            if link {
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_size(0);
                header.set_mode(0o777);
                tar.append_link(&mut header, "alias", "../outside").unwrap();
            }
            tar.into_inner().unwrap().finish().unwrap();
            let result = archive::tar(&file, &dir.0, "gitleaks");
            assert_eq!(result.is_err(), link);
            assert!(!dir.0.join("README").exists());
            assert!(fs::symlink_metadata(dir.0.join("alias")).is_err());
            assert_eq!(fs::read(dir.0.join("gitleaks")).unwrap(), b"fake");
        }
    }

    #[test]
    fn stale_setup_only_removes_abandoned_marked_directories() {
        let root = scratch();
        let (active, lease) = stage(&root.0).unwrap();
        let other = root
            .0
            .join(format!("{PREFIX}{}", platform::random_nonce().unwrap()));
        platform::create_private_dir_new(&other).unwrap();
        cleanup(&root.0).unwrap();
        assert!(active.0.exists());
        drop(lease);
        cleanup(&root.0).unwrap();
        assert!(!active.0.exists());
        assert!(other.exists());
    }
    #[test]
    fn duplicate_zip_names_are_rejected() {
        let dir = scratch();
        let file = dir.0.join("bad.zip");
        let mut zip = zip::ZipWriter::new(new_file(&file).unwrap());
        for name in ["a.json", "b.json"] {
            zip.start_file(name, zip::write::SimpleFileOptions::default())
                .unwrap();
            zip.write_all(br#"{"id":"test"}"#).unwrap();
        }
        drop(zip.finish().unwrap());
        archive::zip(&file, &dir.0, "database").unwrap();
        let mut bytes = fs::read(&file).unwrap();
        while let Some(i) = bytes.windows(6).position(|w| w == b"b.json") {
            bytes[i] = b'a';
        }
        fs::write(&file, bytes).unwrap();
        assert!(archive::zip(&file, &dir.0, "database").is_err());
    }
    #[test]
    fn hostile_zip_is_rejected() {
        let dir = scratch();
        let file = dir.0.join("bad.zip");
        let mut zip = zip::ZipWriter::new(new_file(&file).unwrap());
        zip.start_file("../outside.json", zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(br#"{"id":"test"}"#).unwrap();
        zip.finish().unwrap();
        assert!(archive::zip(&file, &dir.0, "database").is_err());
    }
}
