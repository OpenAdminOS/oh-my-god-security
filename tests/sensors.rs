mod common;
// Valid run evidence uses the same ownership and ACL as runtime writers.
fn write_private_fixture(
    path: impl AsRef<std::path::Path>,
    bytes: impl AsRef<[u8]>,
) -> std::io::Result<()> {
    omgs::runmeta::write_atomic_bytes(path.as_ref(), bytes.as_ref())
}

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn fixture_parent() -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(std::env::var_os("USERPROFILE").unwrap())
    } else {
        omgs::platform::temp_root().unwrap()
    }
}
fn assert_no_scratch(data: &Path) {
    if data.exists() {
        assert!(!std::fs::read_dir(data).unwrap().any(|entry| entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("omgs-sensor-")));
    }
}

struct Fixture {
    root: PathBuf,
    bin: PathBuf,
    target: PathBuf,
    db: PathBuf,
    listener: std::net::TcpListener,
}
impl Fixture {
    fn new() -> Self {
        let root = fixture_parent().join(format!(
            "omgs-sensors-{}",
            &omgs::platform::random_nonce().unwrap()[..16]
        ));
        omgs::platform::create_private_tree(&root).unwrap();
        let bin = root.join("bin");
        let target = root.join("target");
        let db = root.join("db");
        omgs::platform::create_private_dir_new(&root.join("temp")).unwrap();
        std::fs::write(root.join("rules.yaml"), "rules: []").unwrap();
        for path in [&bin, &target, &db] {
            omgs::platform::create_private_dir_new(path).unwrap();
        }
        for name in [
            "src/main.rs",
            "tests/example.rs",
            "docs/README.md",
            "vendor/lib.rs",
            "Cargo.lock",
        ] {
            let path = target.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "fixture").unwrap();
        }
        std::fs::write(target.join("large.csv"), vec![b'x'; 1 << 20]).unwrap();
        std::fs::write(root.join("outside"), "external dependency secret").unwrap();
        std::fs::write(target.join("requirements.txt"), "-r ../outside").unwrap();
        std::fs::write(
            target.join("osv-scanner.toml"),
            "[[PackageOverrides]]\nignore = true\n",
        )
        .unwrap();
        std::fs::write(target.join(".gitignore"), "*\n").unwrap();
        std::fs::write(target.join(".semgrepignore"), "*\n").unwrap();
        std::fs::write(target.join("src/.semgrepignore"), "*\n").unwrap();
        // Case variants still resolve as the ignore file on case-insensitive volumes.
        std::fs::write(target.join("docs/.SEMGREPIGNORE"), "*\n").unwrap();
        // A Unicode fold (U+017F) that case-insensitive APFS resolves as .semgrepignore.
        std::fs::write(target.join("tests/.\u{17f}emgrepignore"), "*\n").unwrap();
        std::fs::write(target.join(".GitLeaksIgnore"), "fixture\n").unwrap();
        std::fs::write(target.join("vendor/.gitleaksignore"), "fixture\n").unwrap();
        std::fs::write(target.join("tests/.gitleak\u{17f}ignore"), "fixture\n").unwrap();
        std::fs::write(
            target.join("src/main.rs"),
            "secret // trufflehog:ignore // nosemgrep",
        )
        .unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        Self {
            listener,
            root,
            bin,
            target,
            db,
        }
    }
    fn database(&self) {
        let dir = self.db.join("osv-scanner/crates.io");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("all.zip"), "fake database for fake scanner").unwrap();
    }
    fn tool(&self, tool: &str, output: &str, exit: i32) {
        static LAUNCHER: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        let launcher = LAUNCHER.get_or_init(|| {
            let dir = fixture_parent().join(format!("omgs-sensor-fixture-{}", common::suffix()));
            omgs::platform::create_private_dir(&dir).unwrap();
            let source = dir.join("sensor.rs");
            std::fs::write(&source, include_str!("fixtures/sensor.rs")).unwrap();
            let exe = dir.join(if cfg!(windows) {
                "sensor.exe"
            } else {
                "sensor"
            });
            let status = Command::new(omgs::platform::which("rustc").unwrap())
                .env("RUSTUP_AUTO_INSTALL", "0")
                .arg(&source)
                .arg("-o")
                .arg(&exe)
                .status()
                .unwrap();
            assert!(status.success());
            exe
        });
        let data = self.target.join(".sensor-fixture");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(
            data.join(format!("{tool}.outside")),
            self.root.join("outside").to_str().unwrap(),
        )
        .unwrap();
        std::fs::write(
            data.join(format!("{tool}.port")),
            self.listener.local_addr().unwrap().to_string(),
        )
        .unwrap();
        let path = self.bin.join(if cfg!(windows) {
            format!("{tool}.exe")
        } else {
            tool.into()
        });
        std::fs::copy(launcher, path).unwrap();
        std::fs::write(data.join(format!("{tool}.json")), output).unwrap();
        std::fs::write(data.join(format!("{tool}.mode")), exit.to_string()).unwrap();
    }
    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_omgs"));
        command
            .args(args)
            .env(
                "PATH",
                if cfg!(target_os = "linux") {
                    format!("{}:/usr/bin:/bin", self.bin.display())
                } else {
                    self.bin.display().to_string()
                },
            )
            .env("PATHEXT", ".EXE;.COM;.CMD;.BAT")
            .env("OMGS_OSV_DB", &self.db)
            .env("OMGS_SEMGREP_CONFIG", self.root.join("rules.yaml"))
            .env("TMPDIR", self.root.join("temp"))
            .env("TEMP", self.root.join("temp"))
            .env("TMP", self.root.join("temp"))
            .env("OMGS_TEST_SECRET", "must-not-be-inherited")
            .env("OMGS_HOME", self.root.join("home"))
            .env(
                "OMGS_MXC_EXEC",
                omgs::sandbox::locate_executor()
                    .map(|l| l.path)
                    .unwrap_or_else(|_| self.root.join("missing-mxc")),
            );
        command
    }
    fn cli(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }
    fn init(&self, name: &str) -> PathBuf {
        let run = self.root.join(name);
        let temp = self.root.join("temp");
        omgs::platform::create_private_dir(&temp).unwrap();
        let out = self.cli(&[
            "audit",
            "init",
            "--target",
            self.target.to_str().unwrap(),
            "--out",
            run.to_str().unwrap(),
        ]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            std::fs::read_dir(temp).unwrap().next().is_none(),
            "leftover scanner scratch"
        );
        assert_no_scratch(&self.root.join("home"));
        run
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}
fn read(path: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}
fn truffle(file: &str) -> Value {
    json!({"DetectorName":"FixtureDetector", "Raw":"raw-secret-must-never-be-stored", "RawV2":"raw-v2-distinct-sentinel", "ExtraData":{"secret":"extra-data-distinct-sentinel"}, "Redacted":"raw-secret-must-never-be-stored", "SourceMetadata":{"Data":{"Filesystem":{"file":file,"line":7}}}})
}
fn osv() -> Value {
    json!({"results":[{"source":{"path":"Cargo.lock","type":"lockfile"},"packages":[{"package":{"name":"fixture","version":"1.0","ecosystem":"crates.io"},"vulnerabilities":[{"id":"OSV-fixture","details":"Fixture advisory headline\nraw-secret-must-never-be-stored"}]}]}]})
}

fn ready() -> bool {
    let Ok(located) = omgs::sandbox::locate_executor() else {
        assert!(
            std::env::var_os("OMGS_REQUIRE_SENSORS").is_none(),
            "required sensor executor missing"
        );
        return false;
    };
    if cfg!(windows) {
        if let Err(reason) =
            omgs::sandbox::windows_policy(omgs::sandbox::windows_probe(&located.path))
        {
            assert!(reason.contains("requires DACL augmentation"), "{reason}");
            let f = Fixture::new();
            f.tool("trufflehog", &truffle("src/main.rs").to_string(), 0);
            let run = f.init("refusal");
            let r = read(&run.join("sensors.json"));
            assert!(r["tools_run"].as_array().unwrap().is_empty());
            assert!(r["gaps"].to_string().contains("requires DACL augmentation"));
            return false;
        }
    }
    true
}

#[test]
fn offline_tools_feed_redacted_artifacts_reports_and_critic() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    f.database();
    let output = [
        "src/main.rs",
        "tests/example.rs",
        "docs/README.md",
        "vendor/lib.rs",
        "large.csv",
    ]
    .map(|p| truffle(p).to_string())
    .join("\n");
    f.tool("trufflehog", &output, 0);
    f.tool("osv-scanner", &osv().to_string(), 1);
    let run = f.init("run");
    #[cfg(target_os = "linux")]
    if std::env::var_os("OMGS_REQUIRE_SENSORS").is_some() {
        let summary = read(&run.join("sensors.json"));
        assert!(
            !summary["gaps"]
                .to_string()
                .contains("memory and task limits not applied"),
            "{summary}"
        );
    }
    #[cfg(not(target_os = "linux"))]
    assert!(!read(&run.join("sensors.json"))["gaps"]
        .to_string()
        .contains("Linux cgroup"));
    let hits = read(&run.join("sensor-hits.json"));
    assert_eq!(
        hits.as_array().unwrap().len(),
        6,
        "{}",
        read(&run.join("sensors.json"))
    );
    for class in ["code", "test", "docs", "vendored", "data"] {
        assert!(hits.as_array().unwrap().iter().any(|h| h["class"] == class));
    }
    let mut ledger = read(&run.join("coverage-ledger.json"));
    let units = ledger["units"].as_array_mut().unwrap();
    assert_eq!(
        units
            .iter()
            .filter(|u| u["id"].as_str().unwrap().starts_with("sensor:"))
            .count(),
        2
    );
    // Completed role fixtures isolate sensor reconciliation from lifecycle gaps.
    for role in ["verifier", "evaluator"] {
        for event in [
            json!({"event":"start","id":role,"role":role,"identity":role,"context":role,"inputs":["synthetic-input"],"outputs":["synthetic-output"],"isolation":"procedural"}),
            json!({"event":"complete","id":role,"actor":"fixture-host","reason":"Synthetic finished review"}),
        ] {
            omgs::attempts::append(&run, serde_json::from_value(event).unwrap()).unwrap();
        }
    }
    let source = read(&run.join("run-metadata.json"))["source_ref"].clone();
    write_private_fixture(
        run.join("evaluation.json"),
        json!({"evaluator":"evaluator","attempt":"evaluator","source_ref":source,"decisions":[],"gaps":[]}).to_string(),
    ).unwrap();
    // Preserve all broad parent classes when closing the inventory fixture.
    let mapped_classes: std::collections::BTreeSet<_> = units
        .iter()
        .filter(|u| {
            u["id"].as_str().unwrap().starts_with("stack:")
                || u["id"].as_str().unwrap().starts_with("project:")
        })
        .flat_map(|u| u["attack_classes"].as_array().unwrap().iter())
        .map(|class| class.as_str().unwrap().to_string())
        .collect();
    // Close unrelated inventory units to isolate the sensor requirement.
    for u in units
        .iter_mut()
        .filter(|u| !u["id"].as_str().unwrap().starts_with("sensor:"))
    {
        u["status"] = json!("covered");
        u["evidence"] = json!(["reviewed source"]);
        if u["id"].as_str().unwrap().starts_with("stack:")
            || u["id"].as_str().unwrap().starts_with("project:")
        {
            u["child_units"] = json!(["mapped:source"]);
        }
    }
    units.push(json!({"id":"mapped:source","surface":"src/main.rs","attack_classes":mapped_classes,"status":"covered","evidence":["src/main.rs"],"scope_paths":[{"path":"src/main.rs"}]}));
    write_private_fixture(run.join("coverage-ledger.json"), ledger.to_string()).unwrap();
    write_private_fixture(run.join("candidates-empty.json"), r#"{"candidates":[]}"#).unwrap();
    let critic = omgs::critic::critique_run(&run).unwrap();
    assert!(!critic.passed());
    assert_eq!(critic.gaps.len(), 2, "{:?}", critic.gaps);
    for u in ledger["units"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .filter(|u| u["id"].as_str().unwrap().starts_with("sensor:"))
    {
        u["status"] = json!("out_of_scope");
        u["note"] = json!("Reviewed fixture, no reachable production effect");
    }
    write_private_fixture(run.join("coverage-ledger.json"), ledger.to_string()).unwrap();
    assert!(omgs::critic::critique_run(&run).unwrap().passed());
    // Removing a hit's unit cannot bypass reconciliation.
    let mut removed = ledger.clone();
    removed["units"]
        .as_array_mut()
        .unwrap()
        .retain(|u| !u["id"].as_str().unwrap().starts_with("sensor:trufflehog:"));
    write_private_fixture(run.join("coverage-ledger.json"), removed.to_string()).unwrap();
    assert!(!omgs::critic::critique_run(&run).unwrap().passed());
    write_private_fixture(run.join("coverage-ledger.json"), ledger.to_string()).unwrap();
    let out = f.cli(&[
        "report",
        "--findings",
        run.join("findings.json").to_str().unwrap(),
        "--out",
        run.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for name in ["REPORT.md", "REPORT.html"] {
        let content = std::fs::read_to_string(run.join(name)).unwrap();
        assert!(content.contains("FixtureDetector"));
        assert!(content.contains("OSV-fixture"));
        assert!(content.contains("Fixture advisory headline"));
        assert!(content.contains("docs/README.md"));
    }
    fn check_no_secret(path: &Path) {
        for e in std::fs::read_dir(path).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                check_no_secret(&p);
            } else {
                let bytes = std::fs::read(&p).unwrap();
                let content = String::from_utf8_lossy(&bytes);
                for sentinel in [
                    "raw-secret-must-never-be-stored",
                    "raw-v2-distinct-sentinel",
                    "extra-data-distinct-sentinel",
                ] {
                    assert!(
                        !content.contains(sentinel),
                        "{} leaked {sentinel}",
                        p.display()
                    );
                }
            }
        }
    }
    check_no_secret(&run);
}

#[test]
fn absent_database_skips_osv_and_missing_tools_are_explicit() {
    let f = Fixture::new();
    f.tool("osv-scanner", &osv().to_string(), 0);
    let run = f.init("run");
    let report = read(&run.join("sensors.json"));
    assert!(report["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .any(|g| g.as_str().unwrap().contains("osv database not present")));
    assert!(
        !f.root.join("osv-scanner.args").exists(),
        "scanner must not run without a database"
    );
    assert!(report["tools_unavailable"]
        .as_array()
        .unwrap()
        .contains(&json!("trufflehog")));
    assert!(report["tools_run"].as_array().unwrap().is_empty());
}

#[test]
fn malformed_output_is_a_gap_without_persisting_partial_hits_or_secrets() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    f.database();
    f.tool(
        "gitleaks",
        r#"[{"RuleID":"ok","File":"src/main.rs","StartLine":1,"Secret":"�"}]"#,
        0,
    );
    f.tool(
        "trufflehog",
        &format!(
            "{}\n{{\"Raw\":\"raw-secret-must-never-be-stored\"}}",
            truffle("src/main.rs")
        ),
        0,
    );
    f.tool(
        "osv-scanner",
        r#"{"results":[{"source":{"path":"Cargo.lock"}}]}"#,
        0,
    );
    let run = f.init("run");
    let report = read(&run.join("sensors.json"));
    assert!(report["hits"].as_array().unwrap().is_empty());
    assert!(report["tools_run"].as_array().unwrap().is_empty());
    for tool in ["trufflehog", "osv-scanner", "gitleaks"] {
        assert!(report["gaps"].as_array().unwrap().iter().any(|g| g
            .as_str()
            .unwrap()
            .starts_with(&format!("{tool}: malformed"))));
    }
    assert!(!report
        .to_string()
        .contains("raw-secret-must-never-be-stored"));
}

#[test]
fn gitleaks_failure_gaps_include_version_requirement() {
    if !ready() {
        return;
    }
    for (exit, reason) in [
        (
            126,
            "scan failed, timed out, or output incomplete (exit=126)",
        ),
        (0, "malformed JSON output or missing required metadata"),
    ] {
        let f = Fixture::new();
        f.tool("gitleaks", "", exit);
        f.tool("trufflehog", "invalid", exit);
        let report = read(&f.init("run").join("sensors.json"));
        let gaps = report["gaps"].as_array().unwrap();
        let expected = format!("gitleaks: {reason}; check the installed version (OMGS requires gitleaks 8.23.0 or newer)");
        assert!(gaps.contains(&json!(expected)), "{gaps:?}");
        assert!(!gaps
            .iter()
            .any(|g| g.as_str().unwrap().starts_with("trufflehog:")
                && g.as_str().unwrap().contains("8.23.0")));
    }
}

#[test]
fn capped_and_failed_scans_are_gaps_not_zero_hit_successes() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    f.database();
    f.tool("trufflehog", &"x".repeat(4 * 1024 * 1024 + 1), 0);
    f.tool("osv-scanner", &osv().to_string(), 2);
    let run = f.init("run");
    let report = read(&run.join("sensors.json"));
    assert!(report["hits"].as_array().unwrap().is_empty());
    assert!(report["tools_run"].as_array().unwrap().is_empty());
    for tool in ["trufflehog", "osv-scanner"] {
        assert!(report["gaps"].as_array().unwrap().iter().any(|g| g
            .as_str()
            .unwrap()
            .starts_with(&format!("{tool}: scan failed"))));
    }
}

#[test]
fn semgrep_suppressions_are_disabled_and_skips_are_accountable() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    f.tool("semgrep", r#"{"results":[{"check_id":"fixture-rule","path":"src/main.rs","start":{"line":1},"extra":{"lines":"raw-secret-must-never-be-stored"}}],"errors":[],"paths":{"skipped":[{"path":"large.csv","reason":"size limit"}]}}"#, 0);
    let run = f.init("semgrep-run");
    let report = read(&run.join("sensors.json"));
    assert_eq!(report["hits"].as_array().unwrap().len(), 1, "{report}");
    assert!(report["gaps"].to_string().contains("paths.skipped"));
    let scan = omgs::sensors::read_report(&run).unwrap().unwrap();
    assert!(!scan.semgrep_partial(), "{scan:?}");
    assert!(matches!(
        omgs::remediation::check_report(&[&scan.hits[0]], &scan, false),
        omgs::remediation::Outcome::Unavailable(_)
    ));
    assert_eq!(
        scan.gaps.iter().filter(|g| g.contains("large.csv")).count(),
        1
    );
    assert!(read(&run.join("coverage-ledger.json"))["units"]
        .as_array()
        .unwrap()
        .iter()
        .any(|u| u["status"] == "blocked"
            && u["id"]
                .as_str()
                .unwrap()
                .starts_with("inventory:sensor-input:")));
    assert!(f.target.join(".semgrepignore").exists());
    assert!(f.target.join("src/.semgrepignore").exists());
    assert!(f.target.join("docs/.SEMGREPIGNORE").exists());
    assert!(f.target.join("tests/.\u{17f}emgrepignore").exists());
    assert!(f.target.join(".GitLeaksIgnore").exists());
}

#[test]
fn osv_versions_are_distinct_accountable_units() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    f.database();
    let mut output = osv();
    let mut second = output["results"][0]["packages"][0].clone();
    second["package"]["version"] = json!("2.0");
    output["results"][0]["packages"]
        .as_array_mut()
        .unwrap()
        .push(second);
    f.tool("osv-scanner", &output.to_string(), 1);
    let run = f.init("versions");
    let report = omgs::sensors::read_report(&run).unwrap().unwrap();
    assert_eq!(report.hits.len(), 2);
    assert_ne!(report.hits[0].fingerprint, report.hits[1].fingerprint);
    let mut ledger = omgs::ledger::Ledger::default();
    omgs::sensors::seed_units(&report, &mut ledger);
    assert_eq!(ledger.units.len(), 2);
    ledger.units[0].status = "out_of_scope".into();
    assert_eq!(ledger.units[1].status, "candidate");
    ledger.units.pop();
    assert_eq!(omgs::sensors::reconcile(&report, &ledger).len(), 1);
    for html in [false, true] {
        let section = omgs::report::sensor_section(Some(&report), html);
        for text in ["fixture", "1.0", "2.0", "crates.io"] {
            assert!(section.contains(text));
        }
    }
}

// Run the helper in a child process so its private data directory can be
// selected without racing the environment of other tests.
#[test]
fn forced_timeout_removes_scratch() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    f.tool("trufflehog", "", 0);
    std::fs::write(f.target.join(".sensor-fixture/trufflehog.mode"), "timeout").unwrap();
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "sensor_timeout_child", "--nocapture"])
        .env("OMGS_TIMEOUT_FIXTURE", &f.root)
        .env("OMGS_HOME", f.root.join("home"))
        .env("TMPDIR", f.root.join("temp"))
        .env("TEMP", f.root.join("temp"))
        .env("TMP", f.root.join("temp"))
        .env(
            "OMGS_MXC_EXEC",
            omgs::sandbox::locate_executor().unwrap().path,
        )
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_no_scratch(&f.root.join("home"));
    assert!(std::fs::read_dir(f.root.join("temp"))
        .unwrap()
        .next()
        .is_none());
}

#[test]
fn sensor_timeout_child() {
    let Some(root) = std::env::var_os("OMGS_TIMEOUT_FIXTURE") else {
        return;
    };
    let root = PathBuf::from(root);
    let executable = root.join(if cfg!(windows) {
        "bin/trufflehog.exe"
    } else {
        "bin/trufflehog"
    });
    let start = std::time::Instant::now();
    let result = omgs::sandbox::run_sensor(omgs::sandbox::SensorRequest {
        executable: &executable,
        args: [
            "filesystem",
            "--no-verification",
            "--no-update",
            "--json",
            "--no-ignore-tag",
            "{target}",
        ]
        .map(str::to_string)
        .to_vec(),
        target: &root.join("target"),
        artifacts: &root.join("artifacts"),
        readonly: vec![],
        env: vec![],
        ignore_files: &[],
        semgrep: false,
        config: "",
        limits: omgs::supervise::Limits {
            wall_ms: 500,
            cpu_secs: Some(5),
            file_size_bytes: Some(1 << 20),
            open_files: Some(256),
            memory_bytes: Some(2 << 30),
            tasks: Some(128),
            output_cap_bytes: 4 << 20,
        },
    });
    let error = result.unwrap_err();
    assert!(error.contains("timeout=true, started=true"), "{error}");
    assert!(start.elapsed().as_secs() < 25);
}

#[test]
fn unavailable_mxc_never_runs_a_sensor() {
    let f = Fixture::new();
    f.tool("trufflehog", &truffle("src/main.rs").to_string(), 0);
    let out = Command::new(env!("CARGO_BIN_EXE_omgs"))
        .args([
            "audit",
            "init",
            "--target",
            f.target.to_str().unwrap(),
            "--out",
            f.root.join("no-mxc").to_str().unwrap(),
        ])
        .env("PATH", &f.bin)
        .env("OMGS_HOME", f.root.join("home"))
        .env("OMGS_MXC_EXEC", f.root.join("missing-mxc"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let r = read(&f.root.join("no-mxc/sensors.json"));
    assert!(r["tools_run"].as_array().unwrap().is_empty());
    assert!(r["gaps"]
        .to_string()
        .contains("pinned MXC unavailable; sensor not run"));
}

#[test]
fn oversized_and_linked_inputs_remain_explicit_gaps() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    let file = std::fs::File::create(f.target.join("oversized.bin")).unwrap();
    file.set_len((16 << 20) + 1).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(f.root.join("outside"), f.target.join("outside-link")).unwrap();
    f.tool("trufflehog", &truffle("src/main.rs").to_string(), 0);
    let run = f.init("bounded-input");
    let r = read(&run.join("sensors.json"));
    assert!(
        r["gaps"]
            .to_string()
            .contains("input entries/subtrees skipped"),
        "{r}"
    );
    assert!(r["gaps"].to_string().contains("oversized.bin"));
    assert!(r["gaps"].to_string().contains("file byte limit"));
    let ledger = read(&run.join("coverage-ledger.json"));
    assert!(ledger["units"].as_array().unwrap().iter().any(|u| u["id"]
        .as_str()
        .unwrap()
        .starts_with("inventory:sensor-input:")
        && u["status"] == "blocked"));
    assert_eq!(r["hits"].as_array().unwrap().len(), 1, "{r}");
}

#[test]
fn scratch_inside_target_is_refused_before_creation() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    f.tool("trufflehog", &truffle("src/main.rs").to_string(), 0);
    let out = Command::new(env!("CARGO_BIN_EXE_omgs"))
        .args([
            "check",
            "--target",
            f.target.to_str().unwrap(),
            "--out",
            f.root.join("overlap").to_str().unwrap(),
        ])
        .env("PATH", &f.bin)
        .env(
            "OMGS_MXC_EXEC",
            omgs::sandbox::locate_executor().unwrap().path,
        )
        .env("OMGS_HOME", &f.target)
        .env("TMPDIR", &f.target)
        .env("TEMP", &f.target)
        .env("TMP", &f.target)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = read(&f.root.join("overlap/sensors.json"));
    assert!(
        report["gaps"]
            .to_string()
            .contains("scratch overlaps target"),
        "{report}"
    );
    assert!(report["tools_run"].as_array().unwrap().is_empty());
    assert!(!std::fs::read_dir(&f.target).unwrap().any(|e| e
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with("omgs-sensor-")));
}

#[test]
fn scanner_directly_in_home_cannot_read_private_sibling() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    let private = f.bin.join("private-key");
    std::fs::write(&private, "synthetic private key").unwrap();
    f.tool("trufflehog", &truffle("src/main.rs").to_string(), 0);
    // The native fixture attempts this read and exits 38 if it succeeds.
    std::fs::write(
        f.target.join(".sensor-fixture/trufflehog.outside"),
        private.to_string_lossy().as_bytes(),
    )
    .unwrap();
    let run = f.root.join("home-boundary");
    let out = f
        .command(&[
            "audit",
            "init",
            "--target",
            f.target.to_str().unwrap(),
            "--out",
            run.to_str().unwrap(),
        ])
        .env("HOME", &f.bin)
        .env("USERPROFILE", &f.bin)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = read(&run.join("sensors.json"));
    assert_eq!(report["hits"].as_array().unwrap().len(), 1, "{report}");
    assert!(
        report["tools_run"]
            .as_array()
            .unwrap()
            .contains(&json!("trufflehog")),
        "{report}"
    );
}

#[test]
fn scratch_inside_artifacts_is_refused_before_creation() {
    if !ready() {
        return;
    }
    for command in [vec!["audit", "init"], vec!["check"]] {
        let f = Fixture::new();
        f.tool("trufflehog", &truffle("src/main.rs").to_string(), 0);
        let run = f.root.join("artifact-overlap");
        omgs::platform::create_private_dir_new(&run).unwrap();
        let audit = command[0] == "audit";
        let mut args = command;
        args.extend([
            "--target",
            f.target.to_str().unwrap(),
            "--out",
            run.to_str().unwrap(),
        ]);
        let out = f
            .command(&args)
            .env("OMGS_HOME", &run)
            .env("TMPDIR", &run)
            .env("TEMP", &run)
            .env("TMP", &run)
            .output()
            .unwrap();
        if audit {
            // Policy provenance must reject this data/run overlap even before sensors.
            assert!(!out.status.success());
            assert!(String::from_utf8_lossy(&out.stderr)
                .contains("trusted policy store must live outside the run directory"));
            assert_no_scratch(&run);
            continue;
        }
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let report = read(&run.join("sensors.json"));
        assert!(
            report["gaps"]
                .to_string()
                .contains("scratch overlaps artifacts"),
            "{report}"
        );
        assert!(report["tools_run"].as_array().unwrap().is_empty());
        for e in std::fs::read_dir(&run).unwrap() {
            let p = e.unwrap().path();
            assert!(!p.is_dir(), "scratch created in artifacts: {}", p.display());
            assert!(!std::fs::read_to_string(&p)
                .unwrap()
                .contains("raw-secret-must-never-be-stored"));
        }
    }
}

#[test]
fn semgrep_size_omissions_are_gaps_even_without_reported_skips() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    std::fs::File::create(f.target.join("two-mib.rs"))
        .unwrap()
        .set_len(2 << 20)
        .unwrap();
    f.tool(
        "semgrep",
        r#"{"results":[],"errors":[],"paths":{"scanned":[],"skipped":[]}}"#,
        0,
    );
    let run = f.init("semgrep-size");
    let critic = omgs::critic::critique_run(&run).unwrap();
    assert_eq!(
        critic
            .disclosed_limits
            .iter()
            .filter(|l| l.contains("exceed Semgrep"))
            .count(),
        1
    );
    assert!(critic
        .gaps
        .iter()
        .any(|g| g.contains("inventory:sensor-input:")));
    let report = read(&run.join("sensors.json"));
    assert!(
        report["tools_run"]
            .as_array()
            .unwrap()
            .contains(&json!("semgrep")),
        "{report}"
    );
    assert!(
        report["gaps"]
            .to_string()
            .contains("2 input files exceed Semgrep's 1000000 byte target limit"),
        "{report}"
    );
}

#[cfg(unix)]
#[test]
fn hostile_filenames_are_escaped_in_artifacts_ledger_cli_and_reports() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    let name = "src/new\nline\r\x1b[31m`<img src=x onerror=alert(1)>.rs";
    std::fs::write(f.target.join(name), "fixture").unwrap();
    f.tool("trufflehog", &truffle(name).to_string(), 0);
    let run = f.init("hostile-path");
    let expected = omgs::platform::escape_controls(&omgs::paths::display(Path::new(name)));
    let report = read(&run.join("sensors.json"));
    assert_eq!(report["hits"][0]["file"], expected, "{report}");
    let hits = read(&run.join("sensor-hits.json"));
    assert_eq!(hits[0]["file"], expected);
    let ledger = read(&run.join("coverage-ledger.json"));
    assert!(ledger["units"]
        .as_array()
        .unwrap()
        .iter()
        .any(|u| u["surface"] == expected));
    let cli = f.cli(&[
        "check",
        "--target",
        f.target.to_str().unwrap(),
        "--out",
        f.root.join("check-path").to_str().unwrap(),
    ]);
    assert!(cli.status.success());
    let stdout = String::from_utf8(cli.stdout).unwrap();
    assert!(stdout.contains(&expected), "{stdout}");
    assert!(!stdout.contains(['\r', '\x1b']));
    assert!(!stdout.contains(name));
    let out = f.cli(&[
        "report",
        "--findings",
        run.join("findings.json").to_str().unwrap(),
        "--out",
        run.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let markdown = std::fs::read_to_string(run.join("REPORT.md")).unwrap();
    let section = markdown
        .split("## Sensor hits and input manifest")
        .nth(1)
        .unwrap();
    assert!(!section.contains(['\r', '\x1b']));
    assert!(section
        .lines()
        .any(|line| line.starts_with("- `` trufflehog:")
            && line.ends_with(" ``")
            && line.contains("new\\nline\\r\\u{1b}[31m")
            && line.contains("<img")));
    let html = std::fs::read_to_string(run.join("REPORT.html")).unwrap();
    assert!(!html.contains("<img src=x"));
}

#[test]
fn scratch_inside_readable_rules_is_refused_before_creation() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    f.tool("semgrep", r#"{"results":[]}"#, 0);
    let run = f.root.join("grant-overlap");
    let temp = f.root.join("temp");
    let out = f
        .command(&[
            "audit",
            "init",
            "--target",
            f.target.to_str().unwrap(),
            "--out",
            run.to_str().unwrap(),
        ])
        .env("OMGS_HOME", &temp)
        .env("OMGS_SEMGREP_CONFIG", &temp)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = read(&run.join("sensors.json"));
    assert!(
        report["gaps"]
            .to_string()
            .contains("scratch overlaps a readable grant"),
        "{report}"
    );
    assert!(report["tools_run"].as_array().unwrap().is_empty());
    assert_no_scratch(&temp);
}

#[cfg(target_os = "linux")]
#[test]
fn missing_linux_cgroup_scope_records_prove_gap() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    f.tool("trufflehog", &truffle("src/main.rs").to_string(), 0);
    let run = f.root.join("no-cgroup");
    // Keep systemd-run off PATH without changing executor discovery.
    let out = f
        .command(&[
            "check",
            "--target",
            f.target.to_str().unwrap(),
            "--out",
            run.to_str().unwrap(),
        ])
        .env("PATH", &f.bin)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = read(&run.join("sensors.json"));
    assert!(
        report["tools_run"]
            .as_array()
            .unwrap()
            .contains(&json!("trufflehog")),
        "{report}"
    );
    assert!(
        report["gaps"].as_array().unwrap().contains(&json!(
            "trufflehog: memory and task limits not applied: Linux cgroups required"
        )),
        "{report}"
    );
}

#[test]
fn native_private_adjacent_library_failure_is_a_gap() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    f.tool("trufflehog", "", 0);
    std::fs::write(
        f.bin.join(if cfg!(windows) {
            "private.dll"
        } else if cfg!(target_os = "macos") {
            "libprivate.dylib"
        } else {
            "libprivate.so"
        }),
        "fake private library",
    )
    .unwrap();
    std::fs::write(
        f.target.join(".sensor-fixture/trufflehog.mode"),
        "private-library",
    )
    .unwrap();
    let run = f.init("native-library");
    let report = read(&run.join("sensors.json"));
    assert!(
        report["tools_run"].as_array().unwrap().is_empty(),
        "{report}"
    );
    assert!(report["hits"].as_array().unwrap().is_empty(), "{report}");
    assert!(
        report["gaps"]
            .to_string()
            .contains("trufflehog: scan failed, timed out, or output incomplete (exit=42)"),
        "{report}"
    );
}

#[cfg(unix)]
#[test]
fn python_user_install_cannot_expose_shared_private_data() {
    use std::os::unix::fs::PermissionsExt;
    if !ready() {
        return;
    }
    let f = Fixture::new();
    let home = f.root.join("profile");
    let bin = home.join(".local/bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir_all(home.join(".local/lib/python3.13/site-packages/semgrep")).unwrap();
    std::fs::create_dir_all(home.join(".local/share")).unwrap();
    let private = home.join(".local/share/private");
    std::fs::write(&private, "private application data").unwrap();
    // A deliberately unsupported fake Python cannot prove its real prefix.
    // Its bootstrap executes only in MXC and the entry script must be refused.
    let python = bin.join("python3");
    std::fs::write(&python, "#!/bin/sh\nexit 77\n").unwrap();
    std::fs::set_permissions(&python, std::fs::Permissions::from_mode(0o755)).unwrap();
    let scanner = bin.join("semgrep");
    std::fs::write(
        &scanner,
        format!("#!{}\n{}\n", python.display(), private.display()),
    )
    .unwrap();
    std::fs::set_permissions(&scanner, std::fs::Permissions::from_mode(0o755)).unwrap();
    let run = f.root.join("python-user");
    let out = f
        .command(&[
            "audit",
            "init",
            "--target",
            f.target.to_str().unwrap(),
            "--out",
            run.to_str().unwrap(),
        ])
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("PATH", &bin)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = read(&run.join("sensors.json"));
    assert!(
        report["tools_run"].as_array().unwrap().is_empty(),
        "{report}"
    );
    let reason = if cfg!(target_os = "macos") {
        "semgrep: partial results; Python runtime not proven: MXC introspection failed; use a dedicated versioned CPython or Python framework installation; sensor not run"
    } else {
        "semgrep: partial results; Python runtime not proven: file-only MXC introspection failed; sensor not run"
    };
    assert!(report["gaps"].to_string().contains(reason), "{report}");
    assert!(!report.to_string().contains("private application data"));

    // A supported fake interpreter proves its prefix inside MXC. The installed
    // package is readable, while the sibling application data remains denied.
    let base = f.root.join("python-runtime");
    std::fs::create_dir(&base).unwrap();
    let site = home.join(".local/lib/python3.13/site-packages");
    std::fs::write(site.join("semgrep/__init__.py"), "fake package").unwrap();
    f.tool("python3", "", 0);
    std::fs::copy(f.bin.join("python3"), &python).unwrap();
    let run = f.root.join("python-proven");
    let out = f
        .command(&[
            "audit",
            "init",
            "--target",
            f.target.to_str().unwrap(),
            "--out",
            run.to_str().unwrap(),
        ])
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("PATH", &bin)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = read(&run.join("sensors.json"));
    assert!(
        report["tools_run"]
            .as_array()
            .unwrap()
            .contains(&json!("semgrep")),
        "{report}"
    );
    assert!(!report.to_string().contains("private application data"));

    // Independently exercise the same file-only grants through MXC: the native
    // fake succeeds only when its attempt to read the private file is denied.
    f.tool("trufflehog", &truffle("src/main.rs").to_string(), 0);
    std::fs::write(
        f.target.join(".sensor-fixture/trufflehog.outside"),
        private.to_str().unwrap(),
    )
    .unwrap();
    let out = f
        .command(&[
            "audit",
            "init",
            "--target",
            f.target.to_str().unwrap(),
            "--out",
            f.root.join("python-boundary").to_str().unwrap(),
        ])
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = read(&f.root.join("python-boundary/sensors.json"));
    assert!(
        report["tools_run"]
            .as_array()
            .unwrap()
            .contains(&json!("trufflehog")),
        "{report}"
    );
}

#[test]
fn scratch_overrun_stops_scanner_before_deadline_and_discards_output() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    f.tool("trufflehog", "raw-secret-must-be-discarded", 0);
    std::fs::write(
        f.target.join(".sensor-fixture/trufflehog.mode"),
        "scratch-overrun",
    )
    .unwrap();
    let start = std::time::Instant::now();
    let run = f.init("scratch-overrun");
    // Includes discovery, preflight and Windows graceful cleanup. Half of the
    // scanner's 120-second deadline still rejects waiting for that deadline,
    // while allowing a slower host to write the real 1 GiB fixture first.
    assert!(
        start.elapsed() < std::time::Duration::from_secs(60),
        "writer was not stopped promptly: {:?}",
        start.elapsed()
    );
    let report = read(&run.join("sensors.json"));
    assert!(report["hits"].as_array().unwrap().is_empty(), "{report}");
    assert!(
        report["gaps"]
            .to_string()
            .contains("writable sensor scratch byte limit exceeded (limit 1073741824 bytes)"),
        "{report}"
    );
    assert_no_scratch(&f.root.join("home"));
    assert!(!std::fs::read_to_string(run.join("sensors.json"))
        .unwrap()
        .contains("raw-secret-must-be-discarded"));
}

#[test]
fn deep_scanner_writes_are_cancelled_and_fully_removed() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    f.tool("trufflehog", "raw-secret-must-be-discarded", 0);
    std::fs::write(
        f.target.join(".sensor-fixture/trufflehog.mode"),
        "scratch-deep",
    )
    .unwrap();
    let start = std::time::Instant::now();
    let run = f.init("scratch-deep");
    assert!(start.elapsed() < std::time::Duration::from_secs(60));
    let report = read(&run.join("sensors.json"));
    assert!(report["hits"].as_array().unwrap().is_empty(), "{report}");
    assert!(
        report["gaps"]
            .to_string()
            .contains("scratch depth exceeded"),
        "{report}"
    );
    assert!(
        !report["gaps"]
            .to_string()
            .contains("scratch cleanup failed"),
        "{report}"
    );
    assert_no_scratch(&f.root.join("home"));
    assert!(!std::fs::read_to_string(run.join("sensors.json"))
        .unwrap()
        .contains("raw-secret-must-be-discarded"));
}

#[cfg(target_os = "macos")]
#[test]
fn sensor_output_near_its_cap_survives_launchd_result_transport() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    f.tool("gitleaks", "[]", 0);
    let baseline = omgs::sensors::read_report(&f.init("small-output"))
        .unwrap()
        .unwrap();
    assert!(baseline.tools_run.contains(&"gitleaks".into()));
    // Exercise the real sensor limits, including its existing deadline. The
    // wrapper adds a leading newline, START line, separator and END line.
    let overhead = 1 + "OMGS_START_".len() + 64 + 1 + 1 + "OMGS_END_".len() + 64 + 2 + 1;
    let cap = 4 * 1024 * 1024;
    for total in [1024 * 1024, cap - 1, cap, cap + 1] {
        let output = format!("[]{}", " ".repeat(total - overhead - 2));
        f.tool("gitleaks", &output, 0);
        let report = omgs::sensors::read_report(&f.init(&format!("output-{total}")))
            .unwrap()
            .unwrap();
        if total <= cap {
            assert_eq!(report, baseline, "total={total}");
        } else {
            assert!(!report.tools_run.contains(&"gitleaks".into()));
            assert!(
                report
                    .gaps
                    .iter()
                    .any(|gap| gap.starts_with("gitleaks:") && gap.contains("output incomplete")),
                "{:?}",
                report.gaps
            );
        }
    }
}

#[test]
fn additional_b_repeated_gitleaks_hits_have_one_identity_and_bounded_provenance() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    let hit = json!({"RuleID":"fixture-rule","File":"src/main.rs","StartLine":1,
        "Secret":"duplicate-match-sentinel-never-store"});
    f.tool(
        "gitleaks",
        &json!([hit.clone(), hit.clone(), hit]).to_string(),
        1,
    );
    let run = f.init("deduplicated-hits");
    let report = read(&run.join("sensors.json"));
    let hits = read(&run.join("sensor-hits.json"));
    assert_eq!(report["hits"].as_array().unwrap().len(), 1);
    assert_eq!(hits.as_array().unwrap().len(), 1);
    assert_eq!(hits[0]["duplicate_sources"]["first_source_index"], 0);
    assert_eq!(hits[0]["duplicate_sources"]["count"], 2);
    assert_eq!(
        hits[0]["duplicate_sources"]["source_indexes"],
        json!([1, 2])
    );
    assert_eq!(hits[0]["duplicate_sources"]["omitted"], 0);
    assert!(!report
        .to_string()
        .contains("duplicate-match-sentinel-never-store"));
    let one: omgs::sensors::SensorHit = serde_json::from_value(hits[0].clone()).unwrap();
    let mut clean = one.clone();
    clean.duplicate_sources = None;
    let mut repeated = vec![clean.clone(); 401];
    omgs::sensors::deduplicate_hits(&mut repeated);
    assert_eq!(repeated.len(), 1);
    let sources = repeated[0].duplicate_sources.as_ref().unwrap();
    assert_eq!(sources.count, 400);
    assert_eq!(sources.source_indexes.len(), 128);
    assert_eq!(sources.omitted, 272);
    let before = repeated.clone();
    omgs::sensors::deduplicate_hits(&mut repeated);
    assert_eq!(before, repeated);
    let mut groups = vec![clean.clone(); 201];
    let mut other = clean.clone();
    other.line = Some(3);
    groups.extend(vec![other; 201]);
    omgs::sensors::deduplicate_hits(&mut groups);
    assert_eq!(groups.len(), 2);
    assert_eq!(
        groups
            .iter()
            .map(|h| h.duplicate_sources.as_ref().unwrap().source_indexes.len())
            .sum::<usize>(),
        128
    );
    assert_eq!(
        groups
            .iter()
            .map(|h| h.duplicate_sources.as_ref().unwrap().omitted)
            .sum::<u64>(),
        272
    );
    let mut distinct = clean.clone();
    distinct.line = Some(2);
    let mut input = vec![clean.clone(), clean, distinct];
    omgs::sensors::deduplicate_hits(&mut input);
    assert_eq!(input.len(), 2);
    let mut legacy = report.clone();
    legacy["hits"] = json!([one.clone(), one]);
    let parsed = omgs::shape::sensors(&legacy.to_string()).unwrap();
    assert_eq!(parsed.hits.len(), 1);
    let l: omgs::ledger::Ledger =
        serde_json::from_value(read(&run.join("coverage-ledger.json"))).unwrap();
    assert_eq!(
        l.units
            .iter()
            .filter(|u| u.id.starts_with("sensor:gitleaks:"))
            .count(),
        1
    );
    assert!(!omgs::critic::critique(&l, 1, &[], &Default::default()).passed());
}

#[test]
fn short_secret_guesses_cannot_be_confirmed_from_persisted_artifacts() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    // No column forces the ephemeral keyed fallback.
    let mut hit = json!({"RuleID":"fixture-rule", "File":"src/main.rs", "StartLine":1,
        "Secret":"0427"});
    f.tool(
        "gitleaks",
        &json!([hit.clone(), hit.clone()]).to_string(),
        1,
    );
    let run = f.init("short-secret");
    let first = read(&run.join("sensor-hits.json"));
    assert_eq!(first.as_array().unwrap().len(), 1);
    assert_eq!(first[0]["duplicate_sources"]["count"], 1);
    let out = f.cli(&[
        "report",
        "--findings",
        run.join("findings.json").to_str().unwrap(),
        "--out",
        run.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    fn collect(path: &Path, bytes: &mut Vec<u8>) {
        for entry in std::fs::read_dir(path).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                collect(&path, bytes);
            } else {
                bytes.extend(std::fs::read(path).unwrap());
                bytes.push(b'\n');
            }
        }
    }
    let mut bytes = Vec::new();
    collect(&run, &mut bytes);
    bytes.extend(out.stdout);
    bytes.extend(out.stderr);
    let saved = String::from_utf8_lossy(&bytes);
    assert!(!saved.contains("\"Secret\":\"0427\""));
    for guess in 0..10_000 {
        hit["Secret"] = json!(format!("{guess:04}"));
        let digest = omgs::sha256::digest(&serde_json::to_vec(&hit).unwrap());
        assert!(
            !saved.contains(&digest),
            "guess {guess} has a persisted oracle"
        );
        let old_fingerprint = omgs::sha256::digest(
            &serde_json::to_vec(&(
                "occurrence-v1",
                "gitleaks",
                "fixture-rule",
                "src/main.rs",
                Some(1u64),
                &digest,
            ))
            .unwrap(),
        );
        assert!(!saved.contains(&old_fingerprint));
    }
    let second = f.init("short-secret-again");
    assert_ne!(
        first[0]["occurrence"],
        read(&second.join("sensor-hits.json"))[0]["occurrence"]
    );
}

// Gitleaks never sees a staged .gitleaksignore in any letter case, and the
// target keeps its own copies.
#[test]
fn gitleaks_ignore_files_are_removed_from_the_staged_input() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    f.tool("gitleaks", "[]", 0);
    let report = omgs::sensors::read_report(&f.init("gitleaks-ignore"))
        .unwrap()
        .unwrap();
    assert!(
        report.tools_run.contains(&"gitleaks".into()),
        "{:?}",
        report.gaps
    );
    assert!(f.target.join(".GitLeaksIgnore").exists());
    assert!(f.target.join("vendor/.gitleaksignore").exists());
    assert!(f.target.join("tests/.gitleak\u{17f}ignore").exists());
}

#[test]
fn invalid_backend_selection_prevents_sensor_execution() {
    let f = Fixture::new();
    f.tool("trufflehog", "", 0);
    let out = Command::new(env!("CARGO_BIN_EXE_omgs"))
        .args(["check", "--target"])
        .arg(&f.target)
        .env("OMGS_HOME", f.root.join("home"))
        .env("PATH", &f.bin)
        .env("OMGS_SANDBOX_BACKEND", "disabled")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}");
    assert!(text.contains("invalid OMGS_SANDBOX_BACKEND"), "{text}");
    assert!(!text.contains("trufflehog ran"), "{text}");
    assert_no_scratch(&f.root.join("home"));
}

fn bundled_tool(f: &Fixture, name: &str) -> PathBuf {
    let dir = f.root.join("home").join("scanners");
    omgs::platform::create_private_tree(&dir).unwrap();
    dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX))
}

#[test]
fn doctor_reports_optional_tools_and_local_prerequisites_without_running_them() {
    let f = Fixture::new();
    let doctor = || {
        let out = f
            .command(&["doctor"])
            .env("PATH", &f.bin)
            .env_remove("OMGS_SEMGREP_CONFIG")
            .output()
            .unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        if text.contains("availability=ready") {
            assert!(out.status.success(), "{text}");
        }
        text
    };
    let text = doctor();
    assert_eq!(
        text.matches("session 0").count(),
        usize::from(omgs::sensors::windows_background_session())
    );
    for tool in omgs::sensors::SCANNERS {
        assert!(
            text.contains(&format!("sensor {}: not installed", tool.name())),
            "{text}"
        );
    }
    assert!(text.contains("OMGS_SEMGREP_CONFIG") && text.contains("OMGS_OSV_DB"));
    f.tool("trufflehog", "", 0);
    let path = bundled_tool(&f, "trufflehog");
    let from_path = f.bin.join(path.file_name().unwrap());
    assert!(doctor().contains(&format!("{} (PATH)", from_path.display())));
    std::fs::create_dir(&path).unwrap();
    let text = doctor();
    assert!(
        text.contains("trufflehog: invalid bundled scanner"),
        "{text}"
    );
    assert!(!text.contains(&format!("{} (PATH)", from_path.display())));
    assert_no_scratch(&f.root.join("home"));
}

#[test]
fn bundled_scanner_takes_precedence_and_stays_inside_mxc() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    f.tool("gitleaks", "[]", 0);
    let path = bundled_tool(&f, "gitleaks");
    let from_path = f.bin.join(path.file_name().unwrap());
    omgs::platform::write_private_new(&path, &std::fs::read(&from_path).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::fs::write(&from_path, "invalid executable").unwrap();
    let out = f.cli(&["doctor"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains(&format!("{} (bundled)", path.display())),
        "{text}"
    );
    let run = f.init("bundled");
    let report = omgs::sensors::read_report(&run).unwrap().unwrap();
    assert!(
        report.tools_run.iter().any(|t| t == "gitleaks"),
        "{:?}",
        report.gaps
    );
}

#[test]
fn invalid_bundle_is_a_gap_even_when_path_has_an_executable() {
    let f = Fixture::new();
    f.tool("trufflehog", "", 0);
    let path = bundled_tool(&f, "trufflehog");
    let check = || {
        let out = f
            .command(&["check", "--target"])
            .arg(&f.target)
            .env("PATH", &f.bin)
            .output()
            .unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(out.status.success(), "{text}");
        assert!(
            text.contains("sensor gap: trufflehog: invalid bundled scanner"),
            "{text}"
        );
        assert!(text.contains("PATH fallback refused"), "{text}");
        assert!(!text.contains("trufflehog ran"), "{text}");
        assert_no_scratch(&f.root.join("home"));
    };
    let installed = f.bin.join(path.file_name().unwrap());
    std::fs::hard_link(&installed, &path).unwrap();
    check();
    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};
        std::fs::remove_file(&path).unwrap();
        symlink(&installed, &path).unwrap();
        check();
        std::fs::remove_file(&path).unwrap();
        symlink(f.root.join("absent"), &path).unwrap();
        check();
        std::fs::remove_file(&path).unwrap();
        std::fs::copy(&installed, &path).unwrap();
        for mode in [0o600, 0o777, 0o4700] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            check();
        }
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(path.parent().unwrap()).unwrap();
        symlink(&f.bin, path.parent().unwrap()).unwrap();
        check();
    }
}

#[test]
fn osv_mixed_lockfiles_keep_hits_and_block_verification() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    f.database();
    std::fs::write(f.target.join("package-lock.json"), "{bad").unwrap();
    f.tool("osv-scanner", &osv().to_string(), 1);
    let report = omgs::sensors::read_report(&f.init("mixed"))
        .unwrap()
        .unwrap();
    assert_eq!(report.hits.len(), 1);
    assert_eq!(report.hits[0].rule, "OSV-fixture");
    f.tool("osv-scanner", r#"{"results":[]}"#, 0);
    let fresh = omgs::sensors::read_report(&f.init("rescan"))
        .unwrap()
        .unwrap();
    for scan in [&report, &fresh] {
        assert_eq!(scan.tools_run, ["osv-scanner"]);
        assert!(scan
            .gaps
            .iter()
            .any(|g| g.starts_with("osv-scanner: partial dependency coverage")));
        assert!(omgs::report::sensor_section(Some(scan), false)
            .contains("osv-scanner coverage: partial"));
        assert!(!serde_json::to_string(scan).unwrap().contains("raw-secret"));
    }
    assert!(matches!(
        omgs::remediation::check_report(&[&report.hits[0]], &fresh, false),
        omgs::remediation::Outcome::Unavailable(_)
    ));
}

#[test]
fn osv_empty_and_failed_extraction_are_distinct() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    f.database();
    f.tool("osv-scanner", &osv().to_string(), 127);
    let partial = omgs::sensors::read_report(&f.init("missing-db"))
        .unwrap()
        .unwrap();
    assert!(partial.osv_partial());
    assert!(!partial.hits.is_empty());
    assert!(partial
        .gaps
        .join(" ")
        .contains("missing offline database for SwiftURL, npm, unknown ecosystem"));
    assert!(!partial.gaps.join(" ").contains("discard-this-diagnostic"));
    assert!(!partial.gaps.join(" ").contains("background session"));
    f.tool("osv-scanner", "", 128);
    let report = read(&f.init("no-packages").join("sensors.json"));
    assert_eq!(report["tools_run"], json!(["osv-scanner"]), "{report}");
    assert!(report["gaps"]
        .to_string()
        .contains("no package sources found"));
    std::fs::write(
        f.target.join(".sensor-fixture/osv-scanner.mode"),
        "extract-error",
    )
    .unwrap();
    let report = read(&f.init("extract-failure").join("sensors.json"));
    assert_eq!(report["tools_run"], json!([]), "{report}");
    assert!(
        report["gaps"]
            .to_string()
            .contains("package extraction failed"),
        "{report}"
    );
    assert!(!report.to_string().contains("raw-secret"));
}

#[cfg(target_os = "macos")]
#[test]
fn dedicated_python_bootstrap_limits_reads_and_classifies_empty_import_failure() {
    use std::os::unix::fs::PermissionsExt;
    if !ready() {
        return;
    }
    let mut f = Fixture::new();
    let base = f.root.join("cpython-3.13.16");
    let lib = base.join("lib/python3.13");
    for dir in [
        "encodings",
        "site-packages/semgrep",
        "site-packages/certifi",
    ] {
        std::fs::create_dir_all(lib.join(dir)).unwrap();
    }
    for file in [
        "os.py",
        "encodings/__init__.py",
        "site-packages/certifi/cacert.pem",
    ] {
        std::fs::write(lib.join(file), "").unwrap();
    }
    std::fs::create_dir(base.join("bin")).unwrap();
    let python = base.join("bin/python3.13");
    f.tool("python3.13", "", 0);
    std::fs::copy(f.bin.join("python3.13"), &python).unwrap();
    let scanner = f.bin.join("semgrep");
    std::fs::write(&scanner, format!("#!{}\n", python.display())).unwrap();
    std::fs::set_permissions(scanner, std::fs::Permissions::from_mode(0o755)).unwrap();
    let report = read(&f.init("dedicated").join("sensors.json"));
    assert_eq!(report["tools_run"], json!(["semgrep"]), "{report}");
    assert!(!report.to_string().contains("Python dependency unavailable"));
    std::fs::write(base.join("empty"), "").unwrap();
    let report = read(&f.init("empty-import").join("sensors.json"));
    assert!(
        report.to_string().contains("Python dependency unavailable"),
        "{report}"
    );
    assert!(!report.to_string().contains("raw-secret"));
    f.target = base.join("project");
    std::fs::create_dir(&f.target).unwrap();
    std::fs::write(f.target.join("main.py"), "pass").unwrap();
    let report = read(&f.init("overlap").join("sensors.json"));
    assert_eq!(report["tools_run"], json!([]), "{report}");
    assert!(
        report.to_string().contains("MXC introspection failed"),
        "{report}"
    );
}

#[test]
#[ignore = "requires pinned MXC and OMGS_TEST_SEMGREP_BIN pointing to a Semgrep bin directory"]
fn real_semgrep_check_uses_relative_rule_names() {
    assert!(ready());
    let bin = std::env::var_os("OMGS_TEST_SEMGREP_BIN").unwrap();
    let f = Fixture::new();
    let target = f.root.join("synthetic");
    std::fs::create_dir(&target).unwrap();
    std::fs::write(target.join("input.py"), "print(42)").unwrap();
    for (i, name) in ["a.b c/.hidden/generic/secrets", "alternative"]
        .iter()
        .enumerate()
    {
        let config = f.root.join(name);
        let folder = config.join("js.lang");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("fixture.yml"), r#"{"rules":[{"id":"some-rule","pattern":"print(...)","message":"fixture","languages":["python"],"severity":"WARNING"}]}"#).unwrap();
        let run = f.root.join(format!("check-{i}"));
        let out = f
            .command(&[
                "check",
                "--target",
                target.to_str().unwrap(),
                "--out",
                run.to_str().unwrap(),
            ])
            .env("OMGS_SEMGREP_CONFIG", config)
            .env("PATH", &bin)
            .output()
            .unwrap();
        let report = omgs::sensors::read_report(&run).unwrap().unwrap();
        assert_eq!(report.hits.len(), 1, "{report:?}");
        assert_eq!(report.hits[0].rule, "js.lang.some-rule");
        assert_eq!(report.hits[0].semgrep_secret, Some(i == 0));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("js.lang.some-rule") && !stdout.contains("generic.secrets"));
    }
}

#[test]
fn semgrep_local_rule_names_survive_reload_without_disclosing_the_root() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    let root = f.root.join("private.fixture name/.hidden/generic/secrets");
    std::fs::create_dir_all(&root).unwrap();
    let file = root.join("single.yml");
    std::fs::write(&file, "fixture").unwrap();
    let configs = [root.clone(), file];
    #[cfg(unix)]
    let configs = {
        let mut configs = configs.to_vec();
        let link = f.root.join("alias");
        std::os::unix::fs::symlink(&root, &link).unwrap();
        configs.push(link);
        configs
    };
    let result = |id| json!({"check_id":id,"path":"src/main.rs","start":{"line":1}});
    f.tool(
        "semgrep",
        &json!({"results":[result("@ROOT@js.lang.sink"),result("js.lang.sink"),
        result("/private/fixture/other"),result("@ROOT@other.sink")],
        "warnings":["@ROOT@private"]})
        .to_string(),
        0,
    );
    let checked = f.cli(&["check", "--target", f.target.to_str().unwrap()]);
    assert!(checked.status.success(), "{checked:?}");
    let stdout = String::from_utf8_lossy(&checked.stdout);
    assert_eq!(stdout.matches("2 Semgrep rule name(s)").count(), 1);
    assert!(stdout.contains("1.190.0"));
    assert!(!stdout.contains("sensor gap: 2 Semgrep rule"));
    for (index, config) in configs.iter().enumerate() {
        let run = f.root.join(format!("portable-{index}"));
        let out = f
            .command(&[
                "audit",
                "init",
                "--target",
                f.target.to_str().unwrap(),
                "--out",
                run.to_str().unwrap(),
            ])
            .env("OMGS_SEMGREP_CONFIG", config)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let report = omgs::sensors::read_report(&run).unwrap().unwrap();
        assert_eq!(report.hits.len(), 4, "{report:?}");
        assert_eq!(report.hits[0].rule, "js.lang.sink");
        assert_eq!(report.hits[0].semgrep_secret, Some(true));
        assert!(report.hits[0].semgrep_credential);
        let mut repeated = report.clone();
        repeated.hits.push(report.hits[1].clone());
        for html in [false, true] {
            let section = omgs::report::sensor_section(Some(&repeated), html);
            assert_eq!(section.matches("2 Semgrep rule name(s)").count(), 1);
            assert!(section.contains("1.190.0"));
        }
        assert!(!report.gaps.iter().any(|g| g.contains("1.190.0")));
        assert_eq!(report.hits[3].rule, "other.sink");
        assert!(report.hits[1..3]
            .iter()
            .all(|h| h.rule.starts_with("opaque:")));
        assert_ne!(report.hits[1].rule, report.hits[2].rule);
        for artifact in ["sensors.json", "coverage-ledger.json"] {
            let text = std::fs::read_to_string(run.join(artifact)).unwrap();
            assert!(!text.contains("private.fixture") && !text.contains("/private/fixture"));
        }
    }
}

#[test]
fn semgrep_parse_warning_preserves_other_hits_but_blocks_completion() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    std::fs::write(f.target.join("broken.swift"), "func {").unwrap();
    let mut output = json!({
        "results":[{"check_id":"@ROOT@other-rule","path":"src/main.rs","start":{"line":1}}],
        "errors":[{"code":3,"level":"warn","type":"Syntax error","path":"broken.swift","message":"raw-secret-must-never-be-stored�\n\u{001b}"}]
    });
    f.tool("semgrep", &output.to_string(), 3);
    let run = f.init("partial");
    let report = omgs::sensors::read_report(&run).unwrap().unwrap();
    assert_eq!(report.tools_run, ["semgrep"]);
    assert_eq!(report.hits.len(), 1);
    let hit = &report.hits[0];
    assert_eq!(
        (&*hit.file, &*hit.rule, hit.line),
        ("src/main.rs", "other-rule", Some(1))
    );
    assert!(report.gaps.iter().any(|g| g
        == "semgrep: partial results; 1 file(s) could not be fully parsed: [\"broken.swift\"]"));
    let ledger = read(&run.join("coverage-ledger.json"));
    let units = ledger["units"].as_array().unwrap();
    assert!(units
        .iter()
        .any(|u| u["id"] == format!("sensor:semgrep:{}", hit.fingerprint)
            && u["status"] == "candidate"));
    let gap = units
        .iter()
        .find(|u| {
            u["note"]
                .as_str()
                .is_some_and(|s| s.starts_with("semgrep: partial results"))
        })
        .unwrap();
    assert_eq!(gap["status"], "blocked");
    assert!(
        omgs::report::sensor_section(Some(&report), false).contains("semgrep coverage: partial")
    );
    assert!(omgs::critic::critique_run(&run)
        .unwrap()
        .gaps
        .iter()
        .any(|g| g.contains(gap["id"].as_str().unwrap())));
    let mut fresh = report.clone();
    fresh.hits.clear();
    fresh
        .gaps
        .retain(|g| g.starts_with("semgrep: partial results"));
    assert!(matches!(
        omgs::remediation::check_report(&[hit], &fresh, false),
        omgs::remediation::Outcome::Unavailable(_)
    ));
    let mut other = hit.clone();
    other.tool = "gitleaks".into();
    fresh.tools_run.push(other.tool.clone());
    fresh.tools_unavailable.retain(|tool| tool != &other.tool);
    assert!(matches!(
        omgs::remediation::check_report(&[&other], &fresh, false),
        omgs::remediation::Outcome::Pass
    ));
    let out = f.cli(&[
        "report",
        "--findings",
        run.join("findings.json").to_str().unwrap(),
        "--out",
        run.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for name in [
        "REPORT.md",
        "REPORT.html",
        "sensors.json",
        "coverage-ledger.json",
    ] {
        let content = std::fs::read_to_string(run.join(name)).unwrap();
        assert!(content.contains("semgrep: partial results"));
        assert!(!content.contains("raw-secret"));
    }
    output["errors"].as_array_mut().unwrap().push(
        json!({"code":2,"level":"error","type":"Timeout","path":"other.swift","message":"discard"}),
    );
    f.tool("semgrep", &output.to_string(), 3);
    let refused = read(&f.init("mixed").join("sensors.json"));
    assert_eq!(refused["tools_run"], json!([]));
    assert_eq!(refused["hits"], json!([]));
    assert!(refused["gaps"].to_string().contains("exit=3"));
}

#[test]
fn semgrep_keeps_unambiguous_hits_and_blocks_incomplete_coverage() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    std::fs::write(f.target.join("helm.yaml"), "fixture").unwrap();
    std::fs::write(f.target.join("broken.js"), "fixture").unwrap();
    let good = json!({"check_id":"rule","path":"src/main.rs","start":{"line":1}});
    let yaml = json!({"code":2,"level":"warn","type":"Other syntax error","path":"helm.yaml","message":"discard"});
    let js = json!({"code":3,"level":"warn","type":"Syntax error","path":"broken.js","message":"discard"});
    for (name, code, errors, results) in [
        ("yaml", 2, json!([yaml]), json!([good])),
        ("mixed", 3, json!([yaml, js]), json!([good])),
        (
            "ambiguous-warning",
            3,
            json!([{"code":3,"level":"warn","type":"Syntax error","path":"bad�.js","message":"discard"}]),
            json!([good]),
        ),
        (
            "badname",
            0,
            json!([]),
            json!([good,{"check_id":"rule","path":"bad�.js","start":{"line":1}}]),
        ),
    ] {
        f.tool(
            "semgrep",
            &json!({"results":results,"errors":errors}).to_string(),
            code,
        );
        let run = f.init(name);
        let report = omgs::sensors::read_report(&run).unwrap().unwrap();
        assert_eq!(report.hits.len(), 1);
        assert!(report.semgrep_partial());
        if name == "ambiguous-warning" {
            assert!(report
                .gaps
                .join(" ")
                .contains("1 entry/entries omitted due to ambiguous identifiers"));
            assert!(!std::fs::read_to_string(run.join("sensors.json"))
                .unwrap()
                .contains("bad�.js"));
        }
        assert!(read(&run.join("coverage-ledger.json"))["units"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["status"] == "blocked"
                && u["id"]
                    .as_str()
                    .unwrap()
                    .starts_with("inventory:sensor-partial:semgrep:")));
        let mut fresh = report.clone();
        fresh.hits.clear();
        fresh.gaps.retain(|g| g.starts_with("semgrep:"));
        assert!(matches!(
            omgs::remediation::check_report(&[&report.hits[0]], &fresh, false),
            omgs::remediation::Outcome::Unavailable(_)
        ));
    }
}

#[test]
fn osv_diagnostics_are_separate_from_advisories_and_partial_results_are_blocked() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    f.database();
    let mut doc = osv();
    doc["results"][0]["packages"][0]["vulnerabilities"][0]["details"] =
        json!("error running skipped �");
    f.tool("osv-scanner", &doc.to_string(), 1);
    let clean = omgs::sensors::read_report(&f.init("prose"))
        .unwrap()
        .unwrap();
    assert_eq!(clean.hits.len(), 1);
    assert!(
        !clean.gaps.iter().any(|g| g.starts_with("osv-scanner:")),
        "{:?}",
        clean.gaps
    );
    std::fs::write(f.target.join("filtered"), "").unwrap();
    let run = f.init("filtered");
    let filtered = omgs::sensors::read_report(&run).unwrap().unwrap();
    assert!(filtered
        .gaps
        .iter()
        .any(|g| g.contains("unpinned dependencies")));
    assert!(!filtered.osv_partial());
    assert!(!read(&run.join("coverage-ledger.json"))["units"]
        .as_array()
        .unwrap()
        .iter()
        .any(|u| u["id"]
            .as_str()
            .unwrap()
            .starts_with("inventory:sensor-partial:osv-scanner:")));
    for marker in ["yarn.lock", "Gemfile.lock", "bad-name"] {
        if marker == "bad-name" {
            let mut bad = doc["results"][0].clone();
            bad["source"]["path"] = json!("bad�");
            doc["results"].as_array_mut().unwrap().push(bad);
            f.tool("osv-scanner", &doc.to_string(), 1);
        } else {
            std::fs::write(f.target.join(marker), "broken").unwrap();
        }
        let run = f.init(marker);
        let report = omgs::sensors::read_report(&run).unwrap().unwrap();
        assert!(report.osv_partial(), "{report:?}");
        assert_eq!(report.hits.len(), 1);
        assert!(!serde_json::to_string(&report)
            .unwrap()
            .contains("raw-secret"));
        let ledger = read(&run.join("coverage-ledger.json"));
        let unit = ledger["units"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| {
                u["id"]
                    .as_str()
                    .unwrap()
                    .starts_with("inventory:sensor-partial:osv-scanner:")
            })
            .unwrap();
        assert_eq!(unit["status"], "blocked");
        assert!(omgs::critic::critique_run(&run)
            .unwrap()
            .gaps
            .iter()
            .any(|g| g.contains(unit["id"].as_str().unwrap())));
        let out = f.cli(&[
            "report",
            "--findings",
            run.join("findings.json").to_str().unwrap(),
            "--out",
            run.to_str().unwrap(),
        ]);
        assert!(out.status.success());
        for name in ["REPORT.md", "REPORT.html"] {
            let report = std::fs::read_to_string(run.join(name)).unwrap();
            assert!(report.contains("partial OSV dependency coverage"));
            assert!(!report.contains("raw-secret"));
        }
        if marker != "bad-name" {
            std::fs::remove_file(f.target.join(marker)).unwrap();
        }
    }
}

fn batch_fixture(count: usize, actions: &[(usize, &str)]) -> Fixture {
    let f = Fixture::new();
    f.tool("semgrep", "", 0);
    std::fs::write(f.root.join("rules.yaml"), "batch fixture").unwrap();
    std::fs::remove_dir_all(&f.target).unwrap();
    std::fs::create_dir(&f.target).unwrap();
    for index in 0..count {
        let action = actions
            .iter()
            .find(|(i, _)| *i == index)
            .map_or("", |(_, a)| *a);
        std::fs::write(f.target.join(format!("{index:04}.rs")), action).unwrap();
    }
    f
}

#[test]
fn semgrep_batch_boundaries_and_ceiling() {
    if !ready() {
        return;
    }
    for count in [512, 513, 6145] {
        let f = batch_fixture(count, &[]);
        let report = omgs::sensors::read_report(&f.init("batch"))
            .unwrap()
            .unwrap();
        let runs = count.div_ceil(512).min(12);
        assert_eq!(report.tools_run, ["semgrep"], "{report:?}");
        assert_eq!(report.hits.len(), runs + 1, "{report:?}");
        let duplicate = report.hits.iter().find(|h| h.rule == "duplicate").unwrap();
        assert_eq!(
            duplicate.duplicate_sources.as_ref().map_or(0, |s| s.count),
            runs as u64 - 1
        );
        for (i, h) in report
            .hits
            .iter()
            .filter(|h| h.rule != "duplicate")
            .enumerate()
        {
            assert_eq!(h.file, format!("{:04}.rs", i * 512));
            assert_eq!(h.rule, format!("group-{}", (count - i * 512).min(512)));
        }
        assert_eq!(report.semgrep_partial(), count > 6144);
        if count > 6144 {
            assert!(report.gaps.iter().any(|g| g.contains("6144.rs")));
        }
    }
}

#[test]
fn semgrep_batch_failures_keep_neighbors() {
    if !ready() {
        return;
    }
    let f = batch_fixture(
        2049,
        &[(512, "fail"), (1024, "garbage"), (1536, "overflow")],
    );
    let report = omgs::sensors::read_report(&f.init("batch"))
        .unwrap()
        .unwrap();
    assert!(
        report
            .gaps
            .iter()
            .any(|g| g == "semgrep: partial results; scan failed (exit=7)"),
        "{report:?}"
    );
    assert_eq!(report.hits.len(), 3, "{report:?}");
    assert_eq!(report.hits.last().unwrap().file, "2048.rs");
    assert!(
        report
            .gaps
            .iter()
            .any(|g| g.contains("1536 file(s)") && g.contains("path set")),
        "{:?}",
        report.gaps
    );
    assert!(report.semgrep_partial());
}

#[test]
fn semgrep_slow_batch_keeps_neighbors() {
    if !ready() {
        return;
    }
    let f = batch_fixture(1025, &[(512, "slow")]);
    let report = omgs::sensors::read_report(&f.init("batch"))
        .unwrap()
        .unwrap();
    assert_eq!(report.hits.len(), 3, "{report:?}");
    assert_eq!(report.hits.last().unwrap().file, "1024.rs");
    assert!(report.semgrep_partial());
    assert!(
        report
            .gaps
            .iter()
            .any(|g| g.contains("timeout=true") && !g.contains("background session")),
        "{:?}",
        report.gaps
    );
}

#[cfg(unix)]
#[test]
fn semgrep_cancel_second_batch() {
    if !ready() {
        return;
    }
    let f = batch_fixture(1025, &[(512, "slow"), (1024, "slow")]);
    let mut child = f
        .command(&[
            "audit",
            "init",
            "--target",
            f.target.to_str().unwrap(),
            "--out",
            f.root.join("cancel").to_str().unwrap(),
        ])
        .spawn()
        .unwrap();
    let start = std::time::Instant::now();
    loop {
        if std::fs::read_dir(f.root.join("home"))
            .into_iter()
            .flatten()
            .flatten()
            .any(|e| {
                std::fs::read_to_string(e.path().join("payload/scratch/batch-running"))
                    .is_ok_and(|s| s == "0512.rs")
            })
        {
            break;
        }
        if child.try_wait().unwrap().is_some() || start.elapsed().as_secs() > 60 {
            let _ = child.kill();
            panic!("second batch did not start");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    unsafe {
        libc::kill(child.id() as i32, libc::SIGINT);
    }
    let start = std::time::Instant::now();
    assert!(!child.wait().unwrap().success());
    assert!(!f.root.join("cancel/sensors.json").exists());
    assert!(start.elapsed().as_secs() < 30);
    assert_no_scratch(&f.root.join("home"));
}

#[test]
fn semgrep_matching_warnings_only_salvage_target_failures() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    std::fs::write(f.target.join("broken.swift"), "fixture").unwrap();
    let hit = json!({"check_id":"kept","path":"src/main.rs","start":{"line":1}});
    let mut errors:Vec<_>=["Timeout","Out of memory","Stack overflow","Internal matching error"].iter().map(|kind|json!({"code":2,"level":"warn","message":"discard","path":"tests/example.rs","type":kind,"rule_id":"fixture"})).collect();
    errors[0].as_object_mut().unwrap().remove("rule_id");
    errors.push(json!({"code":3,"level":"warn","message":"discard","path":"broken.swift","type":"Syntax error"}));
    f.tool(
        "semgrep",
        &json!({"results":[hit],"errors":errors}).to_string(),
        3,
    );
    let report = omgs::sensors::read_report(&f.init("matching"))
        .unwrap()
        .unwrap();
    assert_eq!(report.hits.len(), 1, "{report:?}");
    assert!(report
        .gaps
        .iter()
        .any(|g| g.starts_with("semgrep: partial results") && g.contains("tests/example.rs")));
    for (i, kind) in [
        "Rule parse error",
        "Invalid YAML",
        "Unknown",
        "Timeout during interfile analysis",
        "OOM during interfile analysis",
        "Pattern parse error",
    ]
    .iter()
    .enumerate()
    {
        errors[1]["type"] = json!(kind);
        f.tool(
            "semgrep",
            &json!({"results":[hit],"errors":errors}).to_string(),
            3,
        );
        let partial = omgs::sensors::read_report(&f.init(&format!("partial-{i}")))
            .unwrap()
            .unwrap();
        assert!(
            partial.hits.len() == 1
                && partial.tools_run == ["semgrep"]
                && partial.semgrep_partial()
                && partial.gaps.join(" ").contains("whole batch")
                && partial.gaps.join(" ").contains("src/main.rs"),
            "{partial:?}"
        );
    }
}

#[test]
fn semgrep_preflight_failure_blocks_whole_input() {
    let f = Fixture::new();
    f.tool("semgrep", "", 0);
    let out = f.root.join("unavailable");
    let result = f
        .command(&[
            "audit",
            "init",
            "--target",
            f.target.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ])
        .env("OMGS_MXC_EXEC", f.root.join("missing"))
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report = omgs::sensors::read_report(&out).unwrap().unwrap();
    assert!(
        report.semgrep_partial()
            && report
                .gaps
                .iter()
                .any(|g| g.contains("whole input was not checked")),
        "{report:?}"
    );
    assert!(read(&out.join("coverage-ledger.json"))["units"]
        .as_array()
        .unwrap()
        .iter()
        .any(|u| u["status"] == "blocked"
            && u["id"]
                .as_str()
                .unwrap()
                .starts_with("inventory:sensor-partial:semgrep:")));
}

#[test]
fn semgrep_success_diagnostics_retain_hits_and_block_completion() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    for code in [0, 1] {
        let doc = json!({"results":[{"check_id":"fixture","path":"src/main.rs","start":{"line":1}}],"errors":[{"type":"Rule parse error","level":"error","code":2,"message":"discard"}],"warnings":["discard"],"skipped_rules":[{"rule_id":"discard"}]});
        f.tool("semgrep", &doc.to_string(), code);
        let report = omgs::sensors::read_report(&f.init(&format!("diagnostics-{code}")))
            .unwrap()
            .unwrap();
        assert_eq!(report.hits.len(), 1, "{report:?}");
        for key in ["errors", "warnings", "skipped_rules"] {
            assert!(report
                .gaps
                .iter()
                .any(|g| g.starts_with("semgrep: partial results") && g.contains(key)));
        }
        assert!(!report.gaps.join(" ").contains("Rule parse error"));
        assert!(matches!(
            omgs::remediation::check_report(&[&report.hits[0]], &report, false),
            omgs::remediation::Outcome::Unavailable(_)
        ));
    }
}

#[test]
fn semgrep_single_failure_blocks_both_modes_and_publishes_original_gaps() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    f.tool("semgrep", "garbage", 0);
    let run = f.init("failed");
    let report = omgs::sensors::read_report(&run).unwrap().unwrap();
    assert!(report.tools_run.is_empty() && report.semgrep_partial());
    let partial: Vec<_> = report
        .gaps
        .iter()
        .filter(|g| g.starts_with("semgrep: partial results"))
        .collect();
    assert_eq!(partial.len(), 2, "{report:?}");
    let critic = omgs::critic::critique_run(&run).unwrap();
    assert!(!critic
        .disclosed_limits
        .iter()
        .any(|l| l.contains("malformed") || l.contains("partial results")));
    for strict in [false, true] {
        let mut args = vec!["critic", "--run", run.to_str().unwrap()];
        if strict {
            args.push("--require-no-limits");
        }
        let out = f.cli(&args);
        assert_eq!(out.status.code(), Some(1));
        for gap in &partial {
            let id = format!(
                "inventory:sensor-partial:semgrep:{}",
                omgs::sha256::digest(gap.as_bytes())
            );
            assert!(String::from_utf8_lossy(&out.stderr).contains(&id));
        }
    }
    let out = f.cli(&[
        "report",
        "--findings",
        run.join("findings.json").to_str().unwrap(),
        "--out",
        run.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for name in ["REPORT.md", "REPORT.html"] {
        let text = std::fs::read_to_string(run.join(name)).unwrap();
        assert_eq!(
            text.matches("Original scanner gap (see coverage ledger): semgrep: partial results")
                .count(),
            2
        );
        assert_eq!(
            text.matches("malformed JSON output or missing required metadata")
                .count(),
            1
        );
    }
}

#[test]
fn semgrep_shared_setup_failure_blocks_only_configured_scans() {
    #[cfg(unix)]
    semgrep_lookup_failures();

    for setup in [
        "held",
        "invalid-bundle",
        #[cfg(unix)]
        "linked",
        #[cfg(unix)]
        "unsafe-home",
        #[cfg(unix)]
        "unsafe-directory",
        #[cfg(unix)]
        "linked-bundle",
    ] {
        let f = Fixture::new();
        let home = f.root.join("home");
        omgs::platform::create_private_dir_new(&home).unwrap();
        let lock = home.join(".omgs-scratch.lock");
        let mut held = None;
        match setup {
            "held" => {
                omgs::platform::write_private_new(&lock, b"").unwrap();
                let file = std::fs::OpenOptions::new().write(true).open(&lock).unwrap();
                file.try_lock().unwrap();
                held = Some(file);
            }
            "invalid-bundle" => std::fs::create_dir(bundled_tool(&f, "semgrep")).unwrap(),
            #[cfg(unix)]
            "linked" => std::os::unix::fs::symlink(f.root.join("outside"), &lock).unwrap(),
            #[cfg(unix)]
            "unsafe-home" | "unsafe-directory" => {
                use std::os::unix::fs::PermissionsExt;
                let path = if setup == "unsafe-home" {
                    home.clone()
                } else {
                    home.join("scanners")
                };
                omgs::platform::create_private_dir(&path).unwrap();
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            #[cfg(unix)]
            "linked-bundle" => {
                std::os::unix::fs::symlink(f.bin.join("semgrep"), bundled_tool(&f, "semgrep"))
                    .unwrap()
            }
            _ => unreachable!(),
        }
        let rejected = !matches!(setup, "held" | "linked");
        for mode in ["missing", "configured", "no-rules"] {
            if mode == "configured" {
                f.tool("semgrep", r#"{"results":[]}"#, 0);
            }
            let run = f.root.join(mode);
            let mut command = f.command(&[
                "audit",
                "init",
                "--target",
                f.target.to_str().unwrap(),
                "--out",
                run.to_str().unwrap(),
            ]);
            if mode == "no-rules" {
                command.env_remove("OMGS_SEMGREP_CONFIG");
            }
            if mode == "missing" {
                command.env("PATH", &f.bin);
            }
            let result = command
                .env("OMGS_TEST_SHORT_SCRATCH_LOCK", "1")
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let report = omgs::sensors::read_report(&run).unwrap().unwrap();
            assert!(report.tools_run.is_empty());
            let gap = report
                .gaps
                .iter()
                .find(|g| {
                    g.starts_with("semgrep:") || g.starts_with("scratch recovery unavailable")
                })
                .unwrap_or_else(|| panic!("{setup} {mode}: {report:?}"));
            let blocked = mode == "configured" || (mode == "missing" && rejected);
            if rejected && blocked {
                assert!(
                    gap.contains(
                        "invalid bundled scanner or unsafe private storage; PATH fallback refused"
                    ),
                    "{setup}: {gap}"
                );
            } else if !rejected {
                assert!(
                    gap.contains(if setup == "linked" {
                        "open lock"
                    } else {
                        "timed out waiting"
                    }),
                    "{gap}"
                );
            }
            let id = format!(
                "inventory:sensor-partial:semgrep:{}",
                omgs::sha256::digest(gap.as_bytes())
            );
            let ledger = read(&run.join("coverage-ledger.json"));
            let count = ledger["units"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|u| u["id"] == id && u["status"] == "blocked")
                .count();
            if !blocked {
                assert!(!report.semgrep_partial() && count == 0);
                assert!(omgs::critic::critique_run(&run)
                    .unwrap()
                    .disclosed_limits
                    .iter()
                    .any(|l| l.contains(gap)));
                continue;
            }
            assert!(gap.starts_with("semgrep: partial results; whole input was not checked;"));
            assert_eq!(count, 1);
            for strict in [false, true] {
                let mut args = vec!["critic", "--run", run.to_str().unwrap()];
                if strict {
                    args.push("--require-no-limits");
                }
                let out = f.cli(&args);
                assert_eq!(out.status.code(), Some(1));
                assert!(String::from_utf8_lossy(&out.stderr).contains(&id));
            }
            let out = f.cli(&[
                "report",
                "--findings",
                run.join("findings.json").to_str().unwrap(),
                "--out",
                run.to_str().unwrap(),
            ]);
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            for name in ["REPORT.md", "REPORT.html"] {
                let text = std::fs::read_to_string(run.join(name)).unwrap();
                assert_eq!(text.matches("Original scanner gap (see coverage ledger): semgrep: partial results; whole input was not checked;").count(),1);
            }
        }
        drop(held);
    }
}

#[cfg(unix)]
#[test]
fn semgrep_matching_warning_escapes_only_after_staged_path_lookup() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    let name = "src/control\n\x1b.rs";
    std::fs::write(f.target.join(name), "fixture").unwrap();
    let mut doc = json!({"results":[{"check_id":"kept","path":"src/main.rs","start":{"line":1}}],"errors":[{"type":"Timeout","level":"warn","code":2,"message":"discard","path":name}]});
    for (run, path, kept) in [
        ("exact", name, 1),
        ("unknown", "src/control\n.rs", 0),
        ("alias", "src//control\n\x1b.rs", 0),
    ] {
        doc["errors"][0]["path"] = json!(path);
        f.tool("semgrep", &doc.to_string(), 2);
        let report = omgs::sensors::read_report(&f.init(run)).unwrap().unwrap();
        assert_eq!(report.hits.len(), kept, "{report:?}");
        assert!(report.semgrep_partial());
        assert!(report.gaps.iter().all(|g| !g.contains(char::is_control)));
        if kept == 1 {
            assert!(
                report
                    .gaps
                    .iter()
                    .any(|g| g.contains(r"control\n\u001b.rs")),
                "{report:?}"
            );
        }
    }
}

#[test]
fn semgrep_incomplete_decoded_diagnostics_block_without_losing_hits() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    f.tool(
        "semgrep",
        r#"{"results":[{"check_id":"kept","path":"src/main.rs","start":{"line":1}}]}"#,
        0,
    );
    std::fs::write(
        f.target.join(".sensor-fixture/semgrep.mode"),
        "expanded-stderr",
    )
    .unwrap();
    let run = f.init("expanded-stderr");
    let report = omgs::sensors::read_report(&run).unwrap().unwrap();
    assert_eq!(report.hits.len(), 1, "{report:?}");
    assert!(
        report
            .gaps
            .iter()
            .any(|g| g == "semgrep: partial results; scanner diagnostics capture incomplete"),
        "{report:?}"
    );
    assert!(!report.gaps.iter().any(|g| g.contains("raw-secret")));
}

#[cfg(unix)]
fn semgrep_lookup_failures() {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{symlink, PermissionsExt};
    for case in [
        "rules-denied",
        "rules-loop",
        "rules-fifo",
        "rules-dangling",
        "rules-not-dir",
        "path-denied",
        "path-loop",
        "path-mode",
        "path-dangling",
        "path-not-dir",
        "later",
    ] {
        if case == "later" && !ready() {
            continue;
        }
        let f = Fixture::new();
        f.tool("semgrep", r#"{"results":[]}"#, 0);
        std::fs::remove_file(f.target.join("large.csv")).unwrap();
        let other = f.root.join("unusable\nentry");
        std::fs::create_dir(&other).unwrap();
        let entry = other.join("semgrep");
        let run = f.root.join("audit");
        let mut cmd = f.command(&[
            "audit",
            "init",
            "--target",
            f.target.to_str().unwrap(),
            "--out",
            run.to_str().unwrap(),
        ]);
        if case.starts_with("rules") {
            cmd.env("OMGS_SEMGREP_CONFIG", &entry);
        } else {
            cmd.env("PATH", &other);
        }
        match case {
            "rules-denied" | "path-denied" => {
                std::fs::write(&entry, "fixture").unwrap();
                std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o000)).unwrap();
            }
            "rules-loop" | "path-loop" => symlink(&entry, &entry).unwrap(),
            "rules-dangling" | "path-dangling" => symlink(other.join("absent"), &entry).unwrap(),
            "rules-not-dir" | "path-not-dir" => {
                std::fs::remove_dir(&other).unwrap();
                std::fs::write(&other, "fixture").unwrap();
            }
            "rules-fifo" => {
                let name = std::ffi::CString::new(entry.as_os_str().as_bytes()).unwrap();
                // SAFETY: name is a live NUL-terminated fixture path.
                assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
            }
            "path-mode" | "later" => {
                std::fs::write(&entry, "fixture").unwrap();
                std::fs::set_permissions(&entry, std::fs::Permissions::from_mode(0o644)).unwrap();
                if case == "later" {
                    cmd.env("PATH", std::env::join_paths([&other, &f.bin]).unwrap());
                }
            }
            _ => unreachable!(),
        }
        let out = cmd.output().unwrap();
        if case.ends_with("denied") {
            std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        assert!(
            out.status.success(),
            "{case}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let report = omgs::sensors::read_report(&run).unwrap().unwrap();
        if case == "later" {
            assert!(
                report.tools_run.iter().any(|s| s == "semgrep") && !report.semgrep_partial(),
                "{case}: {report:?}"
            );
            continue;
        }
        let missing = case.ends_with("dangling") || case.ends_with("not-dir");
        assert_eq!(report.semgrep_partial(), !missing, "{case}: {report:?}");
        assert_eq!(
            report.tools_unavailable.iter().any(|s| s == "semgrep"),
            missing,
            "{case}: {report:?}"
        );
        let critic = omgs::critic::critique_run(&run).unwrap();
        assert_eq!(
            critic
                .gaps
                .iter()
                .any(|g| g.contains("inventory:sensor-partial:semgrep:")),
            !missing,
            "{case}"
        );
        if !missing {
            let reason = if case.starts_with("rules") {
                "configured Semgrep rules are inaccessible or not a file or directory".to_string()
            } else {
                let action = if case == "path-mode" {
                    "use"
                } else {
                    "inspect"
                };
                format!(
                    "could not {action} Semgrep PATH entry {}",
                    omgs::platform::escape_controls(&entry.to_string_lossy())
                )
            };
            assert!(
                report.gaps.contains(&format!(
                    "semgrep: partial results; whole input was not checked; {reason}"
                )),
                "{case}: {report:?}"
            );
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn semgrep_retained_limit_keeps_earlier_batches_readable() {
    if !ready() {
        return;
    }
    let f = batch_fixture(1025, &[]);
    let run = f.root.join("retained");
    let out = f
        .command(&[
            "audit",
            "init",
            "--target",
            f.target.to_str().unwrap(),
            "--out",
            run.to_str().unwrap(),
        ])
        .env("OMGS_TEST_SEMGREP_RETAINED_BYTES", "1150")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = omgs::sensors::read_report(&run).unwrap().unwrap();
    assert_eq!(report.hits.len(), 2, "{report:?}");
    assert!(report.hits.iter().all(|h| h.file == "0000.rs"));
    assert!(
        report
            .gaps
            .iter()
            .any(|g| g == "semgrep: partial results; retained result limit"),
        "{report:?}"
    );
    assert!(
        report
            .gaps
            .iter()
            .any(|g| g.contains("513 file(s)") && g.contains("0512.rs")),
        "{report:?}"
    );
    for command in ["critic", "report", "handoff"] {
        let out = if command == "report" {
            f.cli(&[
                command,
                "--findings",
                run.join("findings.json").to_str().unwrap(),
                "--out",
                run.to_str().unwrap(),
            ])
        } else {
            f.cli(&[command, "--run", run.to_str().unwrap()])
        };
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(if command == "critic" { 1 } else { 0 }),
            "{command}: {stderr}"
        );
        if command == "critic" {
            assert!(stderr.contains("retained result limit"), "{stderr}");
        }
    }
    assert!(std::fs::read_to_string(run.join("REPORT.md"))
        .unwrap()
        .contains("retained result limit"));
}

#[cfg(debug_assertions)]
#[test]
fn combined_artifact_limits_retain_other_tools_and_block_all_semgrep_input() {
    if !ready() {
        return;
    }
    let f = Fixture::new();
    std::fs::remove_file(f.target.join("large.csv")).unwrap();
    f.tool("trufflehog", &truffle("src/main.rs").to_string(), 0);
    let results: Vec<_> = (1..=8)
        .map(|line| json!({"check_id":"@ROOT@kept","path":"src/main.rs","start":{"line":line}}))
        .collect();
    f.tool("semgrep", &json!({"results":results}).to_string(), 0);
    let full = f.init("full");
    let bytes = |name| std::fs::metadata(full.join(name)).unwrap().len();
    let summary = bytes("sensors.json");
    let ledger = bytes("coverage-ledger.json");
    assert!(ledger > summary, "{ledger} {summary}");
    assert_eq!(
        omgs::sensors::read_report(&full)
            .unwrap()
            .unwrap()
            .hits
            .len(),
        9
    );
    for (name, limit) in [
        ("ledger", ledger - 1),
        ("export", summary - 1),
        ("oversized", 1),
    ] {
        let run = f.root.join(name);
        let mut args = if name == "ledger" {
            vec!["audit", "init"]
        } else {
            vec!["check"]
        };
        args.extend([
            "--target",
            f.target.to_str().unwrap(),
            "--out",
            run.to_str().unwrap(),
        ]);
        let out = f
            .command(&args)
            .env("OMGS_TEST_SENSOR_ARTIFACT_BYTES", limit.to_string())
            .output()
            .unwrap();
        if name == "oversized" {
            assert_eq!(out.status.code(), Some(2));
            assert!(String::from_utf8_lossy(&out.stderr).contains("sensor artifact byte limit"));
            assert!(!run.join("sensors.json").exists());
            continue;
        }
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let report = omgs::sensors::read_report(&run).unwrap().unwrap();
        assert_eq!(report.hits.len(), 1, "{report:?}");
        assert_eq!(report.hits[0].tool, "trufflehog");
        let gap = "semgrep: partial results; whole input was not checked; retained result limit";
        assert!(report.gaps.iter().any(|g| g == gap), "{report:?}");
        if name == "ledger" {
            let ledger = read(&run.join("coverage-ledger.json"));
            let units = ledger["units"].as_array().unwrap();
            assert!(units
                .iter()
                .any(|u| u["status"] == "blocked" && u["note"] == gap));
            assert!(units
                .iter()
                .any(|u| u["id"].as_str().unwrap().starts_with("sensor:trufflehog:")));
            assert!(!units
                .iter()
                .any(|u| u["id"].as_str().unwrap().starts_with("sensor:semgrep:")));
            for flags in [vec![], vec!["--require-no-limits"]] {
                let out = f
                    .command(&["critic", "--run", run.to_str().unwrap()])
                    .args(flags)
                    .output()
                    .unwrap();
                assert_eq!(out.status.code(), Some(1));
                assert!(String::from_utf8_lossy(&out.stderr).contains(gap));
            }
        } else {
            assert!(String::from_utf8_lossy(&out.stdout).contains(gap));
        }
    }
}
