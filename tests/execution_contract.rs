//! Contract failures must prevent spending calls or accepting pilot credit.
use omgs::{
    attempts::{self, Event},
    contract,
};
use serde_json::json;
use std::path::PathBuf;
struct Run(PathBuf, PathBuf);
impl Run {
    fn new() -> Self {
        let p = omgs::platform::temp_root().unwrap().join(format!(
            "omgs-contract-{}",
            omgs::platform::random_nonce().unwrap()
        ));
        omgs::platform::create_private_tree(&p).unwrap();
        let root = std::fs::canonicalize(p).unwrap();
        let target = root.join("target");
        std::fs::create_dir(&target).unwrap();
        let p = root.join("run");
        omgs::platform::create_private_dir(&p).unwrap();
        omgs::runmeta::write_atomic(
            &p.join(omgs::runmeta::FILE),
            &json!({"target":target,"source_ref":"abc", "budget_agent_calls":12}).to_string(),
        )
        .unwrap();
        Self(p, root)
    }
    fn contract(&self) -> contract::Contract {
        contract::decode(json!({"version":2,"source_ref":"abc","scope":omgs::policy::Scope::whole(&self.1.join("target")).unwrap().spec(),"roles":{"hunter":{"provider":"ollama","model":"local","location":"mini"},"verifier":{"provider":"ollama","model":"local","location":"mini"},"evaluator":{"provider":"ollama","model":"local","location":"mini"}},"verification":"source_only","retention":"reports_only","pilot_call_limit":3,"accepted_by":"owner"})).unwrap()
    }
    fn ready(&self) {
        let checks = ["model", "storage", "source", "validation", "cleanup"]
            .into_iter()
            .map(|k| {
                (
                    k.to_string(),
                    contract::Check {
                        state: "passed".into(),
                        evidence: "host checked".into(),
                    },
                )
            })
            .collect();
        contract::readiness(
            &self.0,
            contract::Readiness {
                source_ref: omgs::runmeta::read(&self.0).unwrap()["source_ref"]
                    .as_str()
                    .unwrap()
                    .into(),
                checks,
            },
        )
        .unwrap();
    }
    fn start(&self, id: &str, role: &str, phase: &str) {
        self.start_as(id, role, phase, id);
    }
    fn start_as(&self, id: &str, role: &str, phase: &str, identity: &str) {
        attempts::append(
            &self.0,
            Event::Start {
                id: id.into(),
                role: role.into(),
                identity: identity.into(),
                context: id.into(),
                inputs: vec!["scope".into()],
                outputs: vec!["result".into()],
                isolation: "procedural".into(),
            },
        )
        .unwrap();
        contract::bind(
            &self.0,
            contract::Binding {
                attempt: id.into(),
                execution: self.contract().roles[role].clone(),
                phase: phase.into(),
                boundary: "input to storage".into(),
                actor: "user".into(),
                entry: "input".into(),
                effect: "storage".into(),
                invariant: "authorized writes".into(),
            },
        )
        .unwrap();
    }
    fn dispatch(&self, id: &str, turn: &str) -> Result<attempts::AppendOutcome, String> {
        attempts::append(
            &self.0,
            Event::Dispatch {
                id: id.into(),
                turn: turn.into(),
                actor: "host".into(),
                reason: "review".into(),
            },
        )
    }
}
impl Drop for Run {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.1);
    }
}
#[test]
fn locked_execution_requires_readiness_pilot_and_preserves_budget_on_rejection() {
    let r = Run::new();
    contract::lock(&r.0, r.contract()).unwrap();
    let mut changed = r.contract();
    changed.roles.get_mut("hunter").unwrap().model = "cloud".into();
    assert!(contract::lock(&r.0, changed)
        .unwrap_err()
        .contains("immutable"));
    r.start("hunt", "hunter", "review");
    assert!(r.dispatch("hunt", "1").unwrap_err().contains("readiness"));
    r.ready();
    assert!(r.dispatch("hunt", "1").unwrap_err().contains("pilot"));
    let m = omgs::runmeta::read(&r.0).unwrap();
    assert!(m.get("agent_calls_used").is_none());
    assert!(contract::check_model(&m, "hunter", "cloud").is_err());
}
#[test]
fn pilot_limit_is_charged_once_and_stop_prevents_new_dispatch() {
    let r = Run::new();
    contract::lock(&r.0, r.contract()).unwrap();
    r.ready();
    r.start("pilot", "hunter", "pilot");
    r.dispatch("pilot", "1").unwrap();
    let mut changed: contract::Readiness =
        contract::decode(omgs::runmeta::read(&r.0).unwrap()["readiness"].clone()).unwrap();
    changed.checks.get_mut("model").unwrap().evidence = "different backend".into();
    assert!(contract::readiness(&r.0, changed)
        .unwrap_err()
        .contains("immutable after dispatch"));
    assert_eq!(
        r.dispatch("pilot", "1").unwrap(),
        attempts::AppendOutcome::AlreadyRecorded
    );
    r.dispatch("pilot", "2").unwrap();
    r.dispatch("pilot", "3").unwrap();
    assert!(r.dispatch("pilot", "4").unwrap_err().contains("limit"));
    assert_eq!(
        omgs::runmeta::read(&r.0).unwrap()["agent_calls_used"],
        json!(3)
    );
    attempts::append(
        &r.0,
        Event::Stop {
            id: "pilot".into(),
            actor: "host".into(),
            kind: "provider".into(),
            reason: "refused".into(),
            artifacts: vec![],
            disposition: "discarded".into(),
        },
    )
    .unwrap();
    r.start("other", "verifier", "pilot");
    assert!(r
        .dispatch("other", "1")
        .unwrap_err()
        .contains("safety stop"));
}
#[test]
fn completed_undispatched_roles_cannot_grant_pilot_credit() {
    let r = Run::new();
    contract::lock(&r.0, r.contract()).unwrap();
    r.ready();
    for role in ["hunter", "verifier", "evaluator"] {
        r.start(role, role, "pilot");
        attempts::append(
            &r.0,
            Event::Complete {
                id: role.into(),
                actor: "host".into(),
                reason: "done".into(),
            },
        )
        .unwrap();
    }
    omgs::runmeta::write_atomic(&r.0.join("result.json"), "{}").unwrap();
    let p = contract::Pilot {
        hunter: "hunter".into(),
        verifier: "verifier".into(),
        evaluator: "evaluator".into(),
        source_accuracy: true,
        counterevidence: true,
        structured_output: true,
        evidence: vec!["result.json".into()],
        proof_ref: None,
    };
    assert!(contract::accept_pilot(&r.0, p)
        .unwrap_err()
        .contains("charged dispatch"));
}

#[test]
fn successful_pilot_allows_review_until_cleanup_closes_it() {
    let r = Run::new();
    contract::lock(&r.0, r.contract()).unwrap();
    r.ready();
    for role in ["hunter", "verifier", "evaluator"] {
        r.start(role, role, "pilot");
        r.dispatch(role, "1").unwrap();
        attempts::append(
            &r.0,
            Event::Complete {
                id: role.into(),
                actor: "host".into(),
                reason: "done".into(),
            },
        )
        .unwrap();
    }
    omgs::runmeta::write_atomic(&r.0.join("result.json"), "{}").unwrap();
    let p = contract::Pilot {
        hunter: "hunter".into(),
        verifier: "verifier".into(),
        evaluator: "evaluator".into(),
        source_accuracy: true,
        counterevidence: true,
        structured_output: true,
        evidence: vec!["result.json".into()],
        proof_ref: None,
    };
    contract::accept_pilot(&r.0, p).unwrap();
    assert!(contract::check_proof(&omgs::runmeta::read(&r.0).unwrap())
        .unwrap_err()
        .contains("source-only"));
    r.start("review", "hunter", "review");
    omgs::runmeta::update(&r.0, |m| {
        m.insert("proof_runs_used".into(), json!(6));
        Ok(())
    })
    .unwrap();
    assert!(r.dispatch("review", "1").unwrap_err().contains("reserved"));
    assert_eq!(
        omgs::runmeta::read(&r.0).unwrap()["agent_calls_used"],
        json!(3)
    );
    // Restore the synthetic fixture to exercise the ordinary successful path too.
    omgs::runmeta::update(&r.0, |m| {
        m.insert("proof_runs_used".into(), json!(0));
        Ok(())
    })
    .unwrap();
    r.dispatch("review", "1").unwrap();
    assert!(omgs::cleanup::begin(&r.0).unwrap_err().contains("active"));
    attempts::append(
        &r.0,
        Event::Complete {
            id: "review".into(),
            actor: "host".into(),
            reason: "done".into(),
        },
    )
    .unwrap();
    omgs::cleanup::register(
        &r.0,
        omgs::cleanup::Resource {
            id: "checkout".into(),
            kind: "checkout".into(),
            location: "mini".into(),
            owner: "run".into(),
            locator: "private directory".into(),
        },
    )
    .unwrap();
    omgs::cleanup::begin(&r.0).unwrap();
    assert!(r.dispatch("review", "2").unwrap_err().contains("closing"));
    assert_eq!(
        r.dispatch("review", "1").unwrap(),
        attempts::AppendOutcome::AlreadyRecorded
    );
    assert!(omgs::cleanup::finish(&r.0).is_err());
    omgs::cleanup::release(
        &r.0,
        omgs::cleanup::Release {
            id: "checkout".into(),
            actor: "host".into(),
            evidence: "observed absent".into(),
        },
    )
    .unwrap();
    omgs::cleanup::finish(&r.0).unwrap();
    omgs::cleanup::finish(&r.0).unwrap();
    assert_eq!(
        omgs::cleanup::show(&r.0).unwrap()["receipt"]["assurance"],
        json!("host_attested")
    );
}

#[test]
fn cli_route_refusal_records_blocker_without_fallback() {
    let r = Run::new();
    contract::lock(&r.0, r.contract()).unwrap();
    r.ready();
    let call = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_omgs"))
            .args(args)
            .arg("--run")
            .arg(&r.0)
            .output()
            .unwrap()
    };
    let missing = call(&["route", "--role", "host"]);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("no host role"));
    let missing = call(&["route", "--role", "host", "--model", "local"]);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("no host role"));
    let selected = call(&["route", "--role", "hunter"]);
    assert!(
        selected.status.success(),
        "{}",
        String::from_utf8_lossy(&selected.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&selected.stdout).trim(), "local");
    let refused = call(&[
        "route",
        "--role",
        "hunter",
        "--refused",
        "local",
        "--reason",
        "provider stop",
    ]);
    assert_eq!(refused.status.code(), Some(1));
    r.start("blocked", "hunter", "pilot");
    assert!(r.dispatch("blocked", "1").unwrap_err().contains("blocker"));
    assert!(!call(&["route", "--role", "hunter", "--model", "cloud"])
        .status
        .success());
    for command in ["contract", "cleanup"] {
        let shown = call(&[command, "show"]);
        assert!(
            shown.status.success(),
            "{}",
            String::from_utf8_lossy(&shown.stderr)
        );
        let value: serde_json::Value = serde_json::from_slice(&shown.stdout).unwrap();
        assert!(value.is_object());
        assert!(shown.stdout.starts_with(b"{\n  "));
    }
    let before = omgs::runmeta::read(&r.0).unwrap()["blocker_events"].clone();
    assert!(!call(&["route", "--role", "hunter"]).status.success());
    assert_eq!(omgs::runmeta::read(&r.0).unwrap()["blocker_events"], before);
}

#[test]
fn failed_pilot_is_durable_and_cannot_be_reaccepted() {
    let r = Run::new();
    let mut c = r.contract();
    c.pilot_call_limit = 6;
    contract::lock(&r.0, c).unwrap();
    r.ready();
    for role in ["hunter", "verifier", "evaluator"] {
        r.start(role, role, "pilot");
        r.dispatch(role, "1").unwrap();
        attempts::append(
            &r.0,
            Event::Complete {
                id: role.into(),
                actor: "host".into(),
                reason: "done".into(),
            },
        )
        .unwrap();
    }
    omgs::runmeta::write_atomic(&r.0.join("quality.json"), "{}").unwrap();
    let mut p = contract::Pilot {
        hunter: "hunter".into(),
        verifier: "verifier".into(),
        evaluator: "evaluator".into(),
        source_accuracy: true,
        counterevidence: true,
        structured_output: true,
        evidence: vec!["quality.json".into()],
        proof_ref: None,
    };
    contract::accept_pilot(&r.0, p.clone()).unwrap();
    p.source_accuracy = false;
    assert!(contract::accept_pilot(&r.0, p.clone())
        .unwrap_err()
        .contains("persisted"));
    let m = omgs::runmeta::read(&r.0).unwrap();
    assert!(m.get("pilot").is_none());
    assert!(m.get("pilot_failure").is_some());
    r.start("pilot", "hunter", "pilot");
    assert!(r
        .dispatch("pilot", "1")
        .unwrap_err()
        .contains("pilot failed"));
    r.start("scaled", "hunter", "review");
    assert!(r
        .dispatch("scaled", "1")
        .unwrap_err()
        .contains("pilot failed"));
    p.source_accuracy = true;
    assert!(contract::accept_pilot(&r.0, p)
        .unwrap_err()
        .contains("cannot be overwritten"));
}

#[test]
fn proof_admission_rechecks_stop_and_revision_and_holds_cleanup_closed() {
    let r = Run::new();
    let target = r.1.join("target");
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(omgs::platform::mxc_path(&target))
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "-q"]);
    git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "--allow-empty",
        "-qm",
        "A",
    ]);
    let a = omgs::proof::git_head(&target).unwrap();
    omgs::runmeta::update(&r.0, |m| {
        m.insert("source_ref".into(), json!(a));
        Ok(())
    })
    .unwrap();
    let mut c = r.contract();
    c.source_ref = a.clone();
    c.verification = "sandbox_tests".into();
    contract::lock(&r.0, c).unwrap();
    r.ready();
    assert!(omgs::budget::ProofAdmission::admit(&r.0, Some(&r.1), Some(&a)).is_err());
    let admission = omgs::budget::ProofAdmission::admit(&r.0, Some(&target), Some(&a)).unwrap();
    assert!(admission.start(Some(&r.1)).unwrap_err().contains("target"));
    assert!(omgs::cleanup::begin(&r.0)
        .unwrap_err()
        .contains("active proofs"));
    omgs::runmeta::update(&r.0, |m| {
        m.insert("blockers".into(), json!(["safety stop during preparation"]));
        Ok(())
    })
    .unwrap();
    assert!(admission
        .start(Some(&target))
        .unwrap_err()
        .contains("blocker"));
    drop(admission);
    assert!(omgs::runmeta::read(&r.0).unwrap()["active_proofs"]
        .as_object()
        .unwrap()
        .is_empty());
    omgs::runmeta::update(&r.0, |m| {
        m.remove("blockers");
        Ok(())
    })
    .unwrap();
    let admission = omgs::budget::ProofAdmission::admit(&r.0, Some(&target), Some(&a)).unwrap();
    git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "--allow-empty",
        "-qm",
        "B",
    ]);
    assert!(admission
        .start(Some(&target))
        .unwrap_err()
        .contains("revision"));
    assert!(
        omgs::budget::ProofAdmission::admit(&r.0, Some(&target), Some(&a))
            .err()
            .unwrap()
            .contains("revision")
    );
    drop(admission);
    git(&["checkout", "-q", &a]);
    let admission = omgs::budget::ProofAdmission::admit(&r.0, Some(&target), Some(&a)).unwrap();
    admission.start(Some(&target)).unwrap();
    drop(admission); // Uncertain cleanup must remain active, never be silently certified by Drop.
    assert!(omgs::cleanup::begin(&r.0)
        .unwrap_err()
        .contains("active proofs"));
}

#[test]
fn cleanup_closes_atomic_proof_admission_without_spending() {
    let r = Run::new();
    let proof = omgs::budget::ProofAdmission::admit(&r.0, Some(&r.1.join("target")), None).unwrap();
    proof.start(Some(&r.1.join("target"))).unwrap();
    proof.finish().unwrap();
    omgs::cleanup::begin(&r.0).unwrap();
    let before = omgs::runmeta::read(&r.0).unwrap();
    assert!(omgs::budget::ProofAdmission::admit(&r.0, None, None)
        .err()
        .unwrap()
        .contains("closing"));
    assert_eq!(
        omgs::runmeta::read(&r.0).unwrap()["proof_runs_used"],
        before["proof_runs_used"]
    );
    assert!(omgs::runmeta::read(&r.0).unwrap()["active_proofs"]
        .as_object()
        .unwrap()
        .is_empty());
}

#[test]
fn lock_rejects_spent_calls_and_existing_proof_artifacts() {
    let r = Run::new();
    omgs::runmeta::update(&r.0, |m| {
        m.insert("agent_calls_used".into(), json!(3));
        Ok(())
    })
    .unwrap();
    assert!(contract::lock(&r.0, r.contract())
        .unwrap_err()
        .contains("before spending"));
    omgs::runmeta::update(&r.0, |m| {
        m.insert("agent_calls_used".into(), json!(0));
        Ok(())
    })
    .unwrap();
    omgs::platform::create_private_dir(&r.0.join("proofs")).unwrap();
    omgs::runmeta::write_atomic(&r.0.join("proofs/1.json"), "{}").unwrap();
    assert!(contract::lock(&r.0, r.contract())
        .unwrap_err()
        .contains("proof artifacts"));
}

#[test]
fn required_contract_marker_blocks_unlocked_new_workflow_runs() {
    let r = Run::new();
    let target = r.1.join("source");
    std::fs::create_dir(&target).unwrap();
    let run = r.1.join("newrun");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_omgs"))
        .args([
            "audit",
            "init",
            "--require-contract",
            "--no-sensors",
            "--target",
        ])
        .arg(&target)
        .arg("--out")
        .arg(&run)
        .env("OMGS_HOME", r.1.join("home"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let m = omgs::runmeta::read(&run).unwrap();
    assert_eq!(m["contract_required"], json!(true));
    assert!(contract::check_dispatch(&run, &m, "missing")
        .unwrap_err()
        .contains("requires a locked"));
    assert!(contract::check_proof(&m)
        .unwrap_err()
        .contains("requires a locked"));
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_omgs"))
        .args(["route", "--role", "hunter", "--run"])
        .arg(&run)
        .env("OMGS_HOME", r.1.join("home"))
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("requires a locked"));
    assert!(!contract::gaps(&m).unwrap().is_empty());
}

#[test]
fn empty_cleanup_receipt_covers_no_resources() {
    let r = Run::new();
    omgs::cleanup::begin(&r.0).unwrap();
    omgs::cleanup::finish(&r.0).unwrap();
    let receipt = omgs::cleanup::show(&r.0).unwrap();
    assert!(receipt["receipt"]["resources"]
        .as_object()
        .unwrap()
        .is_empty());
    assert_eq!(receipt["receipt"]["assurance"], json!("host_attested"));
}

#[test]
fn source_only_view_refuses_imported_runtime_credit() {
    let r = Run::new();
    contract::lock(&r.0, r.contract()).unwrap();
    let mut findings: omgs::model::FindingsFile =
        serde_json::from_str(include_str!("fixtures/report-run/findings.json")).unwrap();
    findings.findings[0].proof_tier = omgs::model::ProofTier::TestProven;
    let view = omgs::review::View::with_findings(&r.0, &findings).unwrap();
    assert!(view
        .decision_errors
        .values()
        .flatten()
        .any(|e| e.contains("source-only contract cannot credit runtime proof")));
}

fn initialize_linked_fix(run: &std::path::Path) -> Result<PathBuf, String> {
    initialize_named_fix(run, "fix")
}
fn initialize_named_fix(run: &std::path::Path, name: &str) -> Result<PathBuf, String> {
    omgs::budget::init_fix(
        run,
        |_| Ok(Some(12)),
        |root, _, _| {
            let child = root.parent().unwrap().join(name);
            omgs::platform::create_private_dir(&child).map_err(|e| e.to_string())?;
            omgs::runmeta::write_atomic(
                &child.join(omgs::runmeta::FILE),
                &json!({"target":root.parent().unwrap().join("target"),"run_id":name,"source_ref":"changed","budget_agent_calls":12}).to_string(),
            )?;
            Ok(child)
        },
    )
}
#[test]
fn linked_fixes_refuse_failed_stopped_closing_or_source_only_parents() {
    for state in ["pilot", "stop", "cleanup", "source_only"] {
        let r = Run::new();
        omgs::runmeta::update(&r.0, |m| {
            m.insert("run_id".into(), json!("root"));
            Ok(())
        })
        .unwrap();
        let mut c = r.contract();
        if state != "source_only" {
            c.verification = "sandbox_tests".into();
        }
        contract::lock(&r.0, c).unwrap();
        match state {
            "pilot" => omgs::runmeta::update(&r.0, |m| {
                m.insert("pilot_failure".into(), json!({"source_accuracy":false}));
                Ok(())
            })
            .unwrap(),
            "stop" => {
                r.start("stopped", "hunter", "pilot");
                attempts::append(
                    &r.0,
                    Event::Stop {
                        id: "stopped".into(),
                        actor: "host".into(),
                        kind: "provider".into(),
                        reason: "safety stop".into(),
                        artifacts: vec![],
                        disposition: "discarded".into(),
                    },
                )
                .unwrap();
            }
            "cleanup" => omgs::cleanup::begin(&r.0).unwrap(),
            _ => {}
        }
        assert!(
            initialize_linked_fix(&r.0)
                .unwrap_err()
                .contains("fix run refused"),
            "{state}"
        );
        assert!(!r.1.join("fix").exists());
    }
}
#[test]
fn protected_fix_is_marked_and_later_parent_stop_blocks_it() {
    let r = Run::new();
    omgs::runmeta::update(&r.0, |m| {
        m.insert("run_id".into(), json!("root"));
        Ok(())
    })
    .unwrap();
    let mut c = r.contract();
    c.verification = "sandbox_tests".into();
    contract::lock(&r.0, c.clone()).unwrap();
    let child = initialize_linked_fix(&r.0).unwrap();
    let meta = omgs::runmeta::read(&child).unwrap();
    assert_eq!(meta["contract_required"], json!(true));
    assert!(contract::check_dispatch(&child, &meta, "none")
        .unwrap_err()
        .contains("own locked"));
    assert!(omgs::budget::ProofAdmission::admit(&child, None, None)
        .err()
        .unwrap()
        .contains("own locked"));
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_omgs"))
        .args(["route", "--role", "hunter", "--run"])
        .arg(&child)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("own locked"));
    c.source_ref = "changed".into();
    contract::lock(&child, c).unwrap();
    omgs::runmeta::update(&r.0, |m| {
        m.insert("pilot_failure".into(), json!({"source_accuracy":false}));
        Ok(())
    })
    .unwrap();
    let meta = omgs::runmeta::read(&child).unwrap();
    assert!(contract::check_dispatch(&child, &meta, "none")
        .unwrap_err()
        .contains("parent pilot failed"));
    assert!(omgs::budget::ProofAdmission::admit(&child, None, None)
        .err()
        .unwrap()
        .contains("parent pilot failed"));
}
#[test]
fn stranded_proof_recovery_is_host_attested_and_closes_dispatch() {
    let r = Run::new();
    let proof = omgs::budget::ProofAdmission::admit(&r.0, Some(&r.1.join("target")), None).unwrap();
    proof.start(Some(&r.1.join("target"))).unwrap();
    drop(proof);
    let state = omgs::cleanup::show(&r.0).unwrap();
    let token = state["active_proofs"]
        .as_object()
        .unwrap()
        .keys()
        .next()
        .unwrap()
        .clone();
    let mut resolution = omgs::cleanup::ProofResolution {
        token,
        actor: "operator".into(),
        evidence: "coordinator and owned descendants inspected and stopped".into(),
        processes_stopped: false,
    };
    assert!(omgs::cleanup::resolve_proof(&r.0, resolution.clone()).is_err());
    resolution.processes_stopped = true;
    omgs::cleanup::resolve_proof(&r.0, resolution.clone()).unwrap();
    assert!(omgs::cleanup::resolve_proof(&r.0, resolution).is_err());
    assert!(omgs::budget::ProofAdmission::admit(&r.0, None, None)
        .err()
        .unwrap()
        .contains("closing"));
    omgs::cleanup::finish(&r.0).unwrap();
    let receipt = omgs::cleanup::show(&r.0).unwrap();
    assert_eq!(
        receipt["receipt"]["proof_resolutions"][0]["assurance"],
        json!("host_attested")
    );
}

#[test]
fn nested_fix_preserves_its_intermediate_parents_stop() {
    let r = Run::new();
    omgs::runmeta::update(&r.0, |m| {
        m.insert("run_id".into(), json!("root"));
        Ok(())
    })
    .unwrap();
    let mut c = r.contract();
    c.verification = "sandbox_tests".into();
    contract::lock(&r.0, c.clone()).unwrap();
    let child = initialize_linked_fix(&r.0).unwrap();
    c.source_ref = "changed".into();
    contract::lock(&child, c.clone()).unwrap();
    let nested = initialize_named_fix(&child, "nested").unwrap();
    contract::lock(&nested, c).unwrap();
    omgs::runmeta::update(&child, |m| {
        m.insert("pilot_failure".into(), json!({"source_accuracy":false}));
        Ok(())
    })
    .unwrap();
    assert!(
        contract::check_dispatch(&nested, &omgs::runmeta::read(&nested).unwrap(), "none")
            .unwrap_err()
            .contains("parent pilot failed")
    );
    assert!(omgs::budget::ProofAdmission::admit(&nested, None, None)
        .err()
        .unwrap()
        .contains("parent pilot failed"));
    assert!(initialize_named_fix(&nested, "third")
        .unwrap_err()
        .contains("parent pilot failed"));
    assert!(!r.1.join("third").exists());
}

#[test]
fn pilot_hunter_preserves_proof_inclusive_reserve() {
    let r = Run::new();
    omgs::runmeta::update(&r.0, |m| {
        m.insert("budget_agent_calls".into(), json!(6));
        Ok(())
    })
    .unwrap();
    let mut c = r.contract();
    c.verification = "sandbox_tests".into();
    contract::lock(&r.0, c).unwrap();
    r.ready();
    for _ in 0..3 {
        omgs::budget::charge_proof(&r.0).unwrap();
    }
    r.start("hunter", "hunter", "pilot");
    assert!(r.dispatch("hunter", "1").unwrap_err().contains("reserved"));
    assert_eq!(omgs::budget::allowance(&r.0).unwrap().remaining, Some(3));
    r.start("verifier", "verifier", "pilot");
    r.dispatch("verifier", "1").unwrap();
}

#[test]
fn cleanup_checks_running_and_uncertain_proofs_across_nested_family() {
    let r = Run::new();
    omgs::runmeta::update(&r.0, |m| {
        m.insert("run_id".into(), json!("root"));
        Ok(())
    })
    .unwrap();
    let child = initialize_linked_fix(&r.0).unwrap();
    let nested = initialize_named_fix(&child, "nested").unwrap();
    let proof =
        omgs::budget::ProofAdmission::admit(&nested, Some(&r.1.join("target")), None).unwrap();
    proof.start(Some(&r.1.join("target"))).unwrap();
    for path in [&r.0, &child] {
        assert!(omgs::cleanup::begin(path)
            .unwrap_err()
            .contains("active proofs"));
    }
    drop(proof); // A started proof remains uncertain until host resolution.
    for path in [&r.0, &child] {
        assert!(omgs::cleanup::begin(path)
            .unwrap_err()
            .contains("active proofs"));
        assert!(omgs::cleanup::finish(path)
            .unwrap_err()
            .contains("active proofs"));
        assert!(omgs::runmeta::read(path)
            .unwrap()
            .get("cleanup_receipt")
            .is_none());
    }
    let state = omgs::runmeta::read(&nested).unwrap();
    let token = state["active_proofs"]
        .as_object()
        .unwrap()
        .keys()
        .next()
        .unwrap()
        .clone();
    omgs::cleanup::resolve_proof(
        &nested,
        omgs::cleanup::ProofResolution {
            token,
            actor: "host".into(),
            evidence: "verified no surviving processes".into(),
            processes_stopped: true,
        },
    )
    .unwrap();
    omgs::cleanup::begin(&r.0).unwrap();
    omgs::cleanup::finish(&r.0).unwrap();
}

#[test]
fn legacy_parent_blockers_do_not_disable_fix_execution() {
    let r = Run::new();
    omgs::runmeta::update(&r.0, |m| {
        m.insert("run_id".into(), json!("root"));
        m.insert("blockers".into(), json!(["hunter refused"]));
        Ok(())
    })
    .unwrap();
    let child = initialize_linked_fix(&r.0).unwrap();
    let meta = omgs::runmeta::read(&child).unwrap();
    assert!(meta.get("contract_required").is_none());
    contract::check_dispatch(&child, &meta, "legacy").unwrap();
    omgs::budget::charge_proof(&child).unwrap();
    omgs::runmeta::update(&r.0, |m| {
        m.insert("blockers".into(), json!(["later refusal"]));
        Ok(())
    })
    .unwrap();
    let admission =
        omgs::budget::ProofAdmission::admit(&child, Some(&r.1.join("target")), None).unwrap();
    admission.start(Some(&r.1.join("target"))).unwrap();
    admission.finish().unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_omgs"))
        .args(["route", "--role", "hunter", "--run"])
        .arg(&child)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    omgs::cleanup::begin(&r.0).unwrap();
    assert!(omgs::budget::charge_proof(&child)
        .unwrap_err()
        .contains("cleanup"));
}

#[test]
fn cleanup_refuses_active_agent_attempts_in_nested_fix() {
    let r = Run::new();
    omgs::runmeta::update(&r.0, |m| {
        m.insert("run_id".into(), json!("root"));
        Ok(())
    })
    .unwrap();
    let child = initialize_linked_fix(&r.0).unwrap();
    let nested = initialize_named_fix(&child, "nested").unwrap();
    attempts::append(
        &nested,
        Event::Start {
            id: "hunter".into(),
            role: "hunter".into(),
            identity: "h".into(),
            context: "h".into(),
            inputs: vec!["scope".into()],
            outputs: vec!["result".into()],
            isolation: "procedural".into(),
        },
    )
    .unwrap();
    for path in [&r.0, &child] {
        assert!(omgs::cleanup::begin(path)
            .unwrap_err()
            .contains("active attempts"));
        assert!(omgs::cleanup::finish(path)
            .unwrap_err()
            .contains("active attempts"));
    }
}

#[test]
fn cleanup_of_any_member_closes_all_family_admission() {
    for closing in 0..4 {
        let r = Run::new();
        omgs::runmeta::update(&r.0, |m| {
            m.insert("run_id".into(), json!("root"));
            Ok(())
        })
        .unwrap();
        let child = initialize_linked_fix(&r.0).unwrap();
        let sibling = initialize_named_fix(&r.0, "sibling").unwrap();
        let nested = initialize_named_fix(&child, "nested").unwrap();
        let family = [&r.0, &child, &sibling, &nested];
        omgs::cleanup::begin(family[closing]).unwrap();
        for path in family {
            let err = attempts::append(
                path,
                Event::Start {
                    id: "new".into(),
                    role: "hunter".into(),
                    identity: "h".into(),
                    context: "h".into(),
                    inputs: vec!["scope".into()],
                    outputs: vec!["result".into()],
                    isolation: "procedural".into(),
                },
            )
            .unwrap_err();
            assert!(err.contains("closing"), "{err}");
            let meta = omgs::runmeta::read(path).unwrap();
            assert!(contract::check_dispatch(path, &meta, "new")
                .unwrap_err()
                .contains("closing"));
            assert!(omgs::budget::ProofAdmission::admit(path, None, None)
                .err()
                .unwrap()
                .contains("closing"));
            assert!(initialize_named_fix(path, "forbidden").is_err());
        }
        assert!(!r.1.join("forbidden").exists());
        omgs::cleanup::finish(family[closing]).unwrap();
    }
}

#[test]
fn proof_launch_rechecks_sibling_recovery_barrier() {
    let r = Run::new();
    omgs::runmeta::update(&r.0, |m| {
        m.insert("run_id".into(), json!("root"));
        Ok(())
    })
    .unwrap();
    let child = initialize_linked_fix(&r.0).unwrap();
    let pending =
        omgs::budget::ProofAdmission::admit(&r.0, Some(&r.1.join("target")), None).unwrap();
    let stranded =
        omgs::budget::ProofAdmission::admit(&child, Some(&r.1.join("target")), None).unwrap();
    stranded.start(Some(&r.1.join("target"))).unwrap();
    drop(stranded);
    let state = omgs::runmeta::read(&child).unwrap();
    let token = state["active_proofs"]
        .as_object()
        .unwrap()
        .keys()
        .next()
        .unwrap()
        .clone();
    omgs::cleanup::resolve_proof(
        &child,
        omgs::cleanup::ProofResolution {
            token,
            actor: "host".into(),
            evidence: "verified child termination".into(),
            processes_stopped: true,
        },
    )
    .unwrap();
    assert!(pending.start(None).unwrap_err().contains("closing"));
    drop(pending);
    omgs::cleanup::finish(&child).unwrap();
}

#[test]
fn pilot_rejects_case_and_whitespace_identity_aliases() {
    for alias in ["Reviewer", " reviewer "] {
        let r = Run::new();
        contract::lock(&r.0, r.contract()).unwrap();
        r.ready();
        for (role, identity) in [
            ("hunter", "reviewer"),
            ("verifier", alias),
            ("evaluator", "third"),
        ] {
            r.start_as(role, role, "pilot", identity);
            r.dispatch(role, "1").unwrap();
            attempts::append(
                &r.0,
                Event::Complete {
                    id: role.into(),
                    actor: "host".into(),
                    reason: "done".into(),
                },
            )
            .unwrap();
        }
        omgs::runmeta::write_atomic(&r.0.join("result.json"), "{}").unwrap();
        let err = contract::accept_pilot(
            &r.0,
            contract::Pilot {
                hunter: "hunter".into(),
                verifier: "verifier".into(),
                evaluator: "evaluator".into(),
                source_accuracy: true,
                counterevidence: true,
                structured_output: true,
                evidence: vec!["result.json".into()],
                proof_ref: None,
            },
        )
        .unwrap_err();
        assert!(
            err.contains("independent role identities"),
            "{alias}: {err}"
        );
        assert!(omgs::runmeta::read(&r.0).unwrap().get("pilot").is_none());
        r.start("review", "hunter", "review");
        assert!(r
            .dispatch("review", "1")
            .unwrap_err()
            .contains("pilot has not passed"));
    }
}

#[test]
fn lock_reconciles_preexisting_route_labels_atomically() {
    for model in ["cloud", "local"] {
        let r = Run::new();
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_omgs"))
            .args(["route", "--role", "hunter", "--model", model, "--run"])
            .arg(&r.0)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let result = contract::lock(&r.0, r.contract());
        let meta = omgs::runmeta::read(&r.0).unwrap();
        assert_eq!(meta["models"]["hunter"], json!(model));
        if model == "cloud" {
            assert!(result.unwrap_err().contains("model label/route differs"));
            assert!(meta.get("execution_contract").is_none());
            assert!(meta.get("contract_locked_at").is_none());
        } else {
            result.unwrap();
            assert!(meta.get("execution_contract").is_some());
        }
    }
}

#[test]
fn saved_publication_revision_cannot_contradict_contract() {
    let r = Run::new();
    let publish = |labels: std::collections::BTreeMap<&str, String>| {
        omgs::report::publish(Some(&r.0), Some(0), &Default::default(), &labels, |_| {
            Ok(omgs::report::Completion {
                hunters: None,
                verifier: None,
                complete: false,
            })
        })
    };
    publish(std::collections::BTreeMap::from([(
        "source_ref",
        "other".into(),
    )]))
    .unwrap();
    let before = omgs::runmeta::read(&r.0).unwrap();
    assert!(contract::lock(&r.0, r.contract())
        .unwrap_err()
        .contains("publication source"));
    assert_eq!(omgs::runmeta::read(&r.0).unwrap(), before);
    publish(std::collections::BTreeMap::from([(
        "source_ref",
        "abc".into(),
    )]))
    .unwrap();
    contract::lock(&r.0, r.contract()).unwrap();
    publish(Default::default()).unwrap();
    assert!(publish(std::collections::BTreeMap::from([(
        "source_ref",
        "other".into()
    )]))
    .unwrap_err()
    .contains("publication source"));
    // A conflicting saved record is refused even without proposed labels.
    omgs::runmeta::update(&r.0, |m| {
        m.insert("publication".into(), json!({"source_ref":"other"}));
        Ok(())
    })
    .unwrap();
    assert!(publish(Default::default())
        .unwrap_err()
        .contains("publication source"));
}

#[test]
fn contract_and_cleanup_action_help_include_usage() {
    for (cmd, actions) in [
        (
            "contract",
            vec!["lock", "readiness", "bind", "pilot", "show"],
        ),
        (
            "cleanup",
            vec![
                "register",
                "release",
                "resolve-proof",
                "begin",
                "finish",
                "show",
            ],
        ),
    ] {
        for action in actions {
            let out = std::process::Command::new(env!("CARGO_BIN_EXE_omgs"))
                .args([cmd, action, "--help"])
                .output()
                .unwrap();
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(out.status.success());
            assert!(
                text.contains(&format!("omgs {cmd} {action} --run")),
                "{text}"
            );
        }
    }
}

impl Run {
    fn invoke(&self, args: &[&str], code: i32) -> String {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_omgs"));
        if args.first() == Some(&"prove") {
            if let Ok(executor) = omgs::sandbox::locate_executor() {
                command.env("OMGS_MXC_EXEC", executor.path);
            }
        }
        let out = command
            .current_dir(&self.1)
            .env("OMGS_HOME", self.1.join("home"))
            .args(args)
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.status.code(), Some(code), "{args:?} {text}");
        text
    }
    fn init_scoped(&self) -> contract::Contract {
        let root = self.1.join("target");
        std::fs::create_dir_all(root.join("src/private")).unwrap();
        std::fs::write(
            root.join("src/private/manifest.json"),
            r#"{"manifest_version":3}"#,
        )
        .unwrap();
        std::fs::write(root.join("src/test.sh"), "echo visible").unwrap();
        std::fs::create_dir(root.join("src/.git")).unwrap();
        std::fs::write(root.join("src/.git/object"), "omitted").unwrap();
        std::fs::write(root.join("other"), "omitted").unwrap();
        let mut c = self.contract();
        c.source_ref = "working tree".into();
        c.verification = "sandbox_tests".into();
        c.scope.include = vec![contract::Rule::Path { path: "src".into() }];
        c.scope.exclude = vec![contract::Rule::Path {
            path: "src/private".into(),
        }];
        omgs::runmeta::write_atomic(
            &self.1.join("scope.json"),
            &serde_json::to_string(&c.scope).unwrap(),
        )
        .unwrap();
        self.invoke(
            &[
                "audit",
                "init",
                "--target",
                "target",
                "--out",
                "scoped",
                "--scope",
                "scope.json",
                "--no-sensors",
                "--require-contract",
            ],
            0,
        );
        c
    }
}

#[test]
fn scope_read_preserves_layout_and_escapes_unsafe_controls() {
    let r = Run::new();
    r.init_scoped();
    std::fs::write(
        r.1.join("target/src/test.sh"),
        "café\n\t\\n\r\n\x1b[31m\rend\u{202e}\u{feff}",
    )
    .unwrap();
    assert_eq!(
        r.invoke(
            &["scope", "read", "--run", "scoped", "--path", "src/test.sh"],
            0
        ),
        "café\n\t\\n\r\n\\u{1b}[31m\\rend\\u{202e}\\u{feff}"
    );
}

#[test]
fn scoped_inventory_cli_lock_and_fix_use_the_same_rules() {
    let r = Run::new();
    let c = r.init_scoped();
    let dir = r.1.join("scoped");
    let meta = omgs::runmeta::read(&dir).unwrap();
    assert_eq!(meta["target_scope"], json!(c.scope));
    assert_eq!(meta["files_total"], 1);
    assert!(!meta["detected_stacks"]
        .to_string()
        .contains("browser-extension"));
    assert!(meta["inventory_gaps"]
        .to_string()
        .contains("outside target scope"));
    let mut bad = c.clone();
    bad.scope.exclude.clear();
    assert!(contract::lock(&dir, bad)
        .unwrap_err()
        .contains("target_scope"));
    let mut bad = c.clone();
    bad.scope.target.path = r.1.display().to_string();
    assert!(contract::lock(&dir, bad).is_err());
    let json = r.1.join("contract.json");
    omgs::runmeta::write_atomic(&json, &serde_json::to_string(&c).unwrap()).unwrap();
    r.invoke(
        &[
            "contract",
            "lock",
            "--run",
            "scoped",
            "--from",
            "contract.json",
        ],
        0,
    );
    for (op, path, expected) in [
        ("list", "src", "src/test.sh".to_owned()),
        ("read", "src/test.sh", "echo visible".into()),
        ("hash", "src/test.sh", omgs::sha256::digest(b"echo visible")),
    ] {
        assert_eq!(
            r.invoke(&["scope", op, "--run", "scoped", "--path", path], 0)
                .trim(),
            expected
        );
    }
    for p in [
        "src/private/manifest.json",
        "src/.git/object",
        "other",
        "../other",
        "src\\test.sh",
        "/src/test.sh",
    ] {
        assert!(r
            .invoke(&["scope", "read", "--run", "scoped", "--path", p], 2)
            .contains("scope"));
    }
    assert!(r
        .invoke(
            &[
                "prove",
                "--run",
                "scoped",
                "--test",
                "other",
                "--cmd",
                "echo other"
            ],
            2
        )
        .contains("scope"));
    std::fs::write(
        r.1.join("selection"),
        r#"{"version":1,"paths":["src/private"]}"#,
    )
    .unwrap();
    assert!(r
        .invoke(
            &[
                "prove",
                "--run",
                "scoped",
                "--inputs-from",
                "selection",
                "--cmd",
                "echo unused"
            ],
            2
        )
        .contains("scope"));
    r.invoke(
        &[
            "audit",
            "init",
            "--target",
            "target",
            "--out",
            "fix",
            "--fix-of",
            "scoped",
            "--scope",
            "scope.json",
            "--no-sensors",
        ],
        2,
    );
    r.invoke(
        &[
            "audit",
            "init",
            "--target",
            "target",
            "--out",
            "fix",
            "--fix-of",
            "scoped",
            "--no-sensors",
        ],
        0,
    );
    let fix = omgs::runmeta::read(&r.1.join("fix")).unwrap();
    assert_eq!(fix["target_scope"], meta["target_scope"]);
    assert_eq!(fix["files_total"], 1);
}

#[test]
fn old_contracts_and_extra_fields_fail_closed() {
    let r = Run::new();
    let old = json!({"version":1,"scope":["all"],"exclusions":[]});
    assert!(contract::parse(old.clone())
        .unwrap_err()
        .contains("new authorized run"));
    let mut v = json!(r.contract());
    v["scope"]["include"][0]["unexpected"] = json!(true);
    assert!(contract::parse(v).is_err());
    omgs::runmeta::write_atomic(
        &r.0.join(omgs::runmeta::FILE),
        &json!({"execution_contract":old}).to_string(),
    )
    .unwrap();
    assert!(r
        .invoke(&["contract", "show", "--run", "run"], 2)
        .contains("new authorized run"));
    assert!(r
        .dispatch("old", "1")
        .unwrap_err()
        .contains("new authorized run"));
    for args in [
        &["route", "--run", "run", "--role", "hunter"][..],
        &["scope", "read", "--run", "run", "--path", "entry"],
    ] {
        assert!(r.invoke(args, 2).contains("new authorized run"));
    }
    assert!(r
        .invoke(&["prove", "--run", "run", "--cmd", "echo unused"], 3)
        .contains("new authorized run"));
    omgs::cleanup::register(
        &r.0,
        omgs::cleanup::Resource {
            id: "scratch".into(),
            kind: "scratch".into(),
            owner: "owner".into(),
            location: "local".into(),
            locator: "scratch".into(),
        },
    )
    .unwrap();
    r.invoke(&["cleanup", "begin", "--run", "run"], 0);
    omgs::runmeta::write_atomic(
        &r.1.join("release.json"),
        r#"{"id":"scratch","actor":"owner","evidence":"removed"}"#,
    )
    .unwrap();
    r.invoke(
        &[
            "cleanup",
            "release",
            "--run",
            "run",
            "--from",
            "release.json",
        ],
        0,
    );
    r.invoke(&["cleanup", "finish", "--run", "run"], 0);
    assert!(r
        .invoke(&["cleanup", "show", "--run", "run"], 0)
        .contains("removed"));
}

#[test]
fn linked_worktree_records_head_but_cannot_lock() {
    let r = Run::new();
    let root = r.1.join("target");
    let common = r.1.join("common");
    let git = common.join("worktrees/linked");
    std::fs::create_dir_all(&git).unwrap();
    std::fs::create_dir_all(common.join("refs/heads")).unwrap();
    std::fs::write(root.join(".git"), "gitdir: ../common/worktrees/linked\n").unwrap();
    std::fs::write(git.join("commondir"), "../..\n").unwrap();
    std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    let head = "a".repeat(40);
    std::fs::write(common.join("refs/heads/main"), &head).unwrap();
    r.invoke(
        &[
            "audit",
            "init",
            "--target",
            "target",
            "--out",
            "linked",
            "--no-sensors",
        ],
        0,
    );
    let run = r.1.join("linked");
    assert_eq!(omgs::runmeta::read(&run).unwrap()["source_ref"], head);
    let mut c = r.contract();
    c.source_ref = head;
    assert!(contract::lock(&run, c)
        .unwrap_err()
        .contains("standalone checkout"));
    std::fs::write(git.join("HEAD"), "ref: refs/../other").unwrap();
    assert!(omgs::proof::git_head(&root).is_none());
}

#[test]
fn local_executable_is_a_single_file_and_never_a_proof_target() {
    let r = Run::new();
    let file = r.1.join("target/sample.exe");
    std::fs::write(&file, b"local").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    r.invoke(
        &[
            "audit",
            "init",
            "--target",
            "target/sample.exe",
            "--out",
            "binary",
            "--no-sensors",
        ],
        0,
    );
    assert_eq!(
        r.invoke(&["scope", "list", "--run", "binary", "--path", "."], 0)
            .trim(),
        "sample.exe"
    );
    assert_eq!(
        r.invoke(
            &["scope", "read", "--run", "binary", "--path", "sample.exe"],
            0
        ),
        "local"
    );
    assert!(r
        .invoke(&["prove", "--run", "binary", "--cmd", "echo unused"], 3)
        .contains("proofs of local_executable"));
}

#[cfg(unix)]
#[test]
fn contracted_folder_proof_replays_only_the_selected_scope() {
    if omgs::sandbox::locate_executor().is_err() {
        return;
    }
    let mut r = Run::new();
    let c = r.init_scoped();
    r.0 = r.1.join("scoped");
    contract::lock(&r.0, c).unwrap();
    r.ready();
    let target = r.1.join("target");
    let link = target.join("src/link");
    std::os::unix::fs::symlink("private/manifest.json", &link).unwrap();
    let cmd = [
        "prove",
        "--run",
        "scoped",
        "--cmd",
        "test ! -e src/private && test ! -e src/.git && test ! -e other && sh src/test.sh",
        "--test",
        "src/test.sh",
    ];
    let reason = r.invoke(&cmd, 3);
    assert!(
        reason.contains("src/link") && reason.contains("exclude"),
        "{reason}"
    );
    std::fs::remove_file(link).unwrap();
    r.invoke(&cmd, 0);
    let record = omgs::proof::load(&r.0, "proofs/1.json").unwrap();
    assert!(record
        .enforced
        .iter()
        .any(|e| e.contains("structured target scope")));
    assert!(record.gaps.iter().any(|g| g.contains("nested .git")));
    std::fs::write(target.join("src/private/manifest.json"), b"changed").unwrap();
    assert!(omgs::proof::runner_evidence(&r.0, &record).is_empty());
    r.invoke(&["prove", "--run", "scoped", "--replay", "1"], 0);
    std::fs::remove_dir_all(&target).unwrap();
    assert!(omgs::proof::runner_evidence(&r.0, &record).is_empty());
    r.invoke(&["prove", "--run", "scoped", "--replay", "1"], 2);
    let mut altered = record;
    altered
        .enforced
        .retain(|e| !e.contains("structured target scope"));
    assert!(!omgs::proof::runner_evidence(&r.0, &altered).is_empty());
}

#[test]
fn uncontracted_evidence_survives_checkout_removal_but_not_target_mismatch() {
    let executor = match omgs::sandbox::locate_executor() {
        Ok(executor) => executor,
        Err(e) if e.contains("executor") && e.contains("not found.") => {
            eprintln!("skipping: {e}");
            return;
        }
        Err(e) => panic!("executor readiness failed: {e}"),
    };
    #[cfg(not(windows))]
    let _ = executor;
    let r = Run::new();
    let target = r.1.join("target");
    std::fs::create_dir(target.join("tests")).unwrap();
    std::fs::write(target.join("tests/x"), "test").unwrap();
    let test = if cfg!(windows) { r"tests\x" } else { "tests/x" };
    let command = format!("echo {test}");
    let args = ["prove", "--run", "run", "--test", test, "--cmd", &command];
    #[cfg(windows)]
    {
        let probe = omgs::sandbox::windows_probe(&executor.path).unwrap();
        if probe.needs_dacl_augmentation == Some(true) {
            let tier = probe.tier.unwrap();
            let text = r.invoke(&args, 3);
            assert!(text.contains("proof harness: tests/x ("), "{text}");
            assert!(text.contains(&format!(
                "needs_validation: target code was not executed. Windows MXC tier {tier} requires DACL augmentation"
            )), "{text}");
            assert!(
                text.contains("MXC 1.0.1 leaves changed ACEs on granted folders"),
                "{text}"
            );
            assert!(!r.0.join("proofs/1.json").exists());
            return;
        }
    }
    r.invoke(&args, 0);
    let mut record = omgs::proof::load(&r.0, "proofs/1.json").unwrap();
    assert_eq!(record.test.as_deref(), Some("tests/x"));
    assert!(omgs::proof::runner_evidence(&r.0, &record).is_empty());
    std::fs::remove_dir_all(target).unwrap();
    assert!(omgs::proof::runner_evidence(&r.0, &record).is_empty());
    record.target = Some(r.1.join("another").display().to_string());
    assert!(!omgs::proof::runner_evidence(&r.0, &record).is_empty());
}

#[cfg(unix)]
#[test]
fn result_commands_require_writable_stdout() {
    let r = Run::new();
    std::fs::write(r.1.join("target/file"), "contents").unwrap();
    contract::lock(&r.0, r.contract()).unwrap();
    for args in [
        &["--version"][..],
        &["identity"],
        &[
            "fingerprint",
            "--attack-class",
            "command_injection",
            "--entry-point",
            "entry",
            "--sink",
            "sink",
            "--boundary",
            "boundary",
        ],
        &["check", "--target", "target"],
        &["scope", "hash", "--run", "run", "--path", "file"],
        &[
            "route", "--run", "run", "--role", "hunter", "--model", "local",
        ],
        &["providers", "--json"],
        &["contract", "show", "--run", "run"],
        &["cleanup", "show", "--run", "run"],
    ] {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_omgs"));
        command
            .current_dir(&r.1)
            .env("OMGS_HOME", r.1.join("home"))
            .args(args);
        if args[0] == "check" {
            command.env("PATH", r.1.join("empty-path"));
        }
        let normal = command.output().unwrap();
        assert!(
            normal.status.success() && !normal.stdout.is_empty(),
            "{args:?}: {normal:?}"
        );
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let closed = command.stdout(writer).output().unwrap();
        assert!(!closed.status.success(), "{args:?}: {closed:?}");
    }
}

// Exercise the shared terminal on hosts where the CLI correctly refuses tier 2.
#[cfg(all(unix, not(target_os = "linux")))]
#[test]
fn terminal_child() {
    if std::env::var_os("OMGS_TEST_TERMINAL_CHILD").is_none() {
        return;
    }
    let mut terminal = omgs::approval::Terminal::open().unwrap();
    let answer = terminal
        .ask(["Patch preview", "Type yes to approve:"])
        .unwrap();
    assert_eq!(answer.trim(), "yes");
    terminal.notify_saved("saved");
}

#[cfg(unix)]
#[test]
fn approve_requires_visible_consent_even_with_a_controlling_terminal() {
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::process::CommandExt;

    use std::time::{Duration, Instant};

    struct Reap(std::process::Child, Option<std::fs::File>);
    impl Drop for Reap {
        fn drop(&mut self) {
            // macOS may hold the exiting child until pending PTY output drains.
            drop(self.1.take());
            if self.0.try_wait().ok().flatten().is_none() {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }

    fn expect(master: &mut std::fs::File, text: &str, deadline: Instant) -> String {
        let mut shown = Vec::new();
        let mut fd = libc::pollfd {
            fd: master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        while !shown.windows(text.len()).any(|w| w == text.as_bytes()) {
            let ms = deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as i32;
            assert!(ms > 0, "consent PTY deadline waiting for {text:?}");
            // SAFETY: fd holds one valid poll entry for the live master.
            assert_eq!(
                unsafe { libc::poll(&mut fd, 1, ms) },
                1,
                "consent PTY timeout or poll error waiting for {text:?}, received {shown:?}"
            );
            let mut buf = [0; 4096];
            let n = match master.read(&mut buf) {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                result => result.unwrap(),
            };
            assert_ne!(n, 0);
            shown.extend_from_slice(&buf[..n]);
        }
        String::from_utf8(shown).unwrap()
    }

    // The test harness itself needs stdout. Exercise broken pipes with the Linux CLI.
    let cases = if cfg!(target_os = "linux") {
        0..=2
    } else {
        0..=0
    };
    for closed in cases {
        let r = Run::new();
        let home = r.1.join("home");
        omgs::platform::create_private_dir(&home).unwrap();
        let (mut master, mut slave) = (-1, -1);
        // SAFETY: openpty initializes both descriptors and accepts null optional arguments.
        let rc = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, 0);
        // SAFETY: each descriptor returned by openpty is owned exactly once.
        let (mut master, slave) = unsafe {
            (
                std::fs::File::from_raw_fd(master),
                std::fs::File::from_raw_fd(slave),
            )
        };
        // Avoid leaking either end to exec'd children. A stale readiness
        // notification must never turn into an unbounded blocking read.
        // SAFETY: both descriptors remain open and are owned by this test.
        unsafe {
            for fd in [master.as_raw_fd(), slave.as_raw_fd()] {
                assert_eq!(libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC), 0);
            }
            assert_eq!(
                libc::fcntl(master.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK),
                0
            );
        }
        #[cfg(target_os = "linux")]
        let (mut command, preview, question, answer, saved) = {
            let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_omgs"));
            cmd.args(["approve", "--target", "target"]);
            (
                cmd,
                format!("Tier 2 builds and runs {}", r.1.join("target").display()),
                "Type the folder name 'target' to approve tier 2 for this repository:",
                "target\n",
                "approved tier 2 for",
            )
        };
        #[cfg(not(target_os = "linux"))]
        let (mut command, preview, question, answer, saved) = {
            let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
            cmd.args(["--exact", "terminal_child"])
                .env("OMGS_TEST_TERMINAL_CHILD", "1");
            (
                cmd,
                String::from("Patch preview"),
                "Type yes to approve:",
                "yes\n",
                "saved",
            )
        };
        master.write_all(answer.as_bytes()).unwrap();
        command
            .current_dir(&r.1)
            .env("OMGS_HOME", &home)
            .stdin(slave);
        // SAFETY: only session and terminal syscalls run between fork and exec.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        if closed == 2 {
            command.stderr(writer.try_clone().unwrap());
        }
        if closed >= 1 {
            command.stdout(writer);
        }
        let mut child = Reap(command.spawn().unwrap(), Some(master));
        let master = child.1.as_mut().unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        drop(command);
        let shown = expect(master, &format!("{question}\r\n"), deadline);
        assert!(shown.contains(&preview), "{shown}");
        std::thread::sleep(std::time::Duration::from_millis(150));
        assert!(!shown.contains(saved), "accepted queued input: {shown}");
        let mut fd = libc::pollfd {
            fd: master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: fd describes the live PTY master. A queued answer must
        // produce neither a confirmation nor any further terminal output.
        assert_eq!(
            unsafe { libc::poll(&mut fd, 1, 0) },
            0,
            "unexpected terminal output after prompt"
        );
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "accepted queued input"
        );
        assert!(!home.join("tier2-approvals.json").exists());
        master.write_all(answer.as_bytes()).unwrap();
        expect(master, saved, deadline);
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                assert!(status.success(), "consent child exited with {status}");
                break;
            }
            assert!(
                Instant::now() < deadline,
                "consent child did not exit after saving"
            );
            // The final confirmation and its newline may be separate writes.
            match master.read(&mut [0; 4096]) {
                Ok(1..) => continue,
                Ok(0) => {}
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.raw_os_error() == Some(libc::EIO) => {}
                Err(e) => panic!("draining consent PTY: {e}"),
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        #[cfg(target_os = "linux")]
        assert!(omgs::approval::is_approved(&home, &r.1.join("target")).unwrap());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn approve_refuses_without_a_controlling_terminal() {
    use std::os::unix::process::CommandExt;
    let r = Run::new();
    let home = r.1.join("home");
    omgs::platform::create_private_dir(&home).unwrap();
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_omgs"));
    cmd.current_dir(&r.1)
        .env("OMGS_HOME", &home)
        .args(["approve", "--target", "target"]);
    // SAFETY: only setsid runs between fork and exec.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let result = cmd.output().unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("interactive terminal"));
    assert!(!home.join("tier2-approvals.json").exists());
}
