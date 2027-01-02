//! Verified fixes use only checkout excerpts. Shipping follows publication.
use super::*;
use remediation::{
    DraftPreview, FixBrief, FixProvider, Publisher, Remediation, SandboxVerifier, Status, Verifier,
};

type Generate = dyn FnMut(&str) -> Result<String>;
pub(super) struct Services {
    generator: Option<Box<Generate>>,
    verifier: Box<dyn Verifier>,
    confirm: Box<dyn Fn(&str) -> bool>,
    publisher: Option<Box<dyn Publisher>>,
}

impl Default for Services {
    fn default() -> Self {
        Self {
            generator: None,
            verifier: Box::new(SandboxVerifier::default()),
            confirm: Box::new(|preview| {
                crate::approval::Terminal::open()
                    .and_then(|mut terminal| {
                        terminal.ask(preview.lines().chain(["Type yes to approve:"]))
                    })
                    .is_ok_and(|s| s.trim_end_matches(['\r', '\n']) == "yes")
            }),
            publisher: None,
        }
    }
}

enum Action<'a> {
    Export(&'a Path),
    Apply,
    Draft(&'a str, &'a str),
}

pub(super) struct Pipeline<'a> {
    commands: Vec<String>,
    action: Option<Action<'a>>,
    services: Services,
    result: Option<Remediation>,
}

impl<'a> Pipeline<'a> {
    pub(super) fn options(
        args: &[(&str, Option<&'a str>)],
        services: Services,
    ) -> Result<Option<Self>> {
        let get = |key: &str| args.iter().find(|a| a.0 == key).and_then(|a| a.1);
        let commands: Vec<_> = args
            .iter()
            .filter(|a| a.0 == "--check-cmd")
            .filter_map(|a| a.1.map(String::from))
            .collect();
        let apply = args.iter().any(|a| a.0 == "--apply");
        let draft = get("--draft-pr");
        let base = get("--base");
        if draft.is_some() != base.is_some() {
            return Err("--draft-pr and --base require each other".into());
        }
        let action = match (get("--export"), apply, draft.zip(base)) {
            (None, false, None) => None,
            (Some(dir), false, None) => Some(Action::Export(Path::new(dir))),
            (None, true, None) => Some(Action::Apply),
            (None, false, Some((repo, branch))) => Some(Action::Draft(repo, branch)),
            _ => return Err("--export, --apply and --draft-pr are mutually exclusive".into()),
        };
        if commands.is_empty() {
            if action.is_some() {
                return Err("shipping requires --check-cmd".into());
            }
            return Ok(None);
        }
        if get("--fix").is_none() {
            return Err("--check-cmd requires --fix, --target and --provider".into());
        }
        for cmd in &commands {
            crate::sandbox::validate_input(cmd, 600_000)?;
        }
        Ok(Some(Self {
            commands,
            action,
            services,
            result: None,
        }))
    }

    pub(super) fn execute(
        &mut self,
        req: &Request,
        run: &Path,
        snapshot: &Snapshot,
        finding: &Finding,
        target: &Path,
        head: Option<&str>,
    ) -> Result<Value> {
        let admit = |m: &serde_json::Map<String, Value>, id: &str, model: Option<&str>| {
            snapshot.unchanged(m)?;
            crate::contract::check_remediation(run, m, id, model, Some((target, head)))
        };
        snapshot.locked(run, || {
            if snapshot.managed {
                admit(&runmeta::read(run)?, req.id, req.model)
            } else {
                snapshot.archive(run)
            }
        })?;
        let request = remediation::Request {
            finding,
            target,
            run,
            commands: &self.commands,
            build_timeout_ms: None,
            additional_paths: &[],
            folder: false,
        };
        let r = remediation::run_checked(
            &request,
            self.services.verifier.as_mut(),
            |brief, workspace, ticket| {
                let dispatch = |id: &str, model: Option<&str>| {
                    ticket.admit(|m| match (snapshot.managed, m) {
                        (true, Some(m)) => {
                            req.check(m, id, model).and_then(|_| admit(m, id, model))
                        }
                        (false, None) => Ok(()),
                        (false, Some(_)) => {
                            Err("run metadata appeared; reload before dispatch".into())
                        }
                        (true, None) => {
                            Err("run metadata disappeared; reload before dispatch".into())
                        }
                    })
                };
                Adapter {
                    req,
                    finding,
                    snapshot,
                    dispatch: Some(dispatch),
                    generator: self.services.generator.as_deref_mut(),
                }
                .fix(brief, workspace)
            },
        )?;
        let record = json!({"status":format!("{:?}",r.status()),"risk":r.risk(),"checks":r.checks(),
            "diagnostics":r.diagnostics(),"files":r.files(),"patch":r.patch(),"patch_sha256":r.patch_sha256()});
        self.result = Some(r);
        Ok(record)
    }

    pub(super) fn finish(self, run: &Path, snapshot: &Snapshot) -> Result<()> {
        let r = self
            .result
            .ok_or("deterministic brief requires manual review")?;
        let current = || {
            snapshot.locked(run, || {
                snapshot.check_inputs(run)?;
                snapshot.current(run)
            })
        };
        let stale = std::cell::Cell::new(None);
        let confirm = |text: String| {
            if !(self.services.confirm)(&text) {
                return false;
            }
            if let Err(e) = current() {
                stale.set(Some(e));
                return false;
            }
            true
        };
        let reason = |declined| stale.take().unwrap_or(declined);
        if self.action.is_some() {
            current()?;
        }
        match self.action {
            None => (),
            Some(Action::Export(dir)) => r.export(dir)?,
            Some(Action::Apply) => r
                .apply_local(Some(&|p| {
                    let summary = format!(
                        "Apply to {:?}\nFiles {:?}\nSHA-256 {}",
                        p.target, p.files, p.sha256
                    );
                    confirm(format!(
                        "{summary}\n{}\n{summary}",
                        p.patch
                            .split('\n')
                            .map(platform::escape_controls)
                            .collect::<Vec<_>>()
                            .join("\n")
                    ))
                }))
                .map_err(reason)?,
            Some(Action::Draft(repo, base)) => {
                let approve = |p: &DraftPreview| {
                    let summary = format!(
                        "Draft for {} ({})\nBranch {} into {}\n{}",
                        platform::escape_controls(p.repository),
                        platform::escape_controls(p.visibility),
                        platform::escape_controls(p.branch),
                        platform::escape_controls(p.base),
                        platform::escape_controls(p.title)
                    );
                    confirm(format!(
                        "{summary}\n{}\n{summary}",
                        platform::escape_controls(p.body)
                    ))
                };
                let url = match self.services.publisher {
                    Some(mut client) => r.publish_with(repo, base, Some(&approve), client.as_mut()),
                    None => r.open_draft_pr(repo, base, Some(&approve)),
                }
                .map_err(reason)?;
                crate::out::line(&platform::escape_controls(&url));
            }
        }
        if r.status() != Status::VerifiedFixed {
            return Err(format!("{:?}: see fix proposal", r.status()));
        }
        Ok(())
    }
}

struct Adapter<'a, F> {
    req: &'a Request<'a>,
    finding: &'a Finding,
    snapshot: &'a Snapshot,
    dispatch: Option<F>,
    generator: Option<&'a mut Generate>,
}

impl<F: Fn(&str, Option<&str>) -> Result<()>> FixProvider for Adapter<'_, F> {
    fn fix(&mut self, brief: &FixBrief, workspace: &Path) -> Result<()> {
        let scope = Scope::whole(workspace)?;
        let files = sources(self.finding, &scope)?;
        check_secrets(workspace, &files, &self.snapshot.secret_paths)?;
        let mut data = source_data(self.finding, &files);
        if let Some(output) = &brief.previous_output {
            data["previous_output"] = json!(output);
        }
        let dispatch = self.dispatch.take().ok_or("dispatch already used")?;
        let build = |n| prompt(n, &data, Some(&self.finding.attack_class), &files);
        let raw = match &mut self.generator {
            Some(generate) => {
                let text = build(self.req.tokens)?;
                dispatch(self.req.id, self.req.model)?;
                generate(&text)
            }
            None => self.req.generate(build, dispatch),
        }
        .inspect_err(|e| {
            *self.req.state.error.borrow_mut() = Some(platform::escape_controls(&redact(e)))
        })?;
        let value = parse(&raw, &files)?;
        let mut seen = BTreeSet::new();
        for file in &files {
            if !seen.insert(&file.path) {
                continue;
            }
            let mut edits = Vec::new();
            for edit in value["edits"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|e| e["path"] == file.path)
            {
                let old = edit["old_text"].as_str().unwrap();
                let start = file.text.find(old).unwrap();
                edits.push((start, start + old.len(), edit["new_text"].as_str().unwrap()));
            }
            if edits.is_empty() {
                continue;
            }
            edits.sort_unstable();
            let mut text = file.text.clone();
            for (start, end, new) in edits.into_iter().rev() {
                text.replace_range(start..end, new);
            }
            std::fs::write(workspace.join(&file.path), text).map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use remediation::{Check, Outcome};
    use std::{cell::Cell, fs, rc::Rc};

    const SOURCE: &str = "app/api/a/route.ts";
    const FP: &str = "omgs-d7c7756a1f68ec92";

    struct Gate(usize);
    impl Verifier for Gate {
        fn check(
            &mut self,
            _: &Path,
            workspace: &Path,
            check: Check<'_>,
            baseline: bool,
        ) -> Outcome {
            let bytes = fs::read_to_string(workspace.join(SOURCE)).unwrap();
            if baseline {
                assert_eq!(bytes, "before\nreturn value;\nafter\n");
            } else {
                assert!(bytes.contains("checked"));
            }
            if matches!(check, Check::Build(..)) && self.0 > 0 {
                self.0 -= 1;
                return Outcome::Fail("unexpected value".into());
            }
            Outcome::Pass
        }
    }
    struct Remote(Rc<Cell<bool>>);
    impl Publisher for Remote {
        fn gh(&mut self, _: &Path, args: &[&str]) -> Result<String> {
            Ok(match args[0] {
                "api" => "0",
                "repo" => "PRIVATE",
                "pr" => {
                    assert!(self.0.get());
                    "draft"
                }
                _ => unreachable!(),
            }
            .into())
        }
        fn push(&mut self, _: &Path, _: &[&str]) -> Result<()> {
            self.0.set(true);
            Ok(())
        }
    }

    fn git(target: &Path, args: &[&str]) -> Vec<u8> {
        let out = crate::clone::git(&platform::which("git").unwrap(), &[], None)
            .current_dir(target)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        out.stdout
    }

    fn exercise(case: &'static str) {
        let scratch = crate::scratch::Scratch::create("fix").unwrap();
        let root = scratch.path();
        let run = root.join("run");
        let target = root.join("target");
        let export = root.join("export");
        platform::create_private_tree(&run.join("proofs/1")).unwrap();
        let fixture = Path::new("benchmark/fixtures/score/run-1/positive");
        for name in [
            "proofs/1.json",
            "proofs/1/command.txt",
            "proofs/1/mxc-config.json",
            "proofs/1/test-draft",
            "run-metadata.json",
        ] {
            runmeta::write_atomic_bytes(&run.join(name), &fs::read(fixture.join(name)).unwrap())
                .unwrap();
        }
        let finding =
            crate::shape::findings(&fs::read_to_string(fixture.join("findings.json")).unwrap())
                .unwrap()
                .findings
                .remove(0);
        runmeta::write_atomic(
            &run.join("findings.json"),
            &json!({"findings":[finding]}).to_string(),
        )
        .unwrap();
        fs::create_dir_all(target.join("app/api/a")).unwrap();
        let file = target.join(SOURCE);
        fs::write(&file, "before\nreturn value;\nafter\n").unwrap();
        git(&target, &["init", "--template="]);
        git(&target, &["config", "--local", "core.autocrlf", "false"]);
        git(&target, &["config", "user.name", "Test"]);
        git(&target, &["config", "user.email", "test@example.invalid"]);
        git(&target, &["add", "."]);
        git(&target, &["commit", "-m", "fixture"]);
        if case == "dirty" {
            fs::write(&file, "DIRTY LIVE CONTENT").unwrap();
        }
        let state = || {
            (
                fs::read(&file).unwrap(),
                fs::read(target.join(".git/index")).unwrap(),
                git(&target, &["rev-parse", "HEAD"]),
                git(&target, &["branch", "--list"]),
                git(&target, &["worktree", "list", "--porcelain"]),
            )
        };
        let before = state();
        runmeta::update(&run, |m| {
            if case == "blocked" {
                m.insert("blockers".into(), json!(["pending"]));
            }
            if case == "exhausted" {
                m.insert("budget_agent_calls".into(), json!(0));
            }
            Ok(())
        })
        .unwrap();
        let calls = Rc::new(Cell::new(0));
        let count = calls.clone();
        let pushed = Rc::new(Cell::new(false));
        let sent = pushed.clone();
        let inputs = run.join("findings.json");
        let record = run.join(format!("fix-proposal-{FP}.json"));
        let published = record.clone();
        let confirm_inputs = inputs.clone();
        let services = Services {
            generator: Some(Box::new(move |text| {
                let retry = count.get() > 0;
                count.set(count.get() + 1);
                assert!(!text.contains("DIRTY LIVE CONTENT"));
                assert_eq!(text.contains("unexpected value"), retry);
                if retry && case == "corrective" {
                    return Err("corrective dispatch failed".into());
                }
                let (old, new) = if retry {
                    ("checked", "checked_again")
                } else {
                    ("value", "checked")
                };
                assert!(text.contains(&format!("return {old};")));
                if case == "changed" {
                    runmeta::write_atomic(&inputs, "{}").unwrap();
                }
                Ok(json!({"summary":"guard","test_idea":"check","edits":[{"path":SOURCE,"old_text":old,"new_text":new}]}).to_string())
            })),
            verifier: Box::new(Gate(match case {
                "retry" => 1,
                "failed" | "corrective" => 2,
                _ => 0,
            })),
            confirm: Box::new(move |text| {
                assert!(published.exists() && !sent.get());
                if case.starts_with("draft") {
                    let header = text.lines().take(3).collect::<Vec<_>>().join("\n");
                    assert!(header.starts_with("Draft for owner/repo (PRIVATE)\nBranch omgs/fix-"));
                    assert!(header.ends_with(" into main\nfix: enforce expected behavior"));
                    assert!(text.strip_prefix(&header).unwrap().ends_with(&header));
                } else {
                    let (summary, _) = text.split_once("\n+return checked;").unwrap();
                    let header = summary.lines().take(3).collect::<Vec<_>>().join("\n");
                    assert!(
                        header.starts_with("Apply to ")
                            && header.contains("\nFiles ")
                            && header.contains("\nSHA-256 ")
                    );
                    assert!(text.ends_with(&header));
                }
                if case.ends_with("stale") {
                    runmeta::write_atomic(&confirm_inputs, "{}").unwrap();
                }
                !case.ends_with("decline")
            }),
            publisher: Some(Box::new(Remote(pushed.clone()))),
        };
        let mut args = vec![
            ("--run", run.to_str()),
            ("--target", target.to_str()),
            ("--provider", Some("local")),
            ("--fix", Some(FP)),
            ("--check-cmd", Some("project test")),
        ];
        match case {
            "apply" | "decline" | "stale" => args.push(("--apply", None)),
            "draft" | "draft_decline" | "draft_stale" => {
                args.extend([("--draft-pr", Some("owner/repo")), ("--base", Some("main"))])
            }
            "changed" | "failed" | "corrective" | "export" => {
                args.push(("--export", export.to_str()))
            }
            _ => (),
        }
        let result = run_with(&args, services);
        if case == "corrective" {
            assert!(result
                .as_ref()
                .unwrap_err()
                .contains("corrective dispatch failed"));
        }
        assert_eq!(
            result.is_ok(),
            matches!(case, "dirty" | "retry" | "export" | "apply" | "draft"),
            "{case}: {result:?}"
        );
        if case.ends_with("stale") {
            assert!(result
                .as_ref()
                .unwrap_err()
                .contains("findings.json or sensors.json changed"));
        }
        assert_eq!(pushed.get(), case == "draft");
        let expected = match case {
            "blocked" | "exhausted" => 0,
            "retry" | "failed" | "corrective" => 2,
            _ => 1,
        };
        assert_eq!(calls.get(), expected, "{case}: {result:?}");
        assert_eq!(
            runmeta::read(&run)
                .unwrap()
                .get("agent_calls_used")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            expected
        );
        if case == "apply" {
            assert_eq!(
                fs::read_to_string(file).unwrap(),
                "before\nreturn checked;\nafter\n"
            );
        } else if case != "draft" {
            assert_eq!(state(), before);
        }
        assert_eq!(
            export.join("fix.patch").exists(),
            matches!(case, "export" | "failed" | "corrective")
        );
        if matches!(case, "blocked" | "changed") {
            assert!(!record.exists());
            return;
        }
        let data = crate::shape::strict_json(&fs::read_to_string(record).unwrap()).unwrap();
        let proposal = &data["proposal"];
        assert_eq!(
            proposal["status"],
            if matches!(case, "failed" | "corrective" | "exhausted") {
                "NeedsManualReview"
            } else {
                "VerifiedFixed"
            }
        );
        assert_eq!(
            proposal["patch_sha256"],
            crate::sha256::digest(proposal["patch"].as_str().unwrap().as_bytes())
        );
    }

    #[test]
    fn verification_and_budget() {
        for case in [
            "dirty",
            "retry",
            "failed",
            "corrective",
            "blocked",
            "exhausted",
        ] {
            exercise(case)
        }
    }
    #[test]
    fn publication_and_confirmation() {
        for case in [
            "changed",
            "export",
            "decline",
            "stale",
            "apply",
            "draft_decline",
            "draft_stale",
            "draft",
        ] {
            exercise(case)
        }
    }
}
