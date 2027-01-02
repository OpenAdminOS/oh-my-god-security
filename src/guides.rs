//! Markdown excerpts retain source bytes and their heading ancestry.
#[derive(Debug)]
struct TooSmall;
struct Slice<'a> {
    header: String,
    body: &'a str,
}
fn slices<'a>(text: &'a str, tokens: usize) -> Result<Vec<Slice<'a>>, TooSmall> {
    let mut result = vec![];
    let mut headings = [""; 6];
    let mut fence = None;
    let mut start = 0;
    let mut pos = 0;
    let mut emit = |mut body: &'a str, heads: &[&str]| -> Result<(), TooSmall> {
        if body.is_empty() {
            return Ok(());
        }
        let header = format!(
            "[{}]\n",
            heads
                .iter()
                .filter(|h| !h.is_empty())
                .copied()
                .collect::<Vec<_>>()
                .join(" / ")
        );
        let max = tokens
            .saturating_mul(3)
            .checked_sub(header.len())
            .ok_or(TooSmall)?;
        while !body.is_empty() {
            let n = if body.len() <= max {
                body.len()
            } else {
                let mut cut = max;
                while !body.is_char_boundary(cut) {
                    cut -= 1
                }
                if cut == 0 {
                    return Err(TooSmall);
                }
                let s = &body[..cut];
                let para = [("\n\n", 2), ("\r\n\r\n", 4)]
                    .iter()
                    .filter_map(|(sep, n)| s.rfind(sep).map(|p| p + n))
                    .max();
                para.or_else(|| s.rfind('\n').map(|p| p + 1)).unwrap_or(cut)
            };
            result.push(Slice {
                header: header.clone(),
                body: &body[..n],
            });
            body = &body[n..];
        }
        Ok(())
    };
    for raw in text.split_inclusive('\n') {
        let line = raw.trim_start_matches(' ');
        let indented = raw.len() - line.len() > 3;
        let marker = line.as_bytes().first().copied().unwrap_or_default();
        let width = line.bytes().take_while(|b| *b == marker).count();
        let next = pos + raw.len();
        if !indented {
            if let Some((ch, min)) = fence {
                if marker == ch && width >= min && line[width..].trim().is_empty() {
                    emit(&text[start..next], &headings)?;
                    start = next;
                    fence = None;
                }
            } else if matches!(marker, b'`' | b'~') && width >= 3 {
                emit(&text[start..pos], &headings)?;
                start = pos;
                fence = Some((marker, width));
            } else if marker == b'#'
                && width <= 6
                && (line.len() == width || line[width..].starts_with(char::is_whitespace))
            {
                emit(&text[start..pos], &headings)?;
                start = pos;
                headings[width - 1] = line[width..].trim();
                headings[width..].fill("");
            }
        }
        pos = next;
    }
    emit(&text[start..], &headings)?;
    Ok(result)
}

pub(crate) fn guidance<'a>(
    class: &str,
    tokens: usize,
    sources: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> String {
    let alias = crate::classes::replacement(class);
    let class = alias.as_deref().unwrap_or(class);
    let iac = crate::stack_attack_classes("iac").contains(&class);
    let ps = crate::stack_attack_classes("powershell").contains(&class);
    let (mut azure, mut powershell) = (false, false);
    for (path, text) in sources {
        azure = azure || iac && crate::azure::source(path, text);
        if ps {
            let path = path.to_ascii_lowercase();
            powershell |= [".ps1", ".psm1", ".psd1"]
                .iter()
                .any(|ext| path.ends_with(ext));
        }
    }
    let pack = match class {
        "credential_handling" | "download_and_execute" | "download_integrity" => "powershell",
        "missing_authz" => "nextjs-authz",
        "client_only_auth" => "client-only-auth",
        "tenant_isolation" | "idor_tenant_isolation" => "data-isolation-and-rls",
        "webhook_signature" | "webhook_replay" | "integration_url" => "webhooks-and-integrations",
        "identity_binding" => "identity-binding",
        "feed_to_policy_write" => "feed-to-policy",
        "generated_script_injection" | "shell_injection" | "command_injection" => {
            "generated-script-safety"
        }
        "privileged_local_ops" | "ipc_authorization" | "deletion_path_safety" => {
            "privileged-local-ops"
        }
        "deserialization" if powershell => "powershell",
        _ if azure && class == "secret_disclosure" => "azure",
        _ => "fail-closed-semantics",
    };
    let mut out = String::new();
    let specialist = format!("packs/{pack}.md");
    let mut sections = vec![
        ("agents/green-fixer.md", "Never do"),
        (specialist.as_str(), "Intent questions"),
        (specialist.as_str(), "Reject these false positives"),
        (specialist.as_str(), "False leads a verifier should kill"),
    ];
    if powershell && pack != "powershell" {
        sections.push(("packs/powershell.md", "False leads a verifier should kill"));
    }
    if azure && pack != "azure" {
        sections.push(("packs/azure.md", "Intent questions"));
        sections.push(("packs/azure.md", "False leads a verifier should kill"));
    }
    for (file, section) in sections {
        let Some((_, bytes)) = crate::setup::BUNDLED.iter().find(|(path, _)| *path == file) else {
            continue;
        };
        let text = String::from_utf8_lossy(bytes);
        let Ok(parts) = slices(&text, tokens.min(512)) else {
            continue;
        };
        for part in parts {
            if part.header.ends_with(&format!(" / {section}]\n"))
                && out.len() + part.header.len() + part.body.len() <= tokens * 3
            {
                out.push_str(&part.header);
                out.push_str(part.body);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn admin_guidance_follows_the_source() {
        for (path, excerpt, class, expected) in [
            ("main.bicep", "", "identity_binding", "iac.allowed-callers"),
            (
                "main.tf",
                "azuread_app_role_assignment",
                "secret_disclosure",
                "iac.secret-handling",
            ),
            (
                "main.tf",
                "aws_instance",
                "identity_binding",
                "identity.resource-binding",
            ),
            (
                "cleanup.ps1",
                "",
                "deletion_path_safety",
                "PowerShell / False leads",
            ),
        ] {
            assert!(guidance(class, 2048, [(path, excerpt)]).contains(expected));
        }
    }
    #[test]
    fn specialist_guidance_survives_stack_hints() {
        for (class, title) in [
            ("feed_to_policy_write", "Feed and import to policy writes"),
            ("deletion_path_safety", "Privileged local operations"),
            ("privileged_local_ops", "Privileged local operations"),
            ("generated_script_injection", "Generated script safety"),
        ] {
            let guide = guidance(class, 2048, [("run.ps1", "")]);
            assert!(
                guide.contains(title) && guide.contains("PowerShell / False leads"),
                "{guide}"
            );
        }
        let guide = guidance("fail_closed_semantics", 2048, [("main.bicep", "")]);
        assert!(
            guide.contains("policy.failure-behavior")
                && guide.contains("Azure infrastructure / False leads")
        );
    }
    #[test]
    fn lossless() {
        for input in [
            "",
            "no heading",
            "# A\r\n## B\r\n~~~rust\r\n# C\r\n~~~\r\n",
            "\u{60}\u{60}\u{60}\n## Ignore\n",
            &"🙃".repeat(900),
        ] {
            let v = slices(input, 15).unwrap();
            assert!(v
                .iter()
                .all(|p| p.header.len() + p.body.len() <= 45 && !p.header.contains("Ignore")));
            assert_eq!(v.iter().map(|p| p.body).collect::<String>(), input);
        }
        let v = slices("# A\n## B\nparagraph\n~~~\n# C\n~~~\ntail", 9).unwrap();
        assert!(v
            .iter()
            .any(|s| s.header == "[A / B]\n" && s.body == "~~~\n# C\n~~~\n"));
        assert!(slices("🙃", 2).is_err());
        assert!(guidance("missing_authz", 1500, []).contains("web.admin-only-action"));
        let ps = guidance("download_integrity", 2048, []);
        assert!(ps.contains("PowerShell / False leads") && !ps.contains("What to hunt"));
        assert!(ps.find("Intent questions").unwrap() < ps.find("False leads").unwrap());
    }
}
