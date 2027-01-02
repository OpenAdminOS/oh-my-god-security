# PowerShell

## What to hunt

Map the operator, execution account, input writers and actual consumer of each result. Follow
module exports, dot-sourced helpers, parameter binding and deployment wrappers. Check who can
change the value between validation and use.

## Source patterns that matter

- **Deletion.** Can a missing registry value or file line turn recursive `Remove-Item` into
  deletion of the parent? Capture the computed path, provider, hive and 32/64-bit registry view
  at the stub. Try null, blank, wildcard, traversal, rooted and wrong-view inputs against one
  approved ID. Require evidence of a forbidden target. Check strict ID format, authorization
  for that ID, a fixed protected parent, matching hive/view and literal child selection.
  An empty interpolated leaf leaves the parent. For registry keys, recursive `-Path` with
  trailing `\*` removes the children and leaves the key. `-LiteralPath` expands no wildcards
  but can still target the parent. Capture the actual bound switch and argument after
  `Join-Path` too. A stub can confirm a forbidden parent or wildcard request, never deletion.
  Keep whitespace, `..` and provider-dependent resolution at `needs_validation` unless the
  actual target is established. Never run `Join-Path -Resolve` against a real provider.
  See [privileged local operations](privileged-local-ops.md).
- **SYSTEM inputs.** Can a user replace a manifest, module, temporary file or parent before
  elevated use? Establish the real writer and run account. Swap two synthetic versions between
  check and use and capture the resulting privileged request. Reject if protected staging or
  verification of the bytes actually consumed prevents substitution. Unknown ACLs stay open.
- **Evaluation.** Does input reach `Invoke-Expression`, an invoked `[scriptblock]::Create` or
  generated source as syntax? Use a harmless output marker and require a second, unintended
  output from the real parser in isolation. Fixed commands with bound data and ordinary string
  interpolation do not establish execution. For joined process arguments or Graph URI and
  OData filters, capture the extra argument or changed selection with a local dummy consumer.
  See [generated script safety](generated-script-safety.md).
- **Policy writes.** Can a stale feed lower a minimum or lose an unsupported restriction?
  Stub the write and show a weaker or wider policy from a synthetic import. Exclude monotonic
  guards and approved rollbacks. See [feed to policy](feed-to-policy.md).
- **Application permissions.** Can a script grant authority beyond its Graph calls? Compare
  synthetic app roles with all required operations. Show an unauthorized grant in the actual
  output. Exclude justified shared roles and unassigned requests. See [Azure](azure.md).
- **Deserialization.** Can an untrusted `Import-Clixml`, CSV or JSON record choose a privileged
  operation? Change one field in a synthetic batch and show the unauthorized request at the
  stub. Check per-record schema and authorization. Import alone proves no code execution.
- **Download and execute.** Can a substituted payload reach launch? Stub retrieval and launch,
  flip one byte and capture which bytes would run. Check whether a trusted digest or expected
  signer and version cover the final bytes. A checksum supplied with the same untrusted feed
  adds no independent trust. Execution policy flags alone prove no substitution.
- **Secrets.** Can an unintended reader see plaintext in a transcript, log, command line or
  exported file? Pass a dummy marker and capture each destination in memory, including errors.
  Include plaintext from `SecureString` conversions and tokens persisted on disk.
  Establish reader access and marker visibility. Exclude redacted output and protected exports
  restricted to intended readers. Never start a real transcript or inspect real processes.
- **TLS.** Does `-SkipCertificateCheck` or an always-true callback affect a protected request?
  `Invoke-WebRequest` gained this switch in PowerShell 6. Windows PowerShell 5.1 lacks it.
  Feed synthetic wrong-name and untrusted-chain results to the real callback or record request
  options at a stub. Show acceptance on the sensitive path. Exclude test-only clients and
  effective independent validation. A captured flag cannot prove transport behavior.
- **Failure reporting.** Can `-ErrorAction SilentlyContinue`, an empty `catch` or ignored native
  status yield exit code 0 after a required check fails? Inject missing, nonterminating and
  throwing reads separately. Capture the detection or remediation result and show that its
  caller treats it as compliance or success. Exclude optional cleanup and explicit failure
  handling by the caller. Establish the caller's exit and output contract first.

## Proof shape

Use the PowerShell recipe inside `omgs prove` with synthetic files only. For each check keep the
real decision and an authorized control. Replace all external effects before loading any code.
For deletion use an in-memory lookup and a recording cmdlet stub only. Never resolve, enumerate,
write or delete a real key or folder. Stop if aliases, qualified calls, startup code or native
tools could escape the stubs. Never contact services or execute downloaded bytes.

For confirmed, require a reachable lower-trust input, the stated unauthorized result and
decisive tier 1 or 2 evidence. A stub proves only the request it receives. Missing runtime,
provider semantics or caller facts leave the trace at tier 0. Record `needs_validation` with
the exact gap and no severity. Check a sanitized offline deployment or permissions record.

## False leads a verifier should kill

- Fixed commands, operator-authored expressions and serializer-built bodies with no new syntax.
- Validated literal children under a protected root with consistent view and authorized ownership.
- Reviewed permissions required by all consumers, or a caller that rejects unknown results.

## Intent questions

Hunters copy the question into `intent_question`. Only verifiers set `intent_id`.

- `local.privileged-delete-scope`: Which directories may this tool delete from, and may the user control any parent of those paths?
- `script.credential-visibility`: Which principals may see deployment credentials in process arguments, traces or logs?
- `script.manifest-supplier`: Who is allowed to supply the manifest, project, or configuration file whose values reach a generated script?
- `policy.failure-behavior`: Must an unavailable or unsupported security decision stop the protected operation?
- `feed.lower-security-minimum`: May an external feed lower a security minimum (for example an OS version floor) automatically, or only raise it?
- `feed.unsupported-filter`: When an imported rule uses a filter the tool does not support, should the rule be dropped (fail closed) or applied without the filter?
