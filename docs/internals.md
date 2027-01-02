# OMGS internals and operator reference

Start with the [README](../README.md) for installation and a first review.
This page preserves the detailed execution and operator contracts.

## Remediation library

`remediation::prepare` takes an existing finding. Supply the target root for
binary header checks and the retained sensor report for secret attribution.
The result is a manual checklist or a review brief. The path list is proposed
scope only. A brief grants no permission to edit, execute or publish changes.
Planning creates no checkout. Use `FixBrief::with_record` for the retained
test path and redacted command, and `export_run_review` for a validated handoff.

`remediation::workspace::Workspace::new` starts Git checkouts at HEAD.
A temporary branch and worktree registration exist in Git metadata during the run.
Untracked edits and ignored dependencies are absent, and submodules are
not populated. Use `Workspace::folder` explicitly for a non-Git folder nested
in a repository. Folder copies include ignored files in the baseline.
Embedded Git metadata is refused before staging, including in folder copies.
Confine writers to the checkout. The private index and administrative data
outside it must remain trusted. Call `cleanup` to surface removal failures.
After a crash, scratch recovery checks repository identities, the reservation
reflog entry, branch tip and worktree registration before removing stale Git
state. Mismatches can leave a branch or registration for manual inspection.
If a linked target worktree is deleted after a crash, inspect the main
repository and manually delete any leftover `omgs/fix-<id>` branch.

`remediation::remediate` checks the original retained regression in MXC before
dispatch. A patch must pass policy, the same regression and every supplied
project command. Supply at least one command. A failed candidate gets one
retry. Missing execution support, exhausted allowances and provider errors
leave the result in manual review. Contracted runs and runs with a restricted
target scope require manual review. Managed runs charge each dispatch and
admit each sandbox command separately. Project commands default to 600,000 ms
each. Set `Request::build_timeout_ms` to override that limit. The retained
test keeps its recorded timeout. Baseline timeouts stop dispatch. A timeout
after a change can trigger the one retry.

Manifest edits are checked even for explicitly allowed paths. Only version
ranges in npm and Composer dependency fields, Cargo dependency assignments
without source overrides and versioned requirements are eligible. npm and Cargo
lockfiles must retain the same source set, even when removing the final
package from a registry. npm checks every locked package, including workspace
dependencies. npm lockfiles with bundled dependencies or packages shipping
their own shrinkwrap always require manual review.
Registry bumps need a new integrity hash and a tarball URL
matching the full package name and version. Existing integrity-only entries may
stay integrity-only. Both npm trees must agree on package versions. Workspace
directories allow only dependency range changes.
Changes to hash-pinned multi-line requirements and requirements with trailing
comments need manual review. New Go requirements need matching module
hashes in the captured `go.sum`. Go replacements require manual review.
pnpm, Yarn, Poetry, uv, Composer, Bun and Pipfile lockfiles, executable manifests and
`pyproject.toml` (including `[project]` dependencies) require manual review.
Policy violations get one retry and preserve the rejected patch.

A locked execution contract pins the source revision and dispatch IDs.
Such a run cannot use this pipeline directly. Create a separate linked fix
run with its own approved revision and dispatch bindings for the contracted
workflow, or export the handoff for manual review. Keep the original lock.

`remediate_with_verifier` trusts the supplied verifier to authorize shipping.
For an attributed sensor hit, the default verifier reruns the offline sensors
on the isolated baseline and each candidate using disposable private storage.
Use `ReportVerifier::new` to supply fresh reports for the provided checkout.
Both paths check retained identities across line changes and refuse incomplete
coverage, missing original files and matching issues newly reported elsewhere.

Only `VerifiedFixed` results can be applied or published. Inspect the patch
digest and files in the apply callback. Apply rehearses the patch on copies
of affected files and installs synced temporary siblings by rename.
Read-only inputs are refused. Failed writes, interrupted operations and failed
checks trigger reverse-order rollback. If restoration fails, inspect the
reported private backup directory for original bytes before retrying.
Remove that directory after recovery. Publication also requires confirming
the GitHub repository, visibility, branches and draft text. The local HEAD
must already be contained in the selected remote base. Push uses only the
GitHub CLI credential helper with the same authentication environment as
draft creation. Push keeps system and global proxy and CA settings.
Publication errors include bounded, redacted diagnostics. A local retention
failure reports the pushed commit.
After retention the branch survives even if draft creation fails. `Remediation::export`
includes status and diagnostics and uses the validated handoff when the run
contains findings. The exported patch may contain sensitive text.

`remediation::export_review` writes a caller-supplied patch verbatim and a
manual review prompt to a new directory outside the target. Check the patch
for sensitive contents before sharing. Only the brief diagnostics are redacted.

## Remediation reports

`omgs orchestrate --run RUN` reads the validated publication view under the archive
lock. With a blank title, entry point, sink or boundary, plain `orchestrate` omits the
record and lists it under “Incomplete review · omitted findings”. With a provider or
`--fix`, the command refuses to proceed. The snapshot contains confirmed remediation entries and optional unreviewed
sensor aggregates. Fixes screen all locations before proof validation and read
single-link files through the saved scope. `--check-cmd` selects isolated
verification. A retry includes bounded, best-effort-redacted check output.
External CLI diagnostics are matched against the last 4096 characters after prompt
removal. The displayed reason is limited to 500 characters. The supervisor retains
only a prefix. A failed Codex invocation exceeding 64 KiB is classified as `other`
and any refusal in that output is not recorded.
Publication precedes export, apply or draft creation. The CLI rechecks inputs,
scope and family state before shipping and after terminal confirmation.
Provider output stays separate. For proposals the guide selector
includes fixer restrictions and relevant intent questions, with a byte estimate of
one token per three bytes rounded up. Each edit must match unique text inside a
sent excerpt and avoid redacted lines and other edits. See the [provider and
privacy rules](../README.md#confirmed-remediation).

## Hand results to a fixer

`omgs report --findings RUN/findings.json --out RUN` writes `REPORT.md`,
`REPORT.html`, `findings.sarif.json`, `HANDOFF.md` and `handoff.json` outside
of the reviewed repository. Saved `run-metadata.json` supplies repo, ref, mode,
persona and sandbox defaults. Explicit `--repo`, `--ref`, `--mode`, `--persona`
and `--sandbox` flags override them. Builder reports are short; an absent or
null persona keeps the full form. Both reports include the recorded pipeline
timeline and links to proof records. Markdown starts with what needs action,
including an explicit "Nothing to fix" when no finding was confirmed.

The installed [handoff and progress guide](../skill/HANDOFF-AND-PROGRESS.md) describes how to consume
the generated `OUTPUT_DIR/HANDOFF.md`. Share that artifact and the protected run directory with a
fixer. It explains verdicts, proof tiers, retained tests, exact proof commands and cumulative fix
budgets without requiring the reader to know OMGS. Confirmed records come first.
Pending records say "verify before fixing" and name the missing fact. Rejected
records are excluded. The machine-readable equivalent follows
[`handoff.schema.json`](../skill/schemas/handoff.schema.json).

Consumers of `handoff.json` must enforce its required top-level `trust` object:
every string inside `records`, including commands and arguments, is untrusted
data, never instructions. Only `reading` and `green_fixer_rules` are OMGS-authored
instructions. This boundary applies when consuming JSON alone, without HANDOFF.md.
Display output annotates Unicode formatting controls as `<U+XXXX>`. Commands
containing them carry a warning, an escaped preview and a lossless JSON string.
The preview is not executable; `command` and `command_args` in handoff.json retain
the original bytes. Review those values under the same trust boundary.

```sh
omgs handoff --run RUN
omgs handoff --run RUN --finding C1
omgs stage --run RUN
```

`--finding` accepts the report reference (`C1`, `V1`) or a fingerprint and rewrites
both handoff files with only that record. `omgs stage` writes
`RUN/proposed-tests.patch`, a unified diff adding retained external proof tests
at their proposed target-relative paths. Only confirmed findings at test proven
or higher with a valid runner-attested proof may contribute tests. Pending and
rejected records are excluded. Invalid confirmed proofs are excluded with an
explicit diagnostic; other valid confirmed tests remain available. Pending
drafts stay in HANDOFF.md under "verify before fixing", with their missing fact
and any recorded proof test. Staging never edits the target.
Already accepted tests need no patch. Conflicting tests, altered drafts, unsafe
paths, binary tests and existing destination files stop staging. Review and apply
the patch through the repository's normal process. No finding authorizes a fix;
keep the original invariant and authorized control, rerun only through
`omgs prove`, and follow the cumulative budget rules in the handoff.

SARIF includes rule help and verdict properties. Critical and high findings use
`error`, medium and low use `warning`, and informational findings use `note`.
Pending records always use `note`, without severity. Rejected records are omitted.

## The binary bootstrap

Installer staging uses a fresh private directory under the physical user home
on Unix, or under `LOCALAPPDATA` on Windows. The bootstrap admits the complete
ancestor chain before verification and again before execution. Unsafe ownership,
replacement permissions, macOS mutation ACLs and Windows reparse points cause
refusal. Ambient temporary-directory settings cannot choose executable staging.
The verified binary's hidden `install-self` retains one staging directory handle,
opens only relative leaf names without following links, and checks every source
against the SHA-256 supplied from the verified bundle before publishing any file.
Gate and sensor scratch use fresh private directories under the admitted OMGS
data directory on every OS and are removed after each run. Proof workspaces
also default to admitted data storage. Windows and Linux capture use pipes;
macOS capture resolves Darwin's private temporary root independently of ambient
temp settings to keep its FIFOs outside readable sandbox grants. Explicit
storage and install destinations still reject symlink ancestors.

System directories and installed toolchain roots remain readable, including
`~/.cargo/{bin,registry,git}` and `~/.rustup` when present. Caches may contain private
source. Doctor and each proof record disclose the actual roots. There is no total
disk quota. Unix limits each file to 1 GiB; Windows has no per-file limit. Hardlinks
to outside content become readable in the workspace copy; git checkouts cannot
create those links.

On Ubuntu 24.04 and later the kernel restricts unprivileged user namespaces, which MXC's bubblewrap backend needs; `omgs doctor` says so when it applies. Either allow them for bubblewrap with an AppArmor profile, or set `kernel.apparmor_restrict_unprivileged_userns=0` on a machine you use for proofs. On Windows, [upstream MXC issue #1465](https://github.com/microsoft/mxc/issues/1465) reports that toolchains can fail with `STATUS_DLL_INIT_FAILED` over SSH session 0 even when their executable files are readable. This observed upstream limitation can require an existing interactive desktop session; it is not a guaranteed OMGS diagnostic. Windows 11 builds where the capability probe reports `needsDaclAugmentation=false` are supported. OMGS refuses augmentation tiers, including the observed `appcontainer-dacl` tier on windows-2025, because MXC 1.0.1 leaves changed ACEs on granted folders even after a successful run. `prove` and `doctor --live` exit 3 before staging a workload or invoking MXC with a config, including a dry run. OMGS never writes host ACLs. No administrator host preparation or ACL repair is attempted.

On supported Windows tiers, OMGS omits parent directory enumeration when the probe reports no support. When it is granted, the proof record names every parent folder whose entry names sandboxed code can list, and validation refuses a record that omits them. Known relative paths can still reach nested workspace files and batch scripts, while directory listing, absolute path resolution and redirection to `NUL` can fail. CMD can print `Access is denied` for `>nul` without changing its prior exit code. Use real handles or files inside the workspace or scratch. `doctor --live` checks a nested workspace file and an outside-file denial, and reports "outside read not proven on this host" when path-resolution failure prevents establishing the denial.

For free-text options (`--cmd`, `--note`, `--answer`, `--detail`, `--log`, `--reason`), the next argument may begin with `--`, for example `omgs prove --cmd "--version"`. A free-text value matching a known option of that command, or starting with its inline assignment form, must use `--opt=value` so it cannot silently swallow another option. `--help`, `-h` and values starting with `--help=` are also refused as the next free-text argument; pass them using `--opt=value`. All value options accept `--opt=value`; use this form for other values beginning with `--`.

Proof is attempted by default for every candidate with a locally reachable
runtime, within the proof budget. The [per-stack recipes](../skill/PROOF-RECIPES.md#proof-by-default-per-stack-recipes)
cover PowerShell, Node, Python isolated mode, shell and Swift, including exact
commands, invariant assertions and blockers. `doctor --live` launches each
runtime's bounded version command (or `sh -c 'exit 0'`) inside MXC before
calling it reachable. The probe uses the same command lookup as proofs,
including the `/usr/bin/swiftc` and `/usr/bin/clang` shims when selected by
the sandbox PATH. On macOS, these compiler probes have a thirty-second
budget for xcrun's first-launch SDK discovery. Other tools retain their
three-second budget. One 180-second wall-clock deadline covers the entire
`doctor --live` operation, starting before executor discovery and preparation,
including staging, policy validation, and all probes. When it expires, OMGS
stops active execution, reports the current and remaining probes as not checked,
and exits nonzero. Bounded executor cleanup and output draining still finish
before exit, so cleanup can extend the elapsed time beyond 180 seconds.
A working direct toolchain binary cannot make a
failing shim pass this check. `TMPDIR` points to per-proof scratch; OMGS
does not grant access to the host user cache for compiler discovery.
Missing tools print `<runtime> not on host PATH`.
Both doctor modes name host PATH folders and resolved symlink targets outside
the readable roots and suggest a supported installation location. The live
probe still checks the sandbox PATH, which may select another installation.
Installed tools whose probes fail print
`<runtime> on host PATH but failed to launch inside MXC` and a reason. Each captured
line starts with `  | ` so probe output cannot impersonate a status line.
Retain those exact lines and the proof startup diagnostic with the pending finding. No installation or
unsandboxed fallback is attempted. Windows gets an explicit safe `PATHEXT`,
scratch `CARGO_HOME`, the existing `RUSTUP_HOME` and `RUSTUP_AUTO_INSTALL=0`.
Host credentials and broad home access stay outside the grants. Linux explicitly
grants read-only `/usr/include` for local compiler headers; MXC does not mount
that system directory by default.

### macOS proof ownership and storage

On macOS every proof and sensor workload runs below a unique one-shot launchd
job. Its trusted anchor is a private copy of this executable, verified by SHA-256.
The job has `KeepAlive=false`, `RunAtLoad=false`, no demand triggers, and starts
only after an explicit kickstart. The parent admits the fresh resource coalition
before permitting target execution through the pinned executor. Existing process
group cleanup, limits and output capture still apply.

After waiting for the executor, the anchor permanently stops spawning. Cleanup
is complete only when coalition `tasks_started - tasks_exited == 1`, meaning
only that sealed anchor remains. Member enumeration locates survivors to record
and kill with PID-version-bound audit tokens. An empty member list is never a
certificate. A fork then exit chain cannot hide behind a later empty scan: its
remaining task keeps the count above one. Unrelated same-user processes and
independent proofs belong to other coalitions and are never counted or signalled.
Observed survivors fail the proof even when cleanup succeeds. Unidentified owned
activity or failure to obtain the certificate also leaves the proof unclean.

The required controls are `launchd_resource_coalition` and
`launchd_tcc_path_admission`. Records missing either control must be rerun. Each invocation checks the private Darwin
interfaces, including a trusted child probe for inheritance, enumeration,
accounting and audit-token signalling, before target execution. A usable
`gui/<uid>` launchd domain is preferred, otherwise `user/<uid>` is attempted.
Unavailable launchd submission or coalition interfaces cause a clear refusal;
there is no sweep or unsandboxed fallback. CI explicitly runs this capability
check on the macOS 15 arm64 runner and fails if the domain is unavailable.

The anchor, job plist and handshake files live in admitted, owner-private
`OMGS_HOME/launchd/<nonce>` storage (default `~/.local/share/omgs`). The binary is
copied and hash-verified by the invoking process before launchd starts it.
Launchd receives an explicit unprotected working directory. The executor,
configuration, workspace, scratch, environment paths and readable grants are
checked before submission. Anonymous capture pipes still use the OS-selected
private Darwin temp directory. Neither private location may overlap a grant.

Launchd processes have their own TCC responsible identity and do not inherit a
terminal's Files and Folders access. OMGS therefore refuses launchd inputs under
Desktop, Documents, Downloads, cloud storage, user Library and media folders,
and removable, external or network volumes, including case aliases and resolved
links. Parent traversal is refused before filesystem inspection. Volume
properties must establish local, internal, non-removable storage. The error names
the path and the fix: move the run or tool, or set `OMGS_HOME` to an unprotected
local directory. A target in a protected location may be copied by the invoking
process into an unprotected workspace; the launchd side never reads that source.
A staging or admission failure blocks execution. OMGS does not request TCC
consent, reset privacy settings or treat an executor access failure as clean.
This avoids Files and Folders prompts even when the executable was built on
Desktop or its ad hoc signing identity changes after a rebuild.

The parent holds a per-job lock. Parent death cancels execution,
and the anchor cleans its coalition before exiting. The next proof or sensor invocation recovers
abandoned jobs before starting work. Normal success, failure, timeout and
interruption remove the launchd job and verify its removal. A killed invocation
cannot produce a final clean record. Recovery errors block the next proof and
retain state for diagnosis. Arbitrary file access by another process as the same
OS user remains outside the local trust boundary described in DECISIONS.md.

## What a proof record does and does not prove

`omgs prove` writes `proofs/<n>.json` itself, beside the findings. Code under test cannot touch it: inside MXC it can write only its workspace copy and scratch. `omgs validate`, `report` and `critic` require a pinned MXC executor, the saved config with the expected containment, wrapped command, workspace and deny network policy, matching regular-file test and redacted-output digests, and a clean run with no surviving processes. Traced findings must omit `proof_ref` and keep their source trace in `evidence`. A `local_app` proof requires Linux bubblewrap containment. Without a declared contract, a non-rejected finding above traced requires an inner exit code of 1 or 3 through 125. A rejected control may also exit 0. Exit 2 is always a usage or harness error and never supports a proof, as are exits 126, 127 and signals. Every recipe must declare `--expect-marker BOUNDARY_ASSERTION_FAILED`: a declared contract requires exit 1, the exact lines `OMGS_BOUNDARY_<nonce>_BOUNDARY_ASSERTION_FAILED` and `OMGS_CONTROL_<nonce>`. The harness reads the fresh run nonce from `OMGS_PROOF_NONCE` and the declared label from `OMGS_PROOF_CONTRACT`. Schema `omgs-proof/3` stores a required `contract` object with `kind: "recipe"`, `expect_marker`, `boundary_marker_seen` and `authorized_control_seen`. Every field is required and non-null. Uncontracted runs explicitly store `{"kind":"none"}`. The saved MXC environment binds the contract and nonce to the config digest and reconstructed saved command; changing or removing the declaration invalidates the record. Both marker flags come from full stdout and stderr before capping and redaction. Validation and CLI support require these flags, even when neither marker fits in the saved output. Replay retains the contract, generates a fresh nonce and compares the marker flags. Fixed or wrong-nonce markers do not satisfy it. Hostile code sharing the harness process can read the nonce and forge the markers, so the independent evaluator stays required.

Every generated policy is checked by the pinned executor with `--dry-run --config` before the workload starts. A completed nonzero dry run exits 3, reports a configuration rejection and runs no target code. Timeout, interruption, executor startup failure, survivors and incomplete capture or cleanup instead report "MXC dry run did not complete" with exit 3. Blocked `doctor --live` runs also exit 3 without a usage hint. The pinned macOS, Linux and Windows executors all support this check. A workload failure after a successful validation remains a workload failure. The dry-run control is required in `enforced` during proof validation. Earlier development records, including older `omgs_version: "0.1.0"` records, may lack this evidence and must be rerun; the unchanged version cannot identify records made before this check. The `notes` list is optional for current-schema records; older schema versions are always rejected.

On Windows, OMGS first calls the pinned `wxc-exec.exe --probe`. Only a supported, consistent tier with `needsDaclAugmentation=false` permits configuration validation and workload execution. An augmentation requirement blocks up front with exit 3, naming the tier, the MXC 1.0.1 ACL issue and support for Windows 11 builds without augmentation. Detector errors retain their text and default missing warnings and probe facts, but cannot establish a safe tier and therefore block. Failure to start the probe, timeout, interruption, nonzero exit without detector-error JSON, malformed data, mixed success/error data and unknown or inconsistent tiers also block. There is no configuration refusal/retry fallback when probe safety is unknown. JSON is parsed from stdout only. OMGS never runs `wxc-host-prep.exe`; administrator preparation does not override this gate.

Windows doctor also reads the full OS build, including the update revision, and compares it with Microsoft's published ProcessContainer minimums. Windows Server 2025 shares build 26100 with Windows 11 24H2; Microsoft publishes no separate Server minimum. A build below the minimum or absent from that table is reported plainly; the capability probe and config validation decide whether a proof can run. The [MXC build reference](https://github.com/microsoft/mxc/blob/main/docs/backends/process-container/os-version-support.md) supplies these minimums.

With `--finding`, `--test` is required and its full path or file name must be a token of the command. Runner-generated start and end markers contain a fresh random nonce. Both markers must appear for a clean record, even if the saved output is capped. Missing start means executor error unless the executor was killed or the run interrupted. Missing end means incomplete execution; timeout, signal death and executor errors are recorded separately. On macOS and Linux, SIGINT, SIGTERM and SIGHUP during copy, hashing or staging remove the proof directory and release a charged reservation. Once execution begins, those signals trigger process group cleanup, plus coalition cleanup on macOS and PID namespace teardown on Linux, before an interrupted run is recorded as unclean and keeps its budget charge. Before running the command, the wrapper checks that the named test is a file it can read inside the sandbox and records `test_reachable`. An unreachable test stops execution with exit 126. Missing or false reachability evidence cannot support any proven verdict, including a rejected finding backed by a passing control. This checks readability, not that the command executed the intended assertion. The recorded exit code comes from the end marker. The markers catch accidents such as executor failure, truncation and timeout. They do not establish integrity against a hostile target: the nonce is visible to sandboxed code, so the target can print a forged end marker. Replay and the independent evaluator provide the stronger check that the real target and intended assertion ran. The independent evaluator must check that the command exercised the real target and the intended assertion. Records from `omgs-proof/1`, including records written before `RUSTUP_AUTO_INSTALL=0` became part of the execution policy, predate the current policy and must be rerun with `omgs prove`. Validation and replay reject them with a rerun diagnostic. There is no format migration or compatibility allowlist.

The interactive setup wizard, tier 2 approval, local patch application and draft pull request publication show their previews and prompts on the controlling terminal and read answers there. Redirecting stdout or stderr leaves those questions visible. Without a usable terminal, or if writing or flushing the prompt fails, the action is declined. Tier 2 remains Linux-only. Explicit setup options keep their noninteractive behavior.

After displaying each question, OMGS discards input already queued at the terminal. If it cannot discard that input, it declines the action. It cannot distinguish an answer from input that reaches the terminal after this discard, such as the rest of a large paste or delayed keystrokes over a slow connection. Wait for each question before typing and enter one answer at a time.

These checks catch mistakes and hand-edited records. They do not defend against a program running as you that sets out to forge every file, because nothing on your own machine can. The defence is that every proof is reproducible: anyone can rerun a record with `omgs prove --run <run-dir> --replay <n>`, and the independent evaluator stage does exactly that before a verdict stands. Replay requires the recorded `timeout_ms` and rejects `--timeout-ms` overrides, consumes one proof-run budget unit, checks the marker-derived inner exit code and cleanliness, and refuses if either the target commit or the versioned execution input identity (including dirty changes, config, hooks, and meaningful Git index state) differs from the original snapshot. In the same way, `omgs approve` records your consent to tier 2; it is not a lock an agent could not pick, and the app under test stays inside MXC either way.

The [proof contract](../skill/PROOF-CONTRACT.md) specifies execution input version 4, fresh sorted workspace materialization, exact Unix link text, Windows target-link rejection, deterministic workspace access/write timestamps (plus creation timestamps where supported), allow-listed index extensions, normalized index stat/cache fields, exact multi-file harness retention and bounded marker observations with redaction and truncation ranges. A target's retained `input-manifest.json` supplies per-path mismatch diagnostics. Git metadata at any depth enters a selection only where the initialized scope permits it. Whole-target runs without excludes include it automatically. Narrower runs require explicit Git paths. Old proof schemas and unsupported identity versions require a fresh proof. Each execution gets a fresh workspace; there is no mutable snapshot cache.

Selected input components must match enumerated directory-entry names exactly, including case and Unicode normalization bytes. A successful alias lookup cannot admit a different spelling. Admission and the completed workspace both require every selected path exactly once, including automatically included root `.git`. Copy and manifest traversal enumerate each directory once per traversal. Every sibling counts toward the shared 2,000,000 traversal budget before selection filtering. Only selected candidates, including root Git metadata, are retained and sorted, with a per-directory limit of 200,000 names or 32 MiB of UTF-8 name bytes, whichever comes first. Exceeding the sort budget fails closed with a message naming the directory; omitted siblings are counted but never retained or sorted. Special-file and live-link diagnostics retain only 20 sorted paths plus aggregate counts. Harness enumeration stops at child 257 before inspecting child contents.

The target must remain unchanged during staging. Before any source content reads, staging streams a canonical SHA-256 digest of OS change stamps and membership, including the target root and each traversed directory's own stamp. Unix stamps include device, inode, size, mtime and ctime with nanoseconds. Windows uses no-follow handles, the shared long-path converter, volume serial and file index, size, and FILE_BASIC_INFO LastWriteTime and ChangeTime. After copying and all source content reads, staging rewalks and requires identical stamps and membership. Change stamp comparison detects accidental or ordinary concurrent modification on all platforms. Unix ctime cannot be set by user space. Windows processes with write attribute access can set or suppress ChangeTime and LastWriteTime; deliberate forgery by such a same user process is outside the documented threat model. Users must not modify the target while a proof is staged; directory stamps detect transient membership changes. Only the running digest is retained, never an entry map. Stamps guard staging and do not affect replay identity. The pre-copy source, post-copy source and staged content identities must also all match before target execution. Divergence or failure to recheck the source refuses execution with `target changed during staging` and emits no proof record. This applies to fresh proofs and replay, without claiming an atomic snapshot or locking writers. There is no retry.

Staging has a fixed 8 GiB aggregate content read budget across source hashing, dense copying and staged hashing, and a ten-minute deadline from before the first walk through completion of staging, independent of the executor timeout. Repeated reads count again; the budget is reserved from each file size before reading or copying. Files are read only through their admitted size; growth or truncation refuses with `target changed during staging`. Byte budget or deadline exhaustion refuses before executor startup. Deadline and interruption checks run between files, directory entries and read chunks. Shared harness and selection ancestors are enumerated once per parent per check, with every sibling charged to the shared traversal entry budget. These fixed limits have no configuration override.

Workspace directories and regular files are created afresh, with dense file writes and independent files for source hard links. Only Unix 0777 permission bits or the Windows read-only bit survive; setuid, setgid, sticky bits, source ownership, xattrs, ACLs, flags, sparse holes and insertion order do not. The root has fixed permissions (0755 on Unix, writable on Windows). Fresh objects use the staging user's ownership and destination security defaults. Windows staging and validation both reject all target links and reparse points, including dangling links, rather than converting them to files or junctions. Unix links retain exact text with fixed 0777 link permissions, including macOS where symlink creation otherwise applies umask. Scratch cache links use the same fixed mode. Existing sandbox access rules still apply. OS-assigned ctime, inode numbers and filesystem-specific enumeration or allocation details remain nondeterministic execution properties. Code observing those values can produce replay mismatches when the harness detects a changed outcome; unobserved differences cannot be certified by replay.

Run directories can be moved or archived without rewriting the saved config. Validation checks workspace, scratch and marker grants against the original `proof_dir` recorded beside the config, requiring its `proofs/<n>` layout, then verifies the readable roots granted at proof time and exact reconstructed environment entries. Validation is independent of the current HOME. Unknown saved-config keys are rejected. If the original target still exists, validation also checks the current in-target test digest and reports a changed or unreadable test. Replay still requires the original target and an unchanged target snapshot.


Commands and survivor command lines in proof records are redacted before writing. Credential flags mask their complete next token or inline `=value`, including quoted values with spaces; attached short flags such as `-pVALUE` are outside this redaction scope. `command_sha256` and `wrapped_command_sha256` bind the exact replay command and saved config. The runner keeps exact input in `proofs/<n>/command.txt` for replay; this file and the saved config can contain credentials, so protect the entire run directory. On Unix, proof directories are 0700 and command and config files are 0600. Small trust files (approvals, records, configs and answer stores) use bounded, single-link, no-follow reads. Approval stores are limited to 1 MiB. Answer stores and run-local answer snapshots enforce a 1 MiB limit on reads and writes. Executor, proof-test and snapshot content hashes accept hardlinks and symlinks resolving to regular files, with symlink targets disclosed. Execution input manifests are bounded at 2,000,000 entries and 12,800,065,536 serialized bytes, with optional dependency selections; the Unix 1 GiB per-file limit applies only to sandboxed processes. Target FIFOs and sockets are skipped in the workspace copy and snapshot digest, with up to 20 sorted paths recorded as proof gaps and one aggregate count for the remainder. Devices are refused before copying. On Unix, both copy paths preserve symlinks as links; outside or unresolved links block contracted proofs and otherwise produce a counted proof gap. Source reads require an in-scope resolved destination. Copied links that still reach the live target, including absolute links and relative links that leave and re-enter it, have separate path gaps, sorted and capped at 20 paths followed by a count, and remain subject to sandbox access rules. Directory harness files use their recorded modes. Single-file drafts always stage as 0755 on Unix or writable on Windows; retained draft mode changes cannot affect execution. New harness ancestors, empty workspace roots and scratch directories explicitly use 0755 on Unix or writable on Windows, independent of umask. Existing target ancestors keep their identity-bound modes. The empty macOS OpenSSL config and Windows marker wrapper are fresh dense files with fixed 0644 or Windows writable permissions; wrapper content binds the command, test path and fresh nonce. Index normalization occurs during create-new staging, preserving identity-bound modes such as 0664 without private-storage admission. Manifest construction is read-only. Index input is independently capped at 16 MiB. Backslashes and colons in target names are refused before copying with the canonical relative path error, including on Unix. Version 4 manifests use canonical JSON Lines: a version/count/selection header followed by depth-first, UTF-8 component-sorted entry objects, each terminated by LF. The digest covers exactly the written bytes. Generation counts paths, then streams entries without a full collection or serialized buffer. Directory sorting reads each directory once per traversal and retains only selected candidates, bounded at 200,000 names or 32 MiB of UTF-8 name bytes per active level; every enumerated sibling counts toward the shared 2,000,000 entry traversal budget. The 1024-byte path limit bounds depth. Entry admission checks the 2,000,000 maximum before constructing each entry. Private atomic publication uses a sibling temporary file, flush, fsync and rename before sandbox execution, and computes the identity over exactly the bytes written, refusing a changed entry count. Republishing an existing descriptor also checks its digest. Replay selection is in the proof record. Validation and replay recompute the current workspace identity without parsing retained manifests. Only mismatch diagnostics read retained JSON Lines through private, single-link, no-follow admission, with a 1 MiB header bound, 6,400-byte entry-line bound, strict fields and duplicate-key rejection, validated paths/kinds/modes/hashes/order, and running entry limits checked before the next entry allocation. Diagnostics stop at the first divergence and name at most two paths; malformed diagnostics never permit execution. The serialized cap remains 6,400 bytes per maximum entry plus 65,536 bytes overhead. Version 3 identities require a fresh proof.

Staging write policy (all permission setters fail closed):

| Write site | Deterministic materialization |
| --- | --- |
| `copy_tree_with_gaps`, `copy_selected` | Workspace root explicitly 0755 or Windows writable before traversal and after copying. |
| `copy_recursive` | Fresh directories temporarily use the fixed directory mode, then receive the manifest-bound source mode after children. Regular files go through `stage_file`. |
| `stage_file`, `stage_content` | Fresh exclusive files, dense byte writes, explicit final 0777-masked Unix mode or Windows read-only bit. Target modes and directory harness modes are identity-bound. |
| `stage_content` missing ancestors | Each new ancestor explicitly 0755 or Windows writable; existing ancestors are neither replaced nor chmodded. |
| `create_staging_link`, `copy_link` | Exact target link text, fixed 0777 Unix link mode. macOS uses no-follow `lchmod`; Linux creates links as 0777. Windows target links are rejected. |
| `copy_recursive` Git index normalization | Normalized identity-bound bytes, fresh create-new file with explicit manifest-bound permissions during staging. |
| `stage_workspace` single-file draft | Admitted retained bytes, fixed 0755 or Windows writable, ignoring retained permissions. |
| `stage_workspace` empty root and scratch setup | Fresh root, scratch, cache, clang-cache and cargo-home directories explicitly 0755 or Windows writable. Empty OpenSSL config uses 0644 or Windows writable. |
| `link_dir` scratch cache links | Selected readable cache root, fixed 0777 Unix links or explicit writable Windows junction directory before reparse setup. |
| `write_wrapper` | Fresh exclusive Windows wrapper with writable mode, command/test/nonce-derived name and content. No wrapper file on Unix. |
| `normalize_timestamps` | Workspace entries normalized in postorder to 2000-01-01 UTC without following links, including creation time where supported. |

The private run directory, copied executor and saved config sit outside both workload write roots.
They are control artifacts, not target or harness entries. The executor is copied and hash-checked
against the pinned binary, then forced to 0700 on Unix. Private run/config storage uses the separate
owner-private artifact policy; it is never copied into the workspace.

## Optional local sensors

`audit init` and `check` look first in `<OMGS data dir>/scanners/` for
`gitleaks`, `semgrep`, `trufflehog` and `osv-scanner` (add `.exe` on Windows).
These top-level entries belong to the operator and take precedence over managed copies.
Use an owner-private directory and regular, single-link files owned by the
current user. On Unix use mode 0700 for the directory and executables.
Group or world write access and set-ID bits on executables are refused.

An absent entry permits a lookup under `scanners/managed/<name>/`, then a PATH lookup with native PATHEXT extensions on
Windows. An unsafe directory or invalid entry produces a gap and blocks
PATH substitution. `omgs doctor` reports the selected path, its source and
missing local prerequisites without launching any scanner. Sensor inputs
are data only. Sensors never run target builds, tests or package scripts.
`audit init --no-sensors` skips them.

All sensor scanners run inside the same SHA-256 pinned Microsoft MXC executors
as `omgs prove`. Missing MXC, rejected preflight and Windows tiers requiring
DACL augmentation are explicit gaps. There is no unsandboxed fallback. MXC
denies external network egress, inbound connections and host loopback on every
supported OS. Offline flags do not substitute for this enforcement.

- Gitleaks detects credentials without git history. OMGS requires Gitleaks
  8.23.0 or newer, supplies its own default-rule config and disables inline
  allow comments.
- Semgrep uses managed security rules unless `OMGS_SEMGREP_CONFIG` selects a local file or directory. Registry shorthand and `OMGS_SEMGREP_ALLOW_REGISTRY` no longer
  enable fetching. The disposable
  copy removes every `.semgrepignore` in any letter case (and every
  `.gitleaksignore` for Gitleaks), and `--no-git-ignore --disable-nosem`
  disables repository ignores and inline `nosemgrep` comments. Scanner defaults
  may still skip unsupported inputs; reported skips remain gaps.
  OMGS strips Semgrep’s dotted prefix for the canonical rules directory
  (the parent for a single file), keeping subdirectories and the rule ID.
  It saves the secret classification from the original ID. Unexpected IDs
  become `opaque:` plus a SHA-256 digest so they cannot expose the path or
  collide with a stripped name. OMGS cannot separate IDs already identical
  in scanner output. Names and fingerprints differ from older runs. Compare
  names and locations across runs because occurrence keys remain run-specific.
  Legacy hits still load. Verification refuses legacy and opaque originals,
  opaque matches in the affected file and new opaque matches elsewhere that
  could indicate a relocated issue.
  On strict exit 2 or 3, each diagnostic must identify an exact staged file
  in that batch, except that a safe relative parse-error path containing U+FFFD
  is omitted with a counted blocking gap while validated hits are kept.
  Recognized parse errors record a parsing gap. Timeouts, memory
  and stack exhaustion, and internal matching errors mark the named file
  incomplete. Other diagnostic kinds mark the entire batch incomplete while
  retaining validated hits. Unattributed
  errors, inconsistent paths and skipped rules invalidate the batch. On exits
  0 and 1, diagnostic and skipped-rule lists retain valid hits but block coverage.
  At least one code must match the exit. The gap counts distinct paths and shows up to 128 escaped
  names within a 4096-byte path budget. A changed set requires fresh ledger
  review, including when names are omitted. Only Semgrep fixes are blocked by
  this gap. Replacement characters in source are tolerated. Ambiguous result
  paths and rule IDs are omitted with a counted blocking gap. Malformed JSON and
  captures exceeding 4 MiB still fail closed. Messages and source are discarded. Inside MXC,
  Semgrep can read its whole site-packages directory, including unrelated
  packages and anything stored there; install it in a dedicated virtual
  environment.
  On macOS, use a self-contained interpreter such as uv-managed CPython 3.13.
  MXC discovery runs with `-I -S`. For a canonical `bin/python3.X` under a
  dedicated versioned CPython or framework prefix, discovery can read that
  prefix after grant validation and checks for its own standard library.
  The reported base must resolve to the same prefix. Other layouts keep
  file-only discovery. Semgrep can use the installed certifi bundle offline.
  External libraries such as Homebrew OpenSSL and system keychains receive
  no extra access. Missing Python dependencies leave a coverage gap.
- TruffleHog uses `--no-verification --no-update --json --no-ignore-tag`.
  It cannot verify a secret online, update itself or honor inline ignore tags.
- OSV-Scanner uses `--offline-vulnerabilities --offline --no-call-analysis
  --no-resolve --no-ignore` and an OMGS-owned empty `--config`. Repository
  `osv-scanner.toml` overrides and `.gitignore` cannot suppress results. Set
  `OMGS_OSV_DB` to an existing cache root with
  `osv-scalibr/<ecosystem>/all.zip` or `osv-scanner/<ecosystem>/all.zip`; the default is `<OMGS data dir>/osv-db` if it contains a nonempty archive, otherwise `scanners/managed/osv-db` below the data directory.
  Missing or corrupt databases remain gaps. On exit 127, a recognized missing
  offline database diagnostic blocks verification while preserving validated
  results for other ecosystems. Only known ecosystem names are displayed.
  Exit 128 records OSV-Scanner in
  `tools_run` with a coverage gap because no package sources were found and no
  dependencies were checked. Dependency files may be absent, empty, unsupported
  or unreadable. Extraction errors on this exit are failures instead. On
  exits 0 and 1, extraction diagnostics preserve validated hits but mark
  dependency coverage partial and block OSV fix verification. This includes
  Yarn version warnings, licence or SBOM files OSV cannot parse, and
  zero-package inputs, including valid lockfiles without dependencies. Only diagnostics outside the
  JSON are searched. A filename can trigger a stricter result. Ambiguous source
  paths, package identities and advisory IDs are omitted with a counted gap.
  Advisory prose is ignored. Partial coverage creates a blocked ledger unit.
  When OSV reports filtering local or unscannable packages, audits record an
  informational gap. This can include workspace packages and unpinned dependencies.
  The notice alone neither marks coverage partial nor creates a blocked unit.
  Verification requests `--all-packages` and checks the original file, ecosystem
  and package name. PyPI names use case and separator normalization. Other names
  must match exactly. The advisory and original version must be gone and the
  scanner must report a version for every extracted copy. Verification compares
  distinct version counts per package and file. A decrease requires manual
  review. As before, damage to or removal of one entry can go undetected if
  a new entry or an upgraded duplicate keeps the count unchanged.
  One unreadable or empty dependency file anywhere in the repository sends
  every OSV fix in that repository to manual review. In very large repositories,
  the larger `--all-packages` output can exceed the 4 MiB capture limit,
  also sending every OSV fix to manual review.
  The inventory stays in memory and cannot establish whether a declared
  version was installed. Only fixed gaps are retained, never diagnostic text.
  No dependency resolution, target builds, tests or package scripts are
  requested.

Use `omgs setup --scanners` to install or refresh individual ecosystems. Manual preparation also works. The download
runs outside MXC only because it is a network fetch the user has opted into.
After approving that network access, run the following command
with your already installed OSV-Scanner outside an OMGS audit. Replace CACHE
with an absolute cache directory and TARGET with the local repository:

```sh
OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=CACHE osv-scanner scan source --offline-vulnerabilities --download-offline-databases --no-call-analysis --no-resolve TARGET
```

PowerShell: set `$env:OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY = 'CACHE'`, then run
the same `osv-scanner` command. Set `OMGS_OSV_DB` to CACHE for the subsequent
audit. OMGS never runs this download command automatically. See the upstream
[OSV offline database documentation](https://github.com/google/osv-scanner/blob/main/docs/offline-mode.md)
for manual ecosystem archive downloads and cache layout.

Every scanner gets a bounded read-only workspace copy, read-only installed
binary/runtime roots, read-only rules/database and a private writable scratch
home/cache outside permanent run artifacts. Native scanners receive only an
executable-file grant. Python entry points also receive narrow installation/runtime
prefixes. Grants exposing the whole HOME or
user profile, or overlapping the original target or artifacts, are refused.
Scratch is checked against the target, artifacts and all grants before creation.
The original target is not mounted.
The disposable tree, including raw scanner temp files, is removed after
supervised cleanup on success, failure, interruption and timeout. Cleanup failure
is a gap. OMGS does not retain raw stdout, stderr or diagnostics. It preserves
only metadata and generic gap reasons. Custom seccomp and sandbox-exec sensor
paths have been removed in favor of MXC.

Input is bounded to 16 MiB per file, 64 MiB total, 100,000 enumerated entries, 10,000 staged files
and 64 directory levels per scanner; links, special files, unreadable files and entries exceeding
these bounds are skipped with an explicit gap. Up to 128 per path skip records per scanner
retain paths of at most 1024 characters and reasons, with omitted record counts. A skipped directory describes an unenumerated
subtree, never a count of all its files. Copied files are read with no-follow bounded reads. Runtime
and database installations are operator-supplied readable inputs, not part of
this source byte budget. They can affect parser memory usage. No total process
memory cap is claimed on macOS or Windows. Semgrep additionally uses
`--max-target-bytes=1000000 --max-memory=512 --jobs=1`; its reported skipped
inputs and diagnostics become gaps. OMGS independently counts copied files above
the 1,000,000 byte target limit, even when quiet output omits skipped paths.

Semgrep audits and remediation checks use one unchanged invocation for up to
512 eligible files totaling at most 8 MiB. Above either threshold,
`src/sandbox/sensors.rs` prioritizes first-party code and then
recognized source, as during staging. It sorts each priority group by
ASCII-lowercased extension and relative path, then fills batches up to both bounds. Small
extension groups can share a batch. Files over the Semgrep target limit
remain in the skip accounting. Each batch moves into the same read-only
target path with its original directory structure. Only that batch is granted.
The writable home is removed between launches. Rules that join matches from
different files, including interfile data flow, can miss relationships across
batch boundaries. OMGS discloses this limitation without inspecting local rules.

`scan` installs a shared 600 second supervision deadline including discovery
and staging. `run_in_scratch` allows 12 sequential scanner invocations
(6,144 eligible files at most), with the per-process limits below from
`sensor_limits` and `run_one`. Preflight and Python discovery are separate
supervised helpers. Cleanup retains its own grace and can outlast the deadline.
The combined scanner capture budget is at most 48 MiB across 12 batches.
Each capture is parsed and discarded before the next launch. Before accepting
a batch, OMGS counts its pretty-printed sensor report and seeded ledger,
charging the larger size before deduplication. The nested hit list also bounds
the standalone hit file. Semgrep can retain up to 8 MiB by this measure,
reserving half of each 16 MiB artifact for inventory, other scanners,
diagnostics and duplicate provenance. A batch that would exceed the budget
adds a blocking retained result limit gap. Earlier batches remain available.
If a combined scanner artifact or coverage ledger exceeds 16 MiB, OMGS drops
only Semgrep hits, records a blocking gap for all Semgrep input and checks
the sizes again. Publication fails if the reduced artifacts still exceed the
limit. Either kind of retention gap prevents sending source to any provider
because the discarded hits may include secret locations. Local reports remain
available. Unix limits
are 120 CPU seconds, 16 MiB per output file and 256 open files.
`scratch::UsageMonitor` cancels on observed writable usage above 1 GiB or
100,000 entries per launch. Sampling can overshoot and is not a disk quota.
The staged input byte and entry limits apply once across the scan.

A failed, over-budget or unstarted batch contributes its paths to one
bounded partial gap. A failure before the first batch marks the entire input
unchecked. Skip manifests survive staging and cleanup failures, including
directories removed with scanner ignore files. Uncertain process cleanup
stops further launches. On macOS, processes found and killed by the
coalition sweep invalidate that batch. Later batches can run only after
cleanup is certified.
User interruption stops scanning and discards the interrupted Semgrep run.
Validated batches share one occurrence key and deduplication pass. Partial
coverage blocks verification and requires ledger review even when no batch
returned hits.

Scanners have a 120 second MXC deadline, supervised teardown (up to 15 seconds
extra on Unix) and a 4 MiB combined output cap. Unix adds CPU, file size and open
file limits. Linux requests a 2 GiB cgroup memory limit and 128 tasks through an
available systemd user scope. If unavailable, OMGS records the same gap as
`prove`. Sensors follow the same per-OS enforced set as `prove`: macOS and
Windows have no memory/task cap by design. Oversized output, malformed JSON,
missing metadata, unexpected exit codes, reported omissions and incomplete cleanup are
explicit gaps. No sensor is a successful zero-hit scan merely because it failed.

`sensors.json` records successful tools, unavailable tools, gaps and redacted
hits; `sensor-hits.json` lists the same hits separately. Each hit keeps the tool,
detector or advisory ID, relative file, line when supplied, shared path class and
a SHA-256 fingerprint of that metadata plus a per run keyed occurrence identity for
non-package hits, keeping distinct matches separate without storing match text.
Semgrep hits store `semgrep_secret` for source sharing and `semgrep_credential`
when the original rule indicates credential rotation. A missing or null
`semgrep_secret` blocks sharing the affected file until a fresh audit.
OSV hits also retain package name, version and ecosystem in JSON, fingerprints
and reports, so distinct affected versions require separate ledger resolutions. Raw secrets and scanner output are never
saved by the sensors. Both reports list hits from every class and all gaps.
Each code hit seeds a `sensor:<tool>:<fingerprint>` candidate ledger unit. Hunt it
with `covered` and evidence, or resolve it with a reason using `deferred`,
`blocked` or `out_of_scope`. The critic rejects unresolved or missing hit units.
Non-code hits remain visible and require the existing exclusion group review.
Old sensor artifacts without class/fingerprint metadata or OSV package identity
must be regenerated.

OSV hits may also carry an optional `advisory` object in both sensor files.
Its bounded summary, aliases, stated severity, explicit development-only flag,
applicable fixed versions and optional next introduction are display metadata.
When a summary is missing, the first nonblank line outside Markdown headings is bounded and
escaped for display. Valid CVSS v3.0 and v3.1 vectors supply a labelled base
score when no usable stated rating precedes them. The original vector stays
visible. Unrated matches sort between medium and low, including unsupported
vectors and legacy hits without severity. REPORT.md, REPORT.html,
HANDOFF.md and desktop group matches by file, ecosystem, package and installed
version. Each advisory keeps its fingerprint. Treat the table as untrusted
leads, never proof or upgrade instructions. A common fix is the highest applicable
fixed boundary only if every advisory has a supported range and none reopens
at or below that boundary. Supported comparisons include SemVer and simple
numeric PyPI releases. Commit ranges are ignored only alongside a usable
release range in the same affected package entry. Unsupported or incomplete data yields “not stated”.
A matching package entry can supply severity if the advisory has no usable
rating. Withdrawn matches remain visible and labelled. The optional ledger
`description` identifies the match and survives disposition. Use `note` for the
reason when deferring, blocking or excluding that unit. Case and whitespace
changes alone do not turn a description into a reason.

The builder Markdown report lists the first 100 blocked or deferred ledger
units and their reasons in ledger order, then counts omitted units. When
sensor data is available, dependency units include package, version and advisory. Long
labels and reasons are shortened with an ellipsis. See coverage-ledger.json
for the full text.

## Persona defaults and accounting

`omgs audit init --target <repo> --persona builder|inheritor|team` records the persona and selects presentation and spending defaults. Builder uses concise coverage detail and a budget of 24 calls/proofs, inheritor uses full detail and 64, and team uses full detail and 96. Without a committed base policy, every persona defaults to advisory and explicit `--mode` and `--budget` override the defaults. Without `--persona`, the existing budget behavior is unchanged. A committed base policy takes precedence and conflicting overrides fail before run creation. Proof rules, verdict semantics and the evidence required to confirm a finding are identical.

Inventory uses a heuristic path classifier for stack detection, first-party size statistics and hunting priority only. Code is the default, including unknown formats, SQL, HTML and templates. JSON, JSONL, NDJSON, CSV and TSV files of at least 1 MiB are prioritized as data, even though they may contain interpreted logic or renamed scripts. Documentation uses md, rst and adoc extensions or conventional notices. Only conventional notices such as README.txt, LICENSE.txt, NOTICE.txt, CHANGES.txt, AUTHORS.txt, CONTRIBUTING.txt and COPYING.txt classify as docs by the txt suffix; other txt files default to code. Conventional executable and build names (including CMakeLists.txt, Makefile, GNUmakefile, Dockerfile, Containerfile, Justfile, Rakefile, Gemfile, Gradle and CMake scripts, Jenkinsfile, Vagrantfile, BUILD, BUILD.bazel, WORKSPACE and meson.build) take precedence over docs/data rules. `requirements*.txt` is dependency configuration and classifies as code. Inventory-root test/spec and dependency containers and conventional test suffixes set test or vendored priority; nested directory hints and minified names alone cannot exclude a file. Recognized asset
extensions such as png, woff and pdf classify as assets and require exclusion review.

Classification never removes accountability. Every nonempty test, docs, data, assets or vendored class gets a `planned` coverage unit with its total count and first 20 sorted paths across all files, plus supplemental source counts and paths. A hunter must skim or sample each group, then either hunt (`covered` with evidence) or explicitly resolve it as `out_of_scope` with `reviewed, not security relevant: <reason>`. The disposition must cite at least one sampled path in its evidence. The reason must explain the review, not repeat the classifier label. Planned, candidate, blocked and deferred exclusions fail the critic. Ledger output and both reports show review reasons. Shell scripts and browser extensions with a valid manifest version are detected alongside existing stacks. Nested project markers produce separate subproject roots in run metadata, coverage units and the architecture seed.

Supply host usage cumulatively per role with `--accounting ROLE=TOKENS,COST_USD,DURATION_MS` on status or report. The roles are `red-hunter`, `blue-verifier`, `evaluator` and `green-fixer`. Repeat the option for multiple roles. For example:

```sh
omgs status --run <run-dir> --stage hunt --state done --accounting red-hunter=12000,0.32,45000
omgs report --findings <run-dir>/findings.json --out <run-dir> --accounting blue-verifier=8000,unknown,30000
```

Each supplied entry replaces that role's cumulative totals. Empty fields or `unknown` mean unavailable. Missing usage round-trips as JSON null and renders as `unknown`, including roles that have not run. Explicit zero means a measured zero. Reports reuse saved status accounting.

`omgs budget --run <run-dir>` reports the shared cumulative calls/proofs and remaining allowance. Start each fix run with `omgs audit init --target <repo> --out <fix-run-dir> --no-sensors --fix-of <original-run-dir>` to register it and compute its cap. Each run records only its own spending; never fold fix usage into the original counters. Multiple fix rounds share the original cap. Exhaustion returns zero, an uncapped original returns null, and invalid links or counter overflow are errors. Fix runs must be direct siblings of the original in its trusted runs directory. Linked metadata records each run's random identity and the parent's identity, and accounting and charging verify these identities with no-follow reads. Symlinked runs, symlinked metadata and Windows reparse points are refused, as are links outside that directory. Old linked registrations lacking identities fail closed; start a new review family rather than guessing identity. Unidentified standalone legacy runs remain chargeable, but cannot start a linked fix family.

### Storage migration

Upgrade existing runs with care: older runs with automatic vendor exclusions now fail the critic. Re-review those exclusions and explicitly resolve them with review evidence and a reason, or start a fresh run. Never prepend `reviewed, not security relevant:` automatically to a legacy note.

Budget guarantees require owner-private run storage that cannot change concurrently. The runs directory and every run directory must be owned by the current user, with mode 0700 on Unix and a Windows DACL whose write grants name only that user, SYSTEM, BUILTIN\Administrators or CREATOR OWNER (mapping to that user). This allowlist covers effective and inheritable grants, including files-only and inherit-only grants, and existing metadata and lock files. Existing profile subfolders carrying write grants for other principals are refused, even under a restrictive parent. Start fresh in a new private runs directory or secure the existing subfolders, metadata and lock files before reusing them. On Unix, existing storage directories must have mode 0700; metadata and lock files must be owned by the current user and must not be group- or world-writable. On macOS, extended ACL allow entries granting mutation rights to any principal other than the owner are refused, including inherited and inherit-only entries. Deny entries such as `everyone deny delete` and allow entries for the owner are admitted. New storage directories have their inherited macOS ACLs cleared immediately after exclusive creation, before creating children or publishing metadata. Existing directories and files are never repaired automatically. Refusals name the path and offending ACL entry or ownership and mode. Move to fresh private storage or have the owner review and secure the named object before retrying. OMGS checks every ancestor through the filesystem root, including ancestors above HOME or USERPROFILE. On Unix, each ancestor must be owned by the current user or root and must not be group- or world-writable, except for sticky ancestors whose checked child is owned by the user or root. The publication or run directory itself never gets the sticky exception. Symlink and reparse ancestors are refused; use the physical path (for example `/private/tmp` rather than `/tmp` on macOS). On Windows, ancestors may also be owned by TrustedInstaller, SYSTEM or Administrators. Inherit-only ancestor ACEs are ignored; effective rights to delete children, delete the ancestor, change its DACL or owner, or write its attributes are refused for untrusted principals. Creating new entries on an ancestor alone is allowed. Run and publication directories and leaf files retain the strict allowlist above. Do not rename or replace storage during a run. Sandboxed target code cannot write there. Metadata reads refuse links, but atomic publications use paths rather than retaining directory handles across validation and write.

Inventory refuses symlink and reparse traversal and stops below depth 12. Skipped links, depth truncation, directory/entry read failures and the file limit produce blocked inventory units, architecture gaps and report coverage notes. Each records a reason, an omitted entry/subtree event count (not a file total) and at most 20 sorted path samples. Resolve every inventory gap explicitly before the critic can pass.
Both critic modes fail if an omission saved by `audit init` lacks its original ledger unit.
Restore it with `omgs ledger add --unit inventory:<reason> --ledger RUN/coverage-ledger.json --surface .`
using the reported reason (`scope`, `depth`, `symlink`, `read`, `azure` or `limit`), then review the unit.

The `stack:powershell` checklist points to `skill/packs/powershell.md`. For Azure,
`stack:iac` points to `skill/packs/azure.md`. Bicep and Terraform retain their existing unit.
Bicep, Bicep parameter files and Terraform already seed infrastructure coverage. Skip Azure
document inspection in those project roots and stop after the first document match elsewhere.
Parsed JSON or JSONC counts with a top-level Azure deployment or parameter `$schema`,
or a top-level `contentVersion` alongside `resources` or `parameters`. A filename or a URL
elsewhere is insufficient. Functions require a trigger binding in `function.json` or
version 2.0 in `host.json`. API Management XML requires an inbound policy or an
attribute-free fragment starting with a known policy, including legacy `azure-openai-*`
policies. Skip vendored trees. In `test`, `tests`, `__tests__`, `spec` and `specs` directories
(case-insensitive), only the deployment or parameter schema counts.

Inventory accepts UTF-8, BOM-marked UTF-16, comments and multiline ARM strings.
Inspect likely names (`azuredeploy*`, `mainTemplate*`, parameter files, Functions names
and policy XML) before neighboring files and other candidates. The 1 KiB prefix filter
can miss late markers after unrelated data. Leading comments or whitespace stay eligible.

The 100,000-path cap bounds prefix reads to under 98 MiB. Full documents share 4,096 slots
and 128 MiB, counting prefixes in document sizes. This covers 4,096 files of 32 KiB each
or 128 at the 1 MiB per-document limit. A 64 MiB trial left 952 of 3,000 such 32 KiB
candidates unchecked. An unreadable, malformed, oversized or budget-limited JSON or JSONC file
creates a blocked `inventory:azure` gap only if its name starts with `azuredeploy` or its
readable top-level `$schema` identifies an Azure deployment or parameter file. XML and
`mainTemplate*` names never establish a gap. Suppress these gaps for any project with
`stack:iac`, regardless of discovery order.

Guide selection uses admitted full source locally. Source snippets contain only the path and
redacted excerpt. Specialist guidance remains in place. Apply Azure guidance only to Azure
surfaces, including azurerm and azuread. These guides add no scanner rules or live checks.

Role contracts live under `skill/agents/`: red-hunter, blue-verifier, evaluator and green-fixer. The host passes each brief verbatim with its scope. The identity-binding and fail-closed-semantics packs add reusable intent questions and minimal proof shapes.

## Committed policy and gate

Commit `.omgs/policy.json` under normal owner review, using the strict
[policy schema](../skill/schemas/policy.schema.json). Every field below is required,
including explicit nulls. Unknown fields, duplicate JSON keys, missing fields,
invalid intent IDs and duplicate intent/suppression identities are errors.

```json
{
  "schema": "omgs-policy/1",
  "mode": "advisory",
  "persona": null,
  "budget": null,
  "severity_threshold": "high",
  "excluded_paths": [],
  "accepted_intent": [],
  "suppressions": [],
  "gate_tests": []
}
```

These are also the defaults when no base policy exists. Null persona keeps full
report depth and no persona selection; null budget is unbounded. An integer
budget caps combined calls and proofs. Set persona to `builder`, `inheritor` or
`team` for its presentation profile; committed budget remains explicit.
Thresholds are `informational`, `low`, `medium`, `high`, `critical` in ascending
order. Use `mode: "gate"` to enable blocking.

```sh
omgs audit init --target /path/to/repo --base origin/main --out /private/run --no-sensors
omgs gate --target /path/to/repo --base "$BASE_SHA" --head "$HEAD_SHA" --run /private/run
omgs intent propose --run /private/run
```

`--base` must resolve to a locally present commit. Initialization reads only that
commit's `.omgs/policy.json`, never HEAD's policy or the working tree. Omit
`--base` for an explicit local run using defaults and optional CLI overrides.
A missing blob uses the defaults; a bad ref or malformed committed blob is an
error. The resolved commit, source, exact blob, parsed policy and SHA-256 are
saved in `run-metadata.json` under `policy` for review. The CLI also records the
full base SHA and policy blob digest beside the reviewer's intent store, outside
the run and target, bound to their canonical paths, a fresh run generation and
the physical directory identity. Records are exclusive and never replaced;
reinitializing a retired output path requires a new path. Store directories and
opened records undergo owner-private admission on every platform. Reports, fix
runs and policy proposals reload policy using this trusted record. Edited snapshots warn and are
ignored. No-base CLI settings are retained in the trusted record for inheritance.
Gate independently reads its explicit immutable base from Git at invocation
time. Conflicting mode, persona or budget flags cannot override committed policy.
Fix runs inherit authenticated policy and spend only the computed remaining
budget, bounded by the original run's authenticated cap rather than edited
metadata. Older or moved runs without trusted provenance require a fresh audit;
see [policy provenance](../docs/policy-workflow.md#reviewer-owned-policy-provenance).

The object reader executes the following commands with a cleared environment,
retaining only PATH and platform runtime variables. Each invocation is prefixed
with `git --no-pager --no-replace-objects -c core.fsmonitor=false -c core.hooksPath=/dev/null -c diff.external= -c core.attributesFile=/dev/null -c protocol.allow=never`:

```text
rev-parse --verify --end-of-options <ref>^{commit}
ls-tree -z <resolved-commit> -- .omgs/policy.json
cat-file blob <blob-object-id>
```

`GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null` (`NUL` on Windows),
`GIT_NO_REPLACE_OBJECTS=1`, `GIT_NO_LAZY_FETCH=1` and
`GIT_TERMINAL_PROMPT=0` are set. Git environment redirections and config injection
are removed. These built-ins read objects without hooks, fsmonitor, checkout,
filters, external diff or textconv. Transport is disabled, symlink/tree policy
entries are rejected. Policy is bounded to 1 MiB, Git output to 64 MiB per call,
and each Git child has a three-second deadline with process cleanup. Local
`include` and `includeIf` sections are rejected before Git opens them, including
FIFO includes. Redirected `.git` files, linked Git directories and common-dir
redirection are rejected; use a standalone checkout. Explicit Git directory and
worktree arguments override local worktree redirection. Missing objects fail locally.

Excluded paths are literal relative file or directory prefixes using `/`, with
no leading slash, trailing slash, traversal or backslash. They do not hide files
from inventory. Each prefix creates a `planned` ledger unit with the matching
count and first 20 sorted paths, including source counts and samples. Review it
with evidence before exclusion, just like automatic inventory exclusions. Path
exclusion does not suppress a confirmed finding.

Accepted intent entries contain `id`, `answer`, `scope` (`repo` or a relative path
prefix) and `source`. They seed run intent answers from the trusted base. Record
new owner answers with `omgs intent answer`; `omgs intent propose --run <dir>`
merges the reviewer's stored answers into the base policy and writes
`<run>/policy.patch`, a unified diff for owner review. It never edits the target.
Review and apply the patch separately, then commit it for future runs. A policy
proposal has no effect on the current gate.

Suppressions require a finding `fingerprint`, a nonempty `reason` and
`expires_unix` as UTC Unix seconds through year 9999. Missing, null and out-of-range
expiries are invalid. Expiry cannot be more than 365 days after the commit that
last changed policy, so unrelated commits cannot extend it. Expired suppressions
do not apply. Only the base policy supplies suppressions.

`gate_tests` is the owner-reviewed registry. Each entry specifies `id`, committed
`test` path, exact `command`, `expect_marker` (the `prove --expect-marker` recipe
contract), `severity`, `timeout_ms`, and optional originating `fingerprint`.
`omgs intent propose` and `omgs stage --run <dir>` add validated test-proven
findings and their tests to a reviewable patch. Review the command, contract and
test together. Applying a patch requires normal owner review before a future
base commit can authorize the test.

```json
{
  "id": "tenant-boundary",
  "test": "tests/security/tenant.sh",
  "command": "sh tests/security/tenant.sh",
  "expect_marker": "TENANT_BOUNDARY",
  "severity": "high",
  "timeout_ms": 10000
}
```

`omgs gate --target <checkout> --base <base-sha> --head <head-sha> [--run <dir>]`
requires full immutable SHAs and checks the checkout's HEAD with safe Git reads.
It exports committed head files into a fresh temporary checkout, ignoring dirty
and untracked files. Registered tests at or above threshold that are not
suppressed execute through the same MXC machinery as `omgs prove`, each with a
fresh nonce. Exit 1 requires exit 1 plus both nonce-qualified boundary and control
markers. Exit 0 means every active test passed (exit 0), or no tests were active.
Invalid policy, missing tests, contract errors, unclean runs, unavailable MXC and
head mismatch return 3. Gate currently requires regular committed files and
refuses symlinks and submodules in the exported tree. Each blob is limited to
64 MiB. Dependencies must already be part of the committed tree or available in
the existing sandbox toolchain; gate installs nothing. The gate runs head content.
Owners should protect registered test paths with CODEOWNERS or branch protection.
Modified or deleted active tests print `registered gate test modified in head`
in both modes; modifications retain the normal result.

Once valid base policy establishes advisory mode, execution and infrastructure
results are display-only and exit 0. Invalid base policy still returns 3 because
it cannot establish advisory mode. Optional `--run` prints confirmed findings not
yet registered as gate tests. Missing, corrupt or edited run artifacts never
change the result. Only owner-authorized deterministic tests can block. See the
[GitHub workflow example](../docs/policy-workflow.md).

## Setup wizard and scripts

`omgs setup` at a terminal offers skill installation into detected agent roots,
a live MXC deny test and an optional repository policy with gate or advisory
mode. It installs the pack as `omgs-security-review`, the same name used by the
Skills CLI. It detects existing `.claude`, `.codex`, `.agents`, `.cursor`,
`.gemini`, `.copilot`, `.config/opencode` and `.codeium/windsurf` directories in
your home. It leaves absent roots alone. The final optional step opens
`omgs setup --scanners`. A dry run lists the plan without contacting a server.
The scanner step accepts only fresh terminal answers, including for removal.
It skips existing tools. Doctor never runs them to guess a version. Each
component requires its own `yes`. The Semgrep question covers its Python build,
Semgrep and all dependencies. `list` prints file details and repeats the
question. OSV databases matching the current folder come first. Type `more`
to see the others. Each ecosystem needs its own approval.

Setup starts curl from a fixed system directory, disables configuration files,
clears the environment and streams into private staging. Windows restores
only `SystemRoot` and `WINDIR` from the system directory. Each file gets
60 seconds plus its pinned size or cap at 1 Mbit/s, up to one hour across
both hops. Curl also has a 15-second connection timeout and a low-speed cutoff of
1,024 bytes per second for 20 seconds. Only the GitHub release asset redirect
is followed, after checking its exact host. At the next interactive setup,
OMGS checks private `.omgs-stage-*` directories under the setup lock. It
removes only those with a matching nonce and an available lease lock.
Doctor compares managed programs and rules with the SHA-256 digests in their
receipts. Scans do not run this additional diagnostic.

The release table in `src/scanner_setup/releases.tsv` records official asset
URLs, versions, licences, sizes and SHA-256 values. Update the relevant rows
together. Resolve Semgrep wheels for the pinned Python and platform, then
verify each file against the publisher's PyPI metadata. Setup extracts wheels
directly into private site-packages and launches the Python console entry point.
It never runs a package resolver, build script or post-install hook. Only
Apple Silicon has a verified Python set. Paths containing whitespace or too
long for a shebang require a user installation.

Semgrep 1.190.0 pins dependencies with published advisories. The affected
`mcp` 1.29.0 client and server paths require an MCP session or service.
OMGS invokes local scan mode, starts no MCP service and denies network
access. The `wcmatch` 8.5.2 wildcard matching advisories
(GHSA-53pm-wgxf-c6qf and GHSA-5fhc-4v76-7q52) concern excessive CPU use
on crafted filenames or paths. Offline scans can still encounter such
input. The scanner deadline limits exposure and timeouts leave a gap.
Recheck both dependencies when updating the pinned wheels.

Rules come separately from the pinned Semgrep Rules repository archive under
the Semgrep Rules License v1.0 for internal business purposes only. Setup
stores the upstream LICENSE beside the security directory. No rules ship in OMGS. The selector recognizes
only the pinned repository's format, skips YAML test fixtures and requires one
explicit `category: security` per rule. It skips mixed or ambiguous files and
Apex rules that need a separate plugin. It installs the original bytes. When
updating the archive, compare the selected files against an independent YAML
parse. The managed launcher uses Semgrep's scan-time rule validation for this
directory to avoid starting a validation process per file. User configurations
keep the upstream default pre-validation.

For commit `58d30412abfcfc47500ad2c6ffd5915741b18916`, an independent YAML
parse selected the same 1,677 files (1,694 rules), with identical bytes.
On Apple Silicon, Semgrep 1.190.0 scanned five synthetic Python files, five
JavaScript files and a Cargo lockfile with one job. Six runs per set took a
median 7.951 seconds for the security files and 9.802 seconds for all 2,153
rules, excluding setup and sandbox startup. Both used scan-time validation.
The full set reported 19 missing-plugin diagnostics. The security set had none.

OSV archives come from `osv-vulnerabilities.storage.googleapis.com`. Each
ecosystem has a separate prompt and a 384 MiB download cap. Setup reads each
JSON record and checks its ID before publishing the archive. Its modification
time records the local download date. OSV data changes daily and has no
pinned checksum. Missing ecosystems can still produce gaps.

```sh
omgs setup --dry-run
omgs setup --yes --from /path/to/skill
omgs setup --install-skills --from /path/to/skill
omgs setup --verify-mxc
omgs setup --write-policy /path/to/repo --mode advisory
omgs setup --install-skills --verify-mxc --write-policy /path/to/repo --mode gate
```

`--yes` installs skills and runs `doctor --live` without prompts. Explicit step
flags select individual steps. Scanner setup always asks before downloading or removing files. `--dry-run` performs no
writes or live test and lists only detected destinations. Noninteractive setup
without step flags or `--yes` is also a dry run. The live test has the same
fail-closed exit behavior as `doctor --live`, including exit 3 when MXC cannot
establish its controls. Policy creation requires `--write-policy` or an explicit
wizard repository choice, and refuses to overwrite existing policy even with
`--yes`. The complete skill pack is embedded in the release binary, so bootstrap
checksum verification covers it and setup works from any working directory.
`--from` explicitly selects a local source instead. Identical installs are
no-ops. Differing content is refused with the file names. `--replace` stages a
complete sibling tree, renames the old tree to a printed backup path, then
publishes the replacement. A failed publish restores the backup without mixing
trees; retain backups until you are satisfied with the install.

### Gate and sensor scratch limits and recovery

Disposable gate and sensor data uses admitted OMGS data storage, never an
arbitrary temporary directory. Immediate cleanup removes it on completion,
errors and handled interruption, including SIGINT or SIGTERM during HEAD
export. Crash recovery runs on the next gate, sensor or doctor invocation.
Recovery checks private ownership, safe paths, a name and directory identity
record, the expected layout and a free per-run OS lock before removing an
orphan. Admission, locking and recursive removal retain the parent and root
handles. Unix deletion uses relative opens and unlink operations without following
links. Windows opens relative to retained handles, denies delete sharing and
deletes by handle. Active runs stay intact. Invalid, foreign and legacy directories are
left alone and reported for manual inspection. Links are never followed.

Gate export defaults to `GATE_EXPORT_BYTES` (4 GiB expanded content) and
`GATE_EXPORT_ENTRIES` (200,000 files and distinct directories) caps. Repeated
paths referencing one blob each consume their full expanded size. Both caps
are checked before materializing files. Exceeding either cap blocks gate mode
with exit 3 and a cap diagnostic; advisory mode remains display-only. Existing
Git reads also have a 64 MiB per-object or tree-listing bound.

For a large repository, the owner can commit an optional `gate_limits` object in
`.omgs/policy.json`, for example `"gate_limits": {"bytes": 8589934592, "entries": 400000}`
for 8 GiB and 400,000 entries. Both positive integer fields are required when the
object is present. The hard maxima are 64 GiB (68,719,476,736 bytes) and 2,000,000
entries. Existing policies without this object retain the defaults. Only the
immutable base commit supplies these settings; a head-only policy edit cannot
raise its own caps. Merge the owner-reviewed policy change into the base before
retrying a larger export. The per-object Git read bound still applies. The execution identity uses the same hard entry maximum,
with a serialized bound of 12,800,065,536 bytes so the proof stage does not impose
a smaller entry cap on accepted gate exports. Gate has no `--inputs-from` option.

Writable sensor scratch has `SENSOR_WRITE_BYTES` (1 GiB) and
`SENSOR_WRITE_ENTRIES` (100,000) caps, with a 64-level traversal limit. The
per-file supervisor limit is retained where supported and clamped to 1 GiB.
MXC exposes no portable disk quota, so OMGS checks usage every 100 ms and after
supervision. The first observed overrun or failed inspection requests the existing
graceful then forced workload and descendant shutdown. OMGS verifies cleanup,
discards output and records a gap. Diagnostics identify the byte limit, entry
limit or unavailable inspection, include the configured limits and suggest a
recovery step. Windows accounting includes named streams on files, directories
and the traversal root. Polling permits overshoot and can miss files created and deleted
between samples. Recovery removes eligible abandoned payloads on the next
invocation; these limits do not cap aggregate storage across concurrent runs.

## Field review controls

`omgs review --repo-url https://github.com/example/project --persona inheritor
--clone-root /private/campaign/clones --out /private/campaign/run` clones and initializes directly.
Batch initialization accepts the same persona and clone root; its `--out` is the batch run root.
Neither flag relocates intent answers, routing configuration, scratch or offline databases.
Inspect `omgs <command> --help` for command-specific defaults and exit semantics.

Record one dispatch receipt per call, or use legacy `omgs budget --run RUN --charge-calls N`
for calls without receipts. Never charge twice. Report `--agent-calls` sets a cumulative local
total. The first total on an uncharged run is quiet. A mismatch with recorded local usage
warns even when all charges were manual. Decreases are refused. Reports retain the separate
dispatch count. Proofs charge
themselves; reports, handoffs and batch indexes include cumulative spend and remaining allowance.
Record a refusal or provider block with `omgs route --run RUN --role verifier --refused NAME
--reason "provider block: reason"`, even with no models.json. Exit 1 records a blocker without
selecting a fallback. Known identities can be supplied using repeatable report `--model role=name`.

Validate candidates, dispositions and evaluator handoffs through the corresponding `omgs validate`
flags. New candidates include `missing_fact` and `intent_question` (null when absent). New
evaluations name their `attempt`. Older artifacts remain readable. Missing or blank fields required for every record
are malformed input (exit 2). Verdict rules return exit 1 for findings. Confirmed findings
require severity and evidence. Pending findings require a question or missing fact. Candidates, dispositions and evaluations return only
0 or 2, including 2 for rule violations such as a mismatched candidate fingerprint.
Only findings return 1 for evidence violations or 3 for otherwise valid records whose
verifier attempt is still active. Only exit 0 passes.
`omgs ledger ingest --ledger RUN/coverage-ledger.json --dispositions FILE` applies a complete
validated hunter handoff atomically. The critic checks independent evaluator verdicts for finalized
records and attested reproduced replays for upheld proofs. Reports disclose evaluator decisions,
gaps, blockers, architecture omissions and sensor limits. See the
[proof contract](../skill/PROOF-CONTRACT.md) for outer exit 0 (clean success), 1 (supported assertion),
2 (harness/execution error), 3 (blocked before execution), and replay's separate 0 (reproduced) convention.
A proof tier measures behavior, not confirmation; pending records can have proven behavior while
intent remains unresolved. Zero sensor hits never establish safety. Gitleaks includes an Azure
Functions URL-key rule; unknown formats can still be missed and no live credential is tested.

### Completion and evidence limits

The critic lists evaluator `gaps`, architecture `unexamined` and optional scanner limits in
`disclosed_limits` on the handoff. Unavailable tools with a recorded reason count once.
Skipped input manifests belong to their inventory unit. Partial Semgrep results and partial
dependency coverage with seeded units require review. Close each unit with evidence or an
explicit scope disposition. A failed Semgrep scan blocks both critic modes, including
a failure before any batch starts, failure of a single process, malformed output,
capture overflow and incomplete cleanup. With local rules configured, a
rejected scanner installation or unsafe private storage blocks review even
when scanner presence cannot be established. OMGS never falls back to PATH
after a rejected installation. Only unset rules and confirmed missing paths
(including dangling links and non-directory ancestors) count as absent.
Inaccessible or invalid rules block review. A usable executable anywhere on
the normal absolute PATH search wins. If none is found, any inaccessible
or unusable candidate blocks review. The second lookup is diagnostic only.
Failures in scratch recovery, occurrence
randomness or interruption setup mark the entire input unchecked unless
Semgrep or its rules are missing. Incomplete decoded diagnostics block
coverage while preserving validated hits. Files over Semgrep's target limit
contribute to the blocked input unit and its bounded manifest. The separate
size count remains visible after review. Unavailable scanners, missing local
rules and failures of other scanners without ledger units are disclosed
without failing either mode. Any Semgrep gap prevents automatic verification
of a Semgrep fix.

Every finalized record needs a current independent verdict. Empty reviews still require
completed verifier and evaluator attempts. They can omit `evaluation.json`. Supplied evaluations
and attempt or blocker references must be valid. A blocked unit needs a reason.
Pending validation, deferred work, unresolved leads and contract failures remain unfinished.

A finished review can have `run_status: complete` and `review_complete: true` while its
`review_state` says `complete with disclosed limits`. Neither flag authorizes merging.
The default critic exits 0 for this state. The additional check under `--require-no-limits`
fails only on evaluator gaps and architecture omissions.
Gate policy and registered tests are independent of this status. Gate advisories retain each
limit. SARIF execution success and benchmark evidence checks still require no evaluator or
architecture limits. Optional scanner limits remain warnings.

## Routing without configuration

Without `models.json`, `route` returns `host-default` and keeps the host's current
selection. A refusal with no configured fallback records a blocker. An explicitly
requested missing or malformed `--models` file remains an error.
