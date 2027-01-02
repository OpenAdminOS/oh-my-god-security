# Changelog

## Unreleased

- Preview optional scanner downloads with `omgs setup --scanners --dry-run`.
  Interactive setup asks once per component. Type `list` for file details.
  Setup offers offline OSV data for the current project first.
  Doctor checks managed programs for changes and reports sources and database age. Use `--scanners --remove` in setup
  to remove unchanged managed copies after confirmation.
- Semgrep keeps validated hits when unfamiliar diagnostics identify staged files
  and records those files as incomplete. OSV-Scanner distinguishes missing
  package sources from extraction failures and reports missing offline databases
  while retaining usable results.

- `omgs critic` now exits 0 when only evaluator gaps or architecture omissions remain.
  Scripts that use its exit code to decide whether to merge must add `--require-no-limits`
  to keep the previous exit status of 1 in these cases. Reports and handoff retain these
  limits and optional scanner limits.
  Scanner hits and omissions with ledger units still require dispositions.
  Both critic modes fail when an inventory omission has lost its ledger unit.
  Restore it with `omgs ledger add --unit inventory:<reason> --ledger RUN/coverage-ledger.json --surface .`.
  Blocked units still fail with a reason alone, without requiring a reference.
  Both modes disclose unavailable scanners and failures of other scanners
  without ledger units, including package extraction failures that checked
  no dependencies. Failed Semgrep scans block both modes even when setup
  fails before the first batch. Files over Semgrep's target size limit
  still require review of the skipped input unit.
  For evaluations saved before this version, rerun the evaluator or use
  `--require-no-limits`. Older evaluations may record incomplete sampling only in `gaps`.

- Rank dependency matches by stated severity or a labelled CVSS v3 base
  score. Show unrated matches above low severity, skip headings and blank lines
  for missing summaries and name unfinished dependency matches in concise reports.
  Use supported release ranges alongside commit ranges and reject seeded
  descriptions as disposition reasons even with case or whitespace changes.

- Keep OSV matches when another lockfile fails extraction. Report partial
  dependency coverage in the ledger and reports. Ignore advisory prose and
  drop only entries with ambiguous identities. Audits flag filtered local or
  unscannable packages for information. Unparseable licence or SBOM files
  and valid lockfiles without dependencies count as partial coverage.
  Verification requires the original package in the same file, a version
  for every extracted copy, and no remaining advisory or original version.
  Fewer distinct versions of a package in a file require manual review.
  As before, damage to or removal of one entry can go undetected if another
  entry keeps the distinct version count unchanged.

- Semgrep rule names now omit the local rules directory. Names and hit
  fingerprints differ from older runs. Rerun the audit before verifying
  a Semgrep fix from an older run. Do not open runs created with this version
  in an older version. It ignores the stored secret classification and may
  send sensitive source to a provider.
- `orchestrate --fix` with a provider refuses to share files with Semgrep
  hits from older runs until a fresh audit records their classification.
- Fix verification now rejects an increase in matches for the same rule
  in another file, even if that file already had a match. OSV matches are
  counted separately for each package and advisory.
- `orchestrate --fix` with a provider refuses to send source when Semgrep
  results were dropped for size. Rerun the audit with smaller inputs.
- Keep Semgrep hits when strict mode reports only target parse warnings.
  This includes YAML templates and mixed-language failures. Ambiguous identifiers
  produce a counted gap without dropping other hits. Reports name affected files even when quoted source contains invalid bytes.
  Changed file sets require fresh review. Partial Semgrep scans block verification
  of Semgrep fixes only.

- Support sandboxed Semgrep discovery on macOS with dedicated versioned CPython
  installations and report missing runtime dependencies as coverage gaps.
- Report OSV-Scanner exit 128 as a coverage gap when no packages were extracted.
  Treat extraction errors as failures even on exit 128.
- Expand PowerShell review guidance for privileged inputs, destructive paths and failed checks.
  Add Azure gateway, identity and data access guidance to the infrastructure checklist.
  Recognize Bicep parameter files, ARM templates and parameter files (JSON or JSONC),
  Functions trigger bindings and version 2.0 host files, and API Management inbound policies
  and fragments. Skip projects with existing infrastructure coverage and filter unrelated
  schemas before parsing. Read BOM-marked UTF-16 and multiline ARM strings. Report why
  an Azure-specific document could not be inspected. These are review prompts, not scanner
  findings.
- Seed Node coverage alongside other stacks when a package contains JavaScript
  or TypeScript source, including Vue, Svelte and Astro components. Next.js
  App Router retains its own coverage. A package manifest alone still seeds
  Node alongside shell, Rust, infrastructure or browser extensions.
- Seed one infrastructure as code (`iac`) checklist per subproject for Bicep
  and Terraform (`.tf`, `.tf.json`), covering identity binding, secret disclosure and
  policy failures. Existing generic coverage is preserved.
- Classify remediation provider errors, record refusals as unfinished work and
  retry rate limits and outages once after three seconds if time and budget allow.
- Include credential handling in shell reviews. Clarify repeat handoffs, sensor follow-up,
  proof limits and who records intent and partial coverage.
- Require explicit intent and missing-fact fields on new candidates and an attempt on new
  evaluations, including the adjudicated fields for each uphold decision.
- Validation and the critic reject blank required finding fields. Reports and handoffs
  disclose them as review limits. Scripts should handle exit 2 instead of 1 for missing
  or blank fields required for every finding. Verdict-specific rules still return exit 1.
  Findings awaiting verifier completion return exit 3.
- Plain `orchestrate` lists records with blank description fields under
  “Incomplete review · omitted findings” and omits them from remediation.
  With a provider or `--fix`, it refuses to proceed.
- Warn when a report total
  differs from recorded local calls, even if all charges were manual. Keep the dispatch count
  separate and clarify contract routing and ledger help.
- Recognize offline databases downloaded by current and older OSV-Scanner releases.
- Split large Semgrep inputs into bounded sequential batches. Preserve hits
  from completed batches and disclose failed files and limits in audit and
  remediation reports. Semgrep results have an 8 MiB retention budget.
  If a combined scanner artifact or coverage ledger exceeds 16 MiB, keep
  other scanners’ hits and flag all Semgrep input for review. Publication
  fails if the reduced results still exceed the limit.
  Rules joining files can miss cross-batch matches.
- Keep scans running when temporary files disappear during scratch usage checks.
- Prevent Windows scratch recovery from blocking metadata reads in another
  active command.
- Added a reminder to check for Gitleaks 8.23.0 or newer when scans fail
  or return malformed output. Removed duplicate storage migration hints.
- Keep macOS commands starting when another launchd job disappears during recovery.
- Fixed `scope read` to preserve line breaks and tabs while still escaping
  unsafe terminal controls.
- Group OSV matches by file, package and installed version in reports, handoffs
  and desktop. Show advisory details and common fixes where supported. Identify
  each candidate in a separate ledger description and require a disposition
  reason. Label withdrawn advisories and read package-specific severity.
- List blocked and deferred units with their reasons in concise Markdown reports.
  Show omitted counts and point to the ledger for the complete list.
- Preserve proof and replay verdicts when output readers close. Refuse tier 2
  approval if the consent preview or prompt cannot be written.
- Keep setup, tier 2, patch and draft pull request consent on the controlling
  terminal even when standard output or error is redirected.
  Discard queued input after each question appears and decline if the discard
  fails. The rest of a large paste or delayed keystrokes arriving after the
  discard can still count as an answer.
- Report the number of redacted proof output lines on execution and replay
  and retain the count in the output audit. Records written by this version
  require this version or newer. Older binaries reject `output_audit.redacted_lines`.
- Restore parseable JSON for cleanup and contract displays and mark each
  captured line in proof, replay and live doctor diagnostics.
- Explain when a host tool or its symlink target is outside the sandbox’s
  readable folders in both doctor modes.
- Fixed remediation exports without a patch to report the remediation status
  and point to the saved fix proposal.
- Enforced target scope for `orchestrate --fix`. Repeat `--check-cmd` to verify
  a patch in isolation. Export for review or confirm a verified local apply
  or draft pull request at the terminal.

- Added library support for classifying existing findings, preparing defensive
  review briefs and routing secrets and compiled artifacts to manual checklists.
- Added isolated Git and folder workspaces with candidate patch checks and
  manual review export.
- Added sandbox regression and project checks, one retry, and confirmation
  gates for working-tree application and draft pull requests.
- Added recovery for abandoned fix worktrees, rollback for failed local
  writes and isolated draft publication credentials. Refuse nested Git
  metadata and missing or relocated evidence during patch verification.
- Recheck attributed findings with offline sensors on the isolated baseline
  and each candidate. Missing coverage requires manual review.
- Install rehearsed changes with per-file replacement and retain private
  originals if rollback fails. Preserve Git proxy and CA configuration for
  pushes and surface redacted publication errors.
- Added `omgs providers`, informational doctor checks and local model recommendations.
- Added deterministic confirmed remediation reports with optional provider summaries
  and owner-reviewed fix proposals. Hosted use requires explicit external consent.

### Desktop

- Open existing run reports, inspect verification records and review local
  patches. Desktop cannot start scans yet. It reads `fixes/<fingerprint>.patch`
  when supplied. The remediation library exports `fix.patch` separately.
- Apply an exact patch locally or open a draft GitHub pull request only after
  explicit approval. Neither action runs automatically.
- Tag builds now stop at verified drafts. Publishing requires a separate manual dispatch.

### Review reliability

- Proofs and sensors share the same MXC admission checks. Unknown
  `OMGS_SANDBOX_BACKEND` values block execution. `omgs doctor` reports the
  supported backend, version, availability code and guidance for refusals.
- Local sensors prefer operator-installed executables in private `scanners/`
  storage. Invalid entries block PATH substitution. Doctor reports installation
  sources and missing local prerequisites.
- Version 2 execution contracts lock source revision, role provider/model/location, structured
  target scope, validation mode and retention before dispatch. Version 1 requires a new
  authorized run. Use `--scope FILE` at initialization to narrow inventory, sensors and proofs.
  Linked fixes inherit the pin. The `scope` command lists, reads and hashes approved paths. The packaged review workflow now
  requires `--require-contract` at initialization for new reviews. Marked runs refuse dispatch,
  routing and proofs until locked. Unmarked CLI runs remain compatible with the legacy API.
  Locking after spent calls or existing proof artifacts is refused.
- Readiness and a bounded three-role quality pilot gate broad dispatch. Refusals do not select
  a fallback in locked runs. Hunter calls preserve a verification/reporting reserve.
- Failed pilot decisions persist and revoke earlier approval. Hunter reserves include charged
  proofs and linked runs. Proof admission tracks active work, blocks cleanup until certified release,
  and rechecks source revision and lifecycle stops immediately before workload launch.
- Reports disclose the execution agreement and retain readiness, pilot and source-only limitations.
- A resource ledger closes dispatch before cleanup and records host-attested resource releases.
  Hosts still perform ownership-checked deletion and process termination; OMGS does not infer
  cleanup from an empty process list or execute arbitrary resource locators.

- Preserve missing-directory errors during macOS storage admission so concurrent job recovery
  can skip directories already retired by their owners without weakening ACL checks.

- Linked fixes inherit the contract requirement and cannot reset parent stops, failed pilots,
  cleanup or source-only scope. Each fix locks its own revision before work.
- Operators can record a host-attested resolution for stranded proofs after checking termination;
  the resolution closes the run and is retained in the cleanup receipt.
- Reports explicitly disclose that source admission compares HEAD, not uncommitted file contents.

### Operational notes

- Contract and resource records are host assertions, not authenticated backend attestations.
- Source-only reviews cannot run target proofs or claim runtime assurance. Windows runtime can
  remain excluded without being counted as tested.
- Failed local pilots stop before scaling; changing providers requires separate authorization.
