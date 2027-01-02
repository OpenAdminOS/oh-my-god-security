# Security Policy

OMGS is a defensive security tool for code you own or are authorized to test.

## Supported use

- Audit source code you have the right to review.
- Execute proofs only against locally built copies, inside the sandbox, on dummy data.
- Never point OMGS at live systems, production data, or third party services.

## Reporting a vulnerability in OMGS

Use the [private security advisory form](https://github.com/OpenAdminOS/oh-my-god-security/security/advisories/new), or request a private reporting channel through the repository owner listed on the [organization profile](https://github.com/OpenAdminOS). Include the affected version, the exact command, and a minimal reproduction that runs fully locally. Do not include real secrets or third party data in a report.

## Handling findings OMGS produces

Run output describes vulnerabilities in the audited codebase. Keep it outside the target repository, treat it as sensitive, and share it only with people who need to fix the issues. Accepted proof tests are safe to commit once the underlying issue is fixed or the owner accepts the disclosure timing.

Use only trusted local runtime endpoints and coding CLI installations. Selecting an
external remediation provider with `--allow-external` can disclose finding details
and scoped source excerpts. With `--check-cmd`, a retry may also send bounded
check output. Redaction is best effort. Protect patches and exports as source.
Treat proposals as untrusted. In `omgs orchestrate`, applying a patch or opening
a draft pull request requires passing the selected checks and terminal approval.
In the desktop app, you approve the exact patch to apply locally or submit as
a draft pull request. The app does not test the patch and shows
“Fix re-tested” as “not available”. Test the change yourself. Review the
destination before sharing.

## Verifying a release

The [private advisory form](https://github.com/OpenAdminOS/oh-my-god-security/security/advisories/new)
is the security contact. If it is unavailable, use the repository owner's private
contact channel listed on the [organization profile](https://github.com/OpenAdminOS)
to request a secure reporting channel. Do not publish an exploit or credentials in
an issue. There is no dedicated security email address advertised by this project.

Use the exact version in `skill/VERSION`. Download its binary, platform MXC asset,
`SHA256SUMS` and `MXC-LICENSE.txt` from that tag's release. The installers perform
the following checks before executing the downloaded binary:

1. Compare SHA-256 of every downloaded asset with its single exact-name entry in
   `SHA256SUMS`. For example, `sha256sum <asset>` on Linux, `shasum -a 256 <asset>`
   on macOS, or `Get-FileHash -Algorithm SHA256 <asset>` on Windows. A manifest
   fetched beside a binary detects corruption, but alone does not authenticate
   its publisher if both are replaced.
2. On macOS require the OMGS Developer ID Team ID, configured as the public
   `OMGS_TEAM_ID` constant in `skill/scripts/install.sh`:

   ```sh
   codesign --verify --strict -R '=anchor apple generic and certificate leaf[subject.OU] = "D259ULY2B4"' ./omgs-aarch64-apple-darwin
   codesign --verify --strict -R '=anchor apple generic and certificate leaf[subject.OU] = "UBF8T346G9"' ./mxc-1.0.1-macos-arm64
   ```

   The OMGS Team ID was configured as `D259ULY2B4`. The Microsoft executor
   keeps Team ID `UBF8T346G9`, verified on the pinned upstream bytes. OMGS binaries
   are also notarized during release; the installer checks the signature, not an
   offline notarization ticket. Gatekeeper remains enabled.
3. On Windows inspect both files using the native signature cmdlet:

   ```powershell
   $sig = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath .\omgs-x86_64-pc-windows-msvc.exe
   $sig.Status
   $sig.SignerCertificate.Subject
   $mxc = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath .\mxc-1.0.1-windows-x64.exe
   $mxc.Status
   $mxc.SignerCertificate.Subject
   ```

   Require status `Valid` and an exact subject match with `$OmgsSubject` in
   `install.ps1`, which was configured with the verified leaf subject. MXC must match
   `CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US`.
   A valid signature from an unrelated publisher is rejected. If OS trust cannot
   establish validity, installation stops.
4. Compare the MXC executor hash with its exact platform row in
   [skill/mxc-pins.txt](skill/mxc-pins.txt), also pinned in `src/sandbox.rs`.
   The release workflow first verifies the MXC 1.0.1 archive SHA-256
   `0e832239454ba7fcd338ff56218a287eef4c0a01c1484084b869f55feff8abe9`, then all
   five executors. Files are mirrored without modifying their bytes or signatures.
   Linux executors have no native publisher signature verifier; use the hard pin.
5. With authenticated GitHub CLI, run:

   ```sh
   gh attestation verify ./omgs-aarch64-apple-darwin --repo OpenAdminOS/oh-my-god-security
   ```

   Use your actual binary filename. A successful check adds build provenance.
   Missing authentication, unavailable attestation services or failed verification
   are reported as **unverified**. That status alone is not evidence of tampering.
   It does not waive checksums, native signatures or MXC pins.
6. Only after these checks, run `omgs --version` and require the exact value from
   `skill/VERSION`. Then run `omgs doctor` to check executor discovery and readiness.

The real installers have no fake verifier, unsigned mode or test-only environment
override. Regression tests explicitly create disposable installer copies and inject
fake signing tools there. They also execute the real installers with proposed
bypass variables and assert refusal. On Linux, simulated macOS copies exercise
publisher rejection while production Linux checks remain checksum and pin based.

## Desktop release verification

A tag push builds a draft only. Desktop installers have the `OMGS-Desktop-`
prefix and share the CLI release's attested `SHA256SUMS`. Check the digest
and provenance before installing. macOS requires Developer ID signatures,
accepted notarization, stapled tickets, the configured Team ID and Gatekeeper
checks on both disk image and app. Windows requires the configured signing
subject on the application and NSIS installer. Linux packages use SHA-256
and provenance attestations.

The operator reviews the verified draft and [publication checklist](packaging/README.md#desktop-bundles-and-the-publication-gate),
then dispatches the same tag with `publish=true`. The default is false.
Publication verifies the draft's commit, exact file set and remote digests
against the attested manifest before checking the tag again. If any check
fails, keep the draft private and investigate.

## Release owner configuration

The public publisher identities were configured in the installers: Apple
Developer ID Team ID `D259ULY2B4` in `install.sh`, and the exact Azure Trusted
Signing leaf certificate subject in `install.ps1` (saved as UTF-8 with BOM for
Windows PowerShell 5.1):

```text
CN=Ugurlabs UG (haftungsbeschränkt), O=Ugurlabs UG (haftungsbeschränkt), L=Düsseldorf, S=North Rhine-Westphalia, C=DE
```

These are public identities, not secrets. Keep the values under review with the
skill. Never take expected publisher identities from a downloaded manifest or
environment override.

The existing signing pipeline requires all of these repository secrets:

| Platform | Required secrets |
| --- | --- |
| macOS | `MAC_CSC_LINK` (base64 Developer ID PKCS#12), `MAC_CSC_KEY_PASSWORD`, `APPLE_API_KEY` (notarization key contents), `APPLE_API_KEY_ID`, `APPLE_API_ISSUER` |
| Windows | `AZURE_SIGNING_TENANT_ID`, `AZURE_SIGNING_CLIENT_ID`, `AZURE_SIGNING_CLIENT_SECRET`, `AZURE_TRUSTED_SIGNING_ENDPOINT`, `AZURE_TRUSTED_SIGNING_ACCOUNT_NAME`, `AZURE_TRUSTED_SIGNING_CERTIFICATE_PROFILE_NAME` |

Provenance uses the job's short-lived GitHub OIDC token with `id-token: write`
and `attestations: write`; it needs no additional repository secret. Release
uploads use the built-in `GITHUB_TOKEN`. No keys or certificates belong in git.
The owner controls repository visibility, immutable tag rules, tag creation,
release execution, tap publication and winget-pkgs submission. This change does
none of those operations.


### Internal verified installer publication

`omgs install-self --to <absolute-OMGS_HOME> --staging <private-directory>
--binary <source-leaf-name> --binary-sha256 <sha256>
[--mxc <source-leaf-name> --mxc-sha256 <sha256>]
[--license <source-leaf-name> --license-sha256 <sha256>]` is an internal
command, omitted from normal help. It publishes explicitly supplied source
bytes from the retained staging directory, checking each source against its
required SHA-256 before publication. The binary source is supplied separately
from the running executable. The
bootstrap must verify all source files in private staging before calling it;
this command is not a replacement for publisher, checksum or pin verification.
It admits the complete destination chain using the same Rust safe-path policy
as run storage, rejects unsafe existing leaves without repair, and stages all
copies before exact-path atomic replacement. Windows replacements retain the
fresh owner-only DACL, and locked-file failures preserve the locked destination
and clean temporary siblings. See DECISIONS.md for ancestor-specific Windows
rights and the Unix sticky-ancestor exception.

## Optional scanner downloads

Only interactive scanner setup fetches scanner files. Each component needs a
fresh `yes` on the controlling terminal. Use `list` to inspect its files first.
Semgrep includes the Python runtime and all pinned wheels. Rules and each OSV
ecosystem require separate approvals. Setup runs system curl by absolute path
with `-q` and a cleared environment. Windows restores only `SystemRoot` and
`WINDIR` from the system directory. HTTPS requests use no proxies, cookies or
credentials. Only GitHub release links may redirect,
once to `release-assets.githubusercontent.com`. Each request has a deadline,
and file sizes are bounded. Setup verifies fixed SHA-256 pins before extracting
regular files into private staging. It ignores Python link aliases.

Daily OSV databases are a separate trust decision. OMGS checks HTTPS, size,
ZIP structure, duplicate names and JSON records. It cannot authenticate the contents against a
fixed digest. Receipts protect against accidental removal of changed files,
not a hostile process running under the same account. Scanners and proofs keep
their existing sandbox restrictions and cannot fetch updates.
