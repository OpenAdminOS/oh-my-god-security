# Synthetic administration review

Use either directory as an audit target. Both should yield the same two mapping checklists.
The fragments are review inputs only. Never deploy them. The decision records describe
assumptions for a tabletop exercise and cannot establish platform behavior.

For PowerShell use the sandbox recipe, load only the function definitions and capture output.
Use a synthetic `X-MS-CLIENT-PRINCIPAL` header with the UTF-8 bytes of
`{"claims":[{"typ":"name","val":"fixture-reader"}]}` encoded as Base64.
The recording function has no provider calls. No key, file, network or process is needed.

| Input or assumption | Unsafe result | Safe control |
| --- | --- | --- |
| Missing Id, `*`, `..\other` or wrong registry view | Records a parent, pattern, traversal or wrong view | No request. Only `app-123` in Registry64 records the expected child |
| Detection lookup throws, caller accepts zero | Returns zero | Returns one. Both return zero on success |
| Header claims fixture-reader, authenticated principal absent | Private route accepts | Refuses. An authenticated fixture-reader succeeds |
| Lower-trust CLIXML operation or expression | SYSTEM trusts the operation and evaluates text | Protected input and individually authorized bound data |
| Changed download or bad chain | Launch accepted or TLS check skipped | Pinned bytes and validated peer |
| Marker in transcript or shared state | Reader sees marker | Redaction or reference |
| Same subject, different untrusted key | Subject predicate passes | Trust and thumbprint required |
| Anonymous binding, direct request to private route | Public host and obsolete gateway route | Restricted host and matching route |
| Reader needs one resource read and user directory reads | Subscription Owner and user write grant | Resource Reader and user read grant |
| Dummy credential parameter | Raw output | Secure input and Boolean output |
| Anonymous blob reader or Shared Key request | Public container and key access enabled | Private container and key access disabled |
| Guest requests a vault secret | Guest on reader list | Only intended reader listed |
| Required denial event | Only success recorded | Both events recorded |

For every cloud claim, distinguish the local decision from the effective deployment.
Use the paired declarations to identify the missing fact and keep it open without evidence.
