# Azure infrastructure

## What to hunt

Join Bicep, ARM, Terraform (azurerm and azuread), API Management policies and Functions
bindings to the deployed handler by resource ID, route, revision, slot and identity. Resolve
module inputs, overrides and inherited controls. Separate declared behavior from live state.

## Source patterns that matter

- **Gateway.** Can the wrong principal invoke a protected operation? Trace inherited `<base/>`
  order, token issuer, audience, tenant, roles and resource binding through header replacement
  and forwarding. Vary one claim or supply a conflicting header in synthetic requests. Show
  an unauthorized forwarded decision. Exclude effective inherited checks or backend denial
  when claiming a protected effect.
- **Client certificates.** Does issuer or subject text alone select a client? Compare synthetic
  certificate records with identical names but different keys, including a self-issued lookalike,
  expired and revoked cases. Show an untrusted identity accepted by the actual decision.
  Resolve `validate-client-certificate` trust, validity and revocation settings and any prior
  TLS checks. Require the expected pin or a validated chain to an approved issuer with client
  binding. Try a null `context.Request.Certificate` and failed validation. Does `ignore-error`
  or an error handler allow forwarding? Check hostname negotiation (`negotiateClientCertificate`
  defaults to false). Unlike `Verify()`, `VerifyNoRevocation()` skips revocation checks.
  A missing explicit attribute alone proves no failure.
- **Backend.** Can a direct caller supply `X-MS-CLIENT-PRINCIPAL` or a forwarded certificate
  header to an HTTP trigger with `authLevel: anonymous`? Compare a gateway request with a
  direct synthetic request carrying the same header. Show a protected handler result and
  establish caller control, host reachability and absence of independent authentication.
  Anonymous removes the function key requirement only. With App Service authentication
  enabled, external callers cannot set the injected `X-MS-CLIENT-PRINCIPAL*` headers.
  The principal is Base64-encoded JSON. Check stripping and replacement on each route.
- **Forwarded certificates.** With client certificates enabled, App Service forwards
  `X-ARR-ClientCert` without validating it. Does the app validate trust and bind the client?
  Check `clientCertExclusionPaths`. Supply missing and untrusted dummy certificates on
  excluded and protected paths. Show a protected result despite failed trust. Exclude
  independent validation or genuinely public exceptions.
- **Grants.** What can the managed identity do beyond the required calls? Match principal IDs,
  Azure role definitions and scopes, and Microsoft Graph application roles to every consumer,
  method and resource. Compare a synthetic grant matrix with an approved narrow operation.
  Demonstrate a forbidden grant in generated configuration, such as subscription Owner for
  one read or application write access for a reader. Exclude justified shared consumers,
  constrained assignments and requested permissions without an assignment or consent.
- **Secrets.** Who can recover the value from parameters, outputs, app settings or Terraform
  state? Trace a dummy marker through local serialization to a forbidden reader or artifact.
  Check secure parameters and outputs, Key Vault references and state access separately.
  A hard-coded secure parameter default remains readable in source. Secure string or object
  outputs require Bicep 0.35.1 or later. A reference alone exposes no value.
  Display redaction alone cannot establish what state contains.
- **Network.** Is a gateway-only host reachable through another endpoint or slot? Compare
  synthetic allowed and denied sources against ordered restrictions, default action, public
  access and private endpoints. Show a forbidden route allowed by the actual configuration
  logic. Exclude effective upstream denial and intentionally public routes.
- **Storage.** Can an unauthorized reader retrieve a protected blob or use a shared key?
  Vary account anonymous access, container visibility, Shared Key authorization and key
  possession independently in dummy inputs. Unset `allowSharedKeyAccess` permits Shared Key.
  Check effective `listKeys` rights (including Storage Account Contributor) even for a principal
  without data roles. Require a forbidden access decision or prohibited
  configuration output. Public networking alone proves neither data access nor key possession.
- **Key Vault.** Which principal can read a secret? Test two dummy identities against the
  selected data-plane RBAC or access policy, scope and network rules. Show an unintended
  secret-read grant. In the access policy model, test whether `Microsoft.KeyVault/vaults/write`
  lets the caller grant itself access. Switching an RBAC vault back to access policies may
  open this path. Keep it at `needs_validation` until an offline record establishes permission
  to switch the model and grant access. Listing metadata alone proves no secret retrieval.
- **Diagnostics.** Would a required security event disappear? Trace one mandated denial or
  secret-access event through category filters and destinations. Omit its category in a
  synthetic configuration and show the required record is lost while a control arrives.
  Exclude equivalent central collection. Missing local diagnostic settings alone are insufficient.
- **Template drift.** Does code rely on a guard attached to a different route, slot or identity?
  Swap one synthetic binding and trace the actual selected handler to an unauthorized effect.
  Exclude unused examples and differences resolved by the selected deployment parameters.

## Proof shape

Use only synthetic files inside `omgs prove`. Exercise the real local handler, renderer or
decision with an authorized control and the adverse case above. Stub external effects. Never
sign in, deploy, fetch providers or contact Azure, Graph or Intune. A hand-built matrix or
mock platform is a trace aid only. For confirmed require decisive tier 1 or 2 evidence of
the specific unauthorized result across the claimed boundary. Keep configuration claims
limited to what the local output proves.

If live facts matter, record `needs_validation` without severity. Name the missing fact and
manual check. Compare an existing sanitized offline policy export, host restrictions, effective
grant list, state access inventory or event-routing record with the exact resource and revision.
Without that record leave the claim open.

## False leads a verifier should kill

- Anonymous trigger behind enforced authentication or verified private ingress.
- `X-MS-CLIENT-PRINCIPAL*` injected by enabled App Service authentication.
- Text match after trusted client validation, or broad-looking roles narrowed by effective scope.
- Protected references, private containers and centrally collected events with verified coverage.

## Intent questions

Hunters copy the question into `intent_question`. Only verifiers set `intent_id`.

- `iac.allowed-callers`: Which callers may reach this operation directly, and which must go through the gateway?
- `iac.workload-scope`: Which operations and resources must this workload identity support across all its consumers?
- `policy.failure-behavior`: Must an unavailable or unsupported security decision stop the protected operation?
- `iac.secret-handling`: Where may secrets appear in deployment parameters, outputs and state?
