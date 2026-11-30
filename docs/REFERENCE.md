# Pluto Auth

An independent, deliberately narrow hard fork of
[Limen](https://github.com/thecodearcher/limen) for Pluto APIs.

Module: `github.com/plutoframework/pluto-auth` (Go 1.25.5+).
Pre-release; no independent security audit or compatibility guarantee.

The active library provides opaque sessions, typed persistence and net/http
cookie authentication (with opt-in opaque bearer credentials). Optional modules
add local enrollment, verified-email password sign-in,
verification/resend, password recovery, account disable and a Postgres store.
Authentication establishes identity; application membership,
resource policies and [Pluto RBAC](https://github.com/plutoframework/pluto-rbac)
decide authorization. No hidden globals, startup DDL or automatic routes.

## Browse the implementation

- `session.go` , `manager.go` , `token.go` : session contract, lifecycle and
tokens.
- `httpauth/`: net/http middleware, exact Origin guard and secure host cookies.
- `stores/memory/`: bounded store for tests and single-process development.
- `stores/postgres/`: independent pgx/sqlc module, schema and generated queries.
- `methods/password/`: independent Argon2id module, local credential service,
  required sender/limiter contracts and POST-only `passwordhttp` adapter.
- `docs/SECURITY-MODEL.md`: boundaries, defaults and deliberate limitations.
- `docs/PROVENANCE.md`: upstream baseline, attribution and fork decisions.

Core/httpauth/memory have no third-party dependencies. Password hashing uses
golang.org/x/crypto; Postgres uses pgx. Tooling dependencies, generated sqlc
sources and optional modules do not become core runtime dependencies. The
checked-in go.work joins modules for development; published modules contain
actual version requirements without local filesystem replacements.
`stores/postgres` requires the root module at the pseudo-version
`v0.4.1-0.20261130201650-25e4329cdfda` (commit `25e4329`), with no local
replace, because its `IntegrationStore` uses root APIs that are not yet
tagged. Swap the pseudo-version for a coordinated root tag before releasing
`stores/postgres`. `stores/postgres/oidc` and `stores/postgres/totp` carry the
same pin for their standalone module graphs.
The stores carry no local replaces. `stores/postgres`, `stores/postgres/oidc`
and `stores/postgres/totp` require `methods/password` (which holds the
SSO-required `SignInGate`) at the pseudo-version
`v0.4.1-0.20261130201650-25e4329cdfda`. `stores/postgres/oidc` also pins
`methods/oidc` at `v0.1.2-0.20261130201650-25e4329cdfda` and
`stores/postgres` at `v0.5.1-0.20261130201650-25e4329cdfda`.
`stores/postgres/totp` pins `methods/totp` at
`v0.0.0-20261130201650-25e4329cdfda` and `stores/postgres` likewise. Swap
these pseudo-versions for coordinated tags before releasing the stores.

## Account authentication and expansion

See [account authentication](AUTHENTICATION.md) for v0.4's shared account
policy,
password evidence, recent-authentication guard and mandatory account-store
upgrade
migration. [The roadmap](ROADMAP.md) places social/OIDC, MFA/passkeys and
account
management in planned application capabilities, rather than permanent
exclusions.

## Session setup

```go
store, err := memory.New(1000)
if err != nil {
	return err
}

manager, err := auth.New(store, auth.DefaultConfig())
if err != nil {
	return err
}

transport, err := httpauth.New(manager, httpauth.Config{
	TrustedOrigins: []string{"https://app.example.com"},
})
if err != nil {
	return err
}

router.Handle("/api/profile", transport.Require(profileHandler))
```

Imports are `auth "github.com/plutoframework/pluto-auth"`, plus its `/httpauth`
and `/stores/memory` packages. Both Chi and http.ServeMux accept the handler.
Read the verified session with `httpauth.FromContext(request.Context())`.
Session metadata contains no roles, permissions or trusted tenant selection.

Manager.Start must follow credential verification. It is not a public login
operation. For the complete local password lifecycle use
`password.NewService` with `postgres.NewLocal`, a Hasher, an AttemptLimiter and
an application-supplied Sender. The service constructs its session manager from
the same fenced store and requires verified email for sign-in. Successful
SignIn returns an IssuedSession; send it with transport.WriteCookie, never in
JSON. [Local integration/API guide](../docs/LOCAL-CREDENTIALS.md) includes the
compiling constructor and migration, delivery and operational boundaries.

The older NewAuthenticator remains a low-level compatibility API for externally
managed credentials. It does not implement verification, updates or issuance
fencing. Use the new service for this local account workflow.

Wrap login handlers in transport.Guard for Origin validation. Require already
includes it for cookie-authenticated routes. Set Config.AllowBearer explicitly
for API clients; mixed cookie/Authorization or duplicate credentials are
rejected.
Bearer credentials are not ambient cookies and do not require an Origin. Logout
must revoke server state before
ClearCookie; cookie clearing alone does not revoke a stolen token. Do not mutate
business state in GET/HEAD/OPTIONS handlers. HTTPS is required for the cookie.
Credentialed CORS and proxy trust are explicit application configuration.

## Postgres

Import `github.com/plutoframework/pluto-auth/stores/postgres` separately.
Construct postgres.New(pool) with a pgxpool.Pool. Apply schema.sql through your
application migration system before serving requests; no constructor applies it.
Schedule Store.PruneExpired explicitly. Session-only users can keep their
existing schema and `postgres.New(pool)` adapter. Local-password users
explicitly
apply optional migration `migrations/002_local_credentials.sql` and use
`postgres.NewLocal(pool)` for all local session operations. Auth owns minimal
account/hash/version and challenge state; application profiles, memberships and
RBAC remain application-owned. Schedule LocalStore.PruneExpiredChallenges too.
Never issue or rotate local account sessions through the session-only adapter.

## Local checks

```sh
mise trust
mise install
./scripts/fmt.sh
./scripts/check.sh
./scripts/test.sh -race
./scripts/fuzz.sh
# SQL mutations require the disposable PLUTO_AUTH_TEST_DATABASE_URL below.
python3 scripts/mutation-smoke.py
```

golangci-lint 2.15.0 combines gofumpt, gci, golines (80-column default) and
wsl_v5. The target is configurable in .golangci.yml. Files must remain under
1,000 lines; split files rather than compressing code.

The Postgres integration test creates/drops a random schema in the explicitly
configured database. Use a disposable local or CI database only:

```sh
export PLUTO_AUTH_TEST_DATABASE_URL='postgres://user:password@localhost/testdb'
./scripts/test.sh -race
```

Without that variable, the integration test reports a skip. CI supplies a real
Postgres service and runs it. Regenerate SQL via `mise run generate` (sqlc
1.30.0); sqlc is a development tool, not a runtime dependency.

Original MIT license and attribution are preserved. The upstream source and
tests remain available at tag `limen-baseline-a691ec9`; this is intentionally
not a drop-in replacement for Limen or a promise to maintain its plugin suite.

## Scope

Local password and optional OIDC/Google sign-in use the shared account/evidence
foundation. GitHub OAuth, explicit account linking, MFA/passkeys,
account-security
UI and email-address changes remain in the [expansion roadmap](ROADMAP.md) .
OAuth authorization-server and
enterprise identity-platform roles remain separate scope decisions. There are no
automatic admins, tenants or grants. Deployment still
requires real delivery, shared limits, trusted ingress, migrations and an
application-specific security review; this is not an audited production-ready
identity service.

## Native OIDC sign-in

The optional [OIDC workflow](OIDC.md) provides generic OIDC and a pinned Google
profile, encrypted PostgreSQL browser transactions and shared fenced sessions.
The PostgreSQL v0.5 adapter requires migration 004 after 001–003. GitHub OAuth,
explicit linking, native MFA and account settings are still roadmap work.

### Per-tenant OIDC providers (opt-in)

`methods/oidc` adds `ProviderAdmin`, `ProviderResolver`, `TenantService`,
`SecretProtector`/`AESProtector`, `MemoryProviders` and typed errors;
`oidchttp.NewTenant` mounts the browser routes; `stores/postgres/oidc`
`ProviderStore` persists records on migration 007
(`postgres.OIDCProvidersSchema`). The single env-configured `Client`,
`Service` and `oidchttp.New` are unchanged.

- Record: tenant key, issuer, client ID, sealed client secret, allowed email
  domains, disabled flag and version. Read/list/admin returns metadata only;
  `oidc.Secret` redacts in formatting, JSON and logs.
- Tenant key: supplied by the application from trusted state (`TenantKey`
  function), never a client field. It selects the provider only; it grants no
  membership or role.
- Guarantees: ceremony bound to tenant and provider (`ErrTenantMismatch`),
  issuer/audience match (`ErrIssuerMismatch`, `ErrAudienceMismatch`), allowed
  verified email domain (`ErrDomainNotAllowed`), disabled blocks
  (`ErrProviderDisabled`). All wrap `ErrDenied`; HTTP responses stay generic.

See [OIDC: per-tenant providers](OIDC.md#per-tenant-providers).

### Per-tenant SSO-required policy (opt-in)

`methods/oidc` adds `TenantPolicy`, `PolicyAdmin`/`PolicyReader`,
`MemoryPolicies`, the audited `TenantAdmin` (explicit actor on every mutation)
and `Event`/`EventSink`, plus `ProviderAdmin.DeleteProvider`.
`stores/postgres/oidc` `PolicyStore` persists the flag on migration 008
(`postgres.TenantPoliciesSchema`). `methods/password` adds `SignInGate`
(`LifecycleConfig.SignInGate`) with a host `TenantMembership` and optional
`SSOExemption` predicate; members of an SSO-required tenant get the generic
password denial, no session, and no recovery/reset, and a failed lookup denies.
The stores enforce the same gate inside the session-creating transaction
(`postgres.WithSignInGate`), so a concurrent policy change cannot leave a
session row.
See [OIDC: SSO-required policy](OIDC.md#per-tenant-sso-required-policy).

## Verified identity callback (unreleased candidate)

The matching product guide is updated in the
[site companion PR #5](https://github.com/plutoframework/pluto-site/pull/5).

`Manager.WithIdentity(ctx, token, callback)` authenticates an existing session
and supplies an opaque `*Identity` only within the callback. There is no public
constructor from a subject string or `Session`. `Manager.UseIdentity` accepts
only an identity from that exact manager and revalidates session activity,
expiration and revocation before each use. A foreign issuer, zero value, expired
scope or canceled context denies. Copies share callback lifetime; closing waits
for active uses. Only the digest is retained, never the bearer token.

Session issuance is still trusted: `Start` requires a caller that has already
verified credentials. These APIs prove verification by the configured session
manager, not that an application credential verifier is correct. Revocation can
race effects after validation and does not cancel callbacks already executing.
Auth establishes no tenant membership, permission or resource ownership.

`httpauth.Transport.RequireIdentity` preserves existing cookie Origin and
opt-in bearer rules and installs this opaque identity for the HTTP callback.
`httpauth.IdentityFromContext` retrieves it; operation gates must still
revalidate
it with their configured manager. Workers and tools must use an explicit trusted
credential verifier, never construct authority from a payload actor field.
The optional candidate RBAC identity module combines this boundary with current
membership, permission and resource policies. These APIs are not yet published.

Active uses propagate cancellation from both the issuing scope and the supplied
use context through revalidation and callbacks. Dependencies and callbacks must
honor cancellation; already completed effects are not rolled back.

## Device authorization grant (delegated clients)

Package `device` implements RFC 8628 for a CLI or agent. `device.Service`
issues a device code and a user code (8 characters, no vowels), the owner
approves in a normal browser session (`Approve` takes the verified
`*auth.Identity`, never a subject string, and refuses delegated identities),
and the client polls the token endpoint. Polling faster than the interval
returns `slow_down` and raises the interval by 5 seconds. Codes are single use
and stored only as SHA-256 digests; user codes expire with the request.

Issued access tokens are ordinary opaque tokens (15 minutes by default). Wrap
the session store so `Service.Session` answers digests the store does not know:
the resulting `auth.Session` carries an `auth.Delegation` (`GrantID`,
`ClientID`, `ActorType`, `Tenant`, approved `Scopes`), reachable from
`Identity.Delegation()`. A delegation only narrows: scope names are mapped to
permissions by the application and intersected with the owner's live
permissions. Refresh tokens rotate on every use; presenting an already rotated
refresh token revokes the whole family and returns `invalid_grant`. A refresh
may narrow scopes, never widen them. Grants have an absolute lifetime (90 days
by default), are revocable by token (RFC 7009), by the owner, or by subject.

`stores/memory.DeviceStore` and `stores/postgres.DeviceStore` (migration
`006_device_grants.sql`) implement `device.Store`; `device/devicehttp` serves
`POST /code`, `/token`, `/revoke` (public, behind ingress limits) and
`GET /request`, `POST /approve`, `/deny`, `GET /grants`, `DELETE /grants/{id}`
(browser session; unsafe methods require a trusted Origin).

## Integration tokens (service callers, identity only)

`auth.Integrations` issues long-lived bearer secrets for service callers. Each
token carries an opaque tenant ID and a service-principal label chosen by the
trusted operator that issues it, never by the caller. The 43-character secret
is returned once by `Issue` and `Rotate` (`IssuedIntegrationToken.Secret`); only
its `TokenDigest` is persisted. The secret is redacted from `fmt`, `slog` and
JSON output. `Rotate` replaces the secret atomically: the old one fails at once.
`Revoke` is idempotent and takes effect on the next request; requests already
authenticated are not cancelled.

`httpauth.Config.Integrations` enables `Transport.RequireService`, which accepts
exactly one `Authorization: Bearer <token>` header and no session cookie, looks
the token up on every request and installs an `auth.ServiceIdentity`
(`TokenID`, `TenantID`, `Principal`, `IsService()`) readable with
`httpauth.ServiceFromContext`. It is not a `Session`: `FromContext` and
`IdentityFromContext` never return it, and session tokens fail on
`RequireService` just as integration tokens fail on `Require`. Malformed,
unknown and revoked tokens return the usual 401 `unauthenticated` response;
secrets are matched by indexed digest lookup, never by comparison in Go.

Stores: `stores/memory.IntegrationStore` and `stores/postgres.IntegrationStore`
(optional migration `006_integration_tokens.sql`, independent of the account
migrations). This layer establishes identity only. It performs no role or
permission check, declares no routes or manifests and does not change response
envelopes; map the tenant and principal to permissions in Pluto RBAC and
application policy. Limits: tokens do not expire on their own, there is no
per-token scoping, and last-use tracking and issuance listing are not provided.
