# Explicit additive migrations

- 001: apply the original `../schema.sql` (sessions only, unchanged).
- 002: optionally apply `002_local_credentials.sql` for `NewLocal` and the local
  credential lifecycle. This adds separate tables; it does not attach accounts
  to existing opaque sessions or impose a new foreign key on their subjects.

- 003: account-backed v0.4 deployments also apply `003_authentication.sql`.
  It adds factor policy and evidence without granting fresh proof to old sessions.

- 004: `004_external_accounts.sql` distinguishes local and external credentials.
- 005: optionally apply `005_totp.sql` for the separate `stores/postgres/totp`
  adapter. Seeds are host-encrypted; challenges and recovery codes are digests.
  See [native factors](../../../docs/TOTP.md) for key management and recovery.
  It enables no account policy by itself. Removing these tables while accounts
  still require native MFA will lock users out; do not silently clear their
  policy as a rollback strategy.
- 006: optionally apply `006_integration_tokens.sql` for `IntegrationStore`
  (service-caller integration tokens). It is independent of 002-005 and needs
  only the database; it stores digests, tenant IDs and principal labels.
- 007: optionally apply `007_oidc_providers.sql` for per-tenant OIDC providers
  (`stores/postgres/oidc` `ProviderStore`). It needs only the database. Client
  secrets are stored only as host-key sealed ciphertext; list/read queries
  never select them. See [OIDC](../../../docs/OIDC.md#per-tenant-providers).
- 008: optionally apply `008_tenant_policies.sql` for the per-tenant sign-in
  policy (`stores/postgres/oidc` `PolicyStore`: the SSO-required flag). It needs
  only the database and has no foreign keys; a tenant without a row is "not
  required". See [OIDC](../../../docs/OIDC.md#per-tenant-sso-required-policy).

Migration execution/version tracking and privileges belong to the application.
Constructors never execute DDL. Apply each migration once, in order. Existing
session-only `New` users can continue with 001 alone. Rollback of 002 is an
application migration decision; revoking local sessions before dropping its
binding/account tables is necessary. Do not route local session operations
through the session-only adapter to bypass the account fence.
