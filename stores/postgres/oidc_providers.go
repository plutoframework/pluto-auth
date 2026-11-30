package postgres

import _ "embed"

// OIDCProvidersSchema is optional migration 007 for per-tenant OIDC providers
// used by the optional stores/postgres/oidc ProviderStore. It is independent of
// migrations 002-006: it has no foreign keys. Apply it explicitly; no
// constructor executes DDL. Client secrets are stored only as sealed
// ciphertext.
//
//go:embed migrations/007_oidc_providers.sql
var OIDCProvidersSchema string

// TenantPoliciesSchema is optional migration 008 for the per-tenant sign-in
// policy (SSO-required flag) used by the optional stores/postgres/oidc
// PolicyStore. It is independent of migrations 002-007: it has no foreign
// keys. Apply it explicitly; no constructor executes DDL.
//
//go:embed migrations/008_tenant_policies.sql
var TenantPoliciesSchema string
