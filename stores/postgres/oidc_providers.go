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
