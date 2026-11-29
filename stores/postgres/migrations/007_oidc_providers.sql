-- Optional per-tenant OIDC providers. Apply explicitly, never at startup. It is
-- independent of the account tables: it has no foreign keys. Client secrets are
-- stored only as host-key sealed ciphertext (sealed_secret); administrative
-- list/read queries never select that column. Pending OIDC transactions bind
-- the tenant key and provider id inside their encrypted proof (migration 004).
CREATE TABLE pluto_auth_oidc_providers (
    id text PRIMARY KEY CHECK (id <> '' AND octet_length(id) <= 128),
    tenant_key text NOT NULL UNIQUE
        CHECK (tenant_key <> '' AND octet_length(tenant_key) <= 255),
    issuer text NOT NULL CHECK (issuer <> '' AND octet_length(issuer) <= 2048),
    client_id text NOT NULL
        CHECK (client_id <> '' AND octet_length(client_id) <= 1024),
    sealed_secret bytea NOT NULL
        CHECK (octet_length(sealed_secret) BETWEEN 1 AND 4096),
    allowed_domains text[] NOT NULL
        CHECK (cardinality(allowed_domains) BETWEEN 1 AND 64),
    disabled boolean NOT NULL DEFAULT false,
    version bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    secret_rotated_at timestamptz NOT NULL
);
