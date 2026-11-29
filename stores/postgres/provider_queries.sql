-- Administrative queries never select sealed_secret. Only
-- ResolveOIDCProviderSecret returns it, for sign-in-time resolution.

-- name: CreateOIDCProvider :one
INSERT INTO pluto_auth_oidc_providers
    (id, tenant_key, issuer, client_id, sealed_secret, allowed_domains,
     created_at, updated_at, secret_rotated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $7, $7)
RETURNING id, tenant_key, issuer, client_id, allowed_domains, disabled,
    version, created_at, updated_at, secret_rotated_at;

-- name: GetOIDCProvider :one
SELECT id, tenant_key, issuer, client_id, allowed_domains, disabled,
    version, created_at, updated_at, secret_rotated_at
FROM pluto_auth_oidc_providers WHERE tenant_key = $1;

-- name: ListOIDCProviders :many
SELECT id, tenant_key, issuer, client_id, allowed_domains, disabled,
    version, created_at, updated_at, secret_rotated_at
FROM pluto_auth_oidc_providers
WHERE tenant_key > sqlc.arg(after)::text
ORDER BY tenant_key LIMIT sqlc.arg(max_rows)::int;

-- name: UpdateOIDCProvider :one
UPDATE pluto_auth_oidc_providers
SET issuer = sqlc.arg(issuer), client_id = sqlc.arg(client_id),
    allowed_domains = sqlc.arg(allowed_domains),
    sealed_secret = COALESCE(sqlc.narg(sealed_secret), sealed_secret),
    secret_rotated_at = CASE WHEN sqlc.narg(sealed_secret)::bytea IS NULL
        THEN secret_rotated_at ELSE sqlc.arg(now_at)::timestamptz END,
    version = version + 1, updated_at = sqlc.arg(now_at)::timestamptz
WHERE tenant_key = sqlc.arg(tenant_key)
    AND (sqlc.narg(sealed_secret)::bytea IS NOT NULL
        OR (issuer = sqlc.arg(issuer) AND client_id = sqlc.arg(client_id)))
RETURNING id, tenant_key, issuer, client_id, allowed_domains, disabled,
    version, created_at, updated_at, secret_rotated_at;

-- name: RotateOIDCProviderSecret :one
UPDATE pluto_auth_oidc_providers
SET sealed_secret = sqlc.arg(sealed_secret),
    secret_rotated_at = sqlc.arg(now_at)::timestamptz,
    version = version + 1, updated_at = sqlc.arg(now_at)::timestamptz
WHERE tenant_key = sqlc.arg(tenant_key)
RETURNING id, tenant_key, issuer, client_id, allowed_domains, disabled,
    version, created_at, updated_at, secret_rotated_at;

-- name: SetOIDCProviderDisabled :one
UPDATE pluto_auth_oidc_providers
SET disabled = sqlc.arg(disabled)::boolean, version = version + 1,
    updated_at = sqlc.arg(now_at)::timestamptz
WHERE tenant_key = sqlc.arg(tenant_key)
RETURNING id, tenant_key, issuer, client_id, allowed_domains, disabled,
    version, created_at, updated_at, secret_rotated_at;

-- name: ResolveOIDCProviderSecret :one
SELECT id, tenant_key, issuer, client_id, sealed_secret, allowed_domains,
    disabled, version, created_at, updated_at, secret_rotated_at
FROM pluto_auth_oidc_providers WHERE tenant_key = $1;
