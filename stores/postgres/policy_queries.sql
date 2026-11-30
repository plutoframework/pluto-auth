-- name: GetTenantPolicy :one
SELECT tenant_key, sso_required, version, created_at, updated_at
FROM pluto_auth_tenant_policies WHERE tenant_key = $1;

-- name: LockTenantPolicyShared :exec
SELECT pg_advisory_xact_lock_shared(hashtextextended(
    'pluto-auth/tenant-policy/' || current_schema() || '/' ||
    sqlc.arg(tenant_key)::text, 0));

-- name: LockTenantPolicyExclusive :exec
SELECT pg_advisory_xact_lock(hashtextextended(
    'pluto-auth/tenant-policy/' || current_schema() || '/' ||
    sqlc.arg(tenant_key)::text, 0));

-- name: SetTenantSSORequired :one
INSERT INTO pluto_auth_tenant_policies
    (tenant_key, sso_required, created_at, updated_at)
VALUES (sqlc.arg(tenant_key), sqlc.arg(sso_required)::boolean,
    sqlc.arg(now_at)::timestamptz, sqlc.arg(now_at)::timestamptz)
ON CONFLICT (tenant_key) DO UPDATE
SET sso_required = EXCLUDED.sso_required,
    version = pluto_auth_tenant_policies.version + 1,
    updated_at = EXCLUDED.updated_at
RETURNING tenant_key, sso_required, version, created_at, updated_at;
