-- Optional per-tenant sign-in policy. Apply explicitly, never at startup. It
-- is stored next to migration 007's provider table under the same application
-- tenant key but is a separate table with no foreign keys, so a policy can be
-- read without touching a sealed secret and clearing it never deletes a
-- provider. A tenant with no row has no policy: SSO is not required.
CREATE TABLE pluto_auth_tenant_policies (
    tenant_key text PRIMARY KEY
        CHECK (tenant_key <> '' AND octet_length(tenant_key) <= 255),
    sso_required boolean NOT NULL DEFAULT false,
    version bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL
);
