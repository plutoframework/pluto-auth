#!/usr/bin/env python3
(
    (
        "Bounded auth mutations in disposable copies; no "
        "comprehensive coverage claim."
    )
)

from pathlib import Path
import os
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
MUTATIONS = [
    (
        "original identity cancellation ignored",
        "identity.go",
        "context.AfterFunc(state.context, cancel)",
        "context.AfterFunc(context.Background(), cancel)",
        ".",
        "TestIdentityOriginalCancellationReachesActiveUse",
    ),
    (
        "identity lifetime retained",
        "identity.go",
        "s.active = false",
        "s.active = true",
        ".",
        "TestIdentityProvenanceAndLifetime",
    ),
    (
        "foreign identity issuer accepted",
        "identity.go",
        "identity.state.manager != m",
        "false",
        ".",
        "TestIdentityIssuerAndCurrentExpiry",
    ),
    (
        "bearer enabled without opt in",
        "httpauth/http.go",
        "if !t.allowBearer || len(headers) != 1 {",
        "if false && !t.allowBearer || len(headers) != 1 {",
        "./httpauth",
        "TestBearerOptInAndAmbiguousCredentials",
    ),
    (
        "absolute expiry ignored",
        "session.go",
        "now.Before(session.CreatedAt) || !now.Before(session.ExpiresAt)",
        "now.Before(session.CreatedAt)",
        ".",
        "TestSessionDeadlines",
    ),
    (
        "idle expiry ignored",
        "session.go",
        "return idle == 0 || now.Before(session.LastSeenAt.Add(idle))",
        "return true || idle == 0 || now.Before(session.LastSeenAt.Add(idle))",
        ".",
        "TestSessionDeadlines",
    ),
    (
        "rotation token retained",
        "stores/memory/store.go",
        "delete(s.sessions, digest)\n\n\treturn item.session, nil",
        (
            "// mutation: leave consumed session "
            "present\n\n\treturn item.session, nil"
        ),
        ".",
        "TestRotationSingleUse",
    ),
    (
        "untrusted origin allowed",
        "httpauth/http.go",
        "if _, trusted := t.origins[origins[0]]; !trusted {",
        "if _, trusted := t.origins[origins[0]]; false && !trusted {",
        "./httpauth",
        "TestRequireAndOrigin",
    ),
    (
        "disabled credential allowed",
        "methods/password/authenticator.go",
        "credential.Disabled ||",
        "false ||",
        "./methods/password",
        "TestSignInDecisions",
    ),
    (
        "password comparison inverted",
        "methods/password/hasher.go",
        "subtle.ConstantTimeCompare(key, parsed.key) == 1",
        "subtle.ConstantTimeCompare(key, parsed.key) != 1",
        "./methods/password",
        "TestHashRoundTrip",
    ),
    (
        "unbounded memory costs",
        "methods/password/hasher.go",
        "memory <= 256*1024",
        "memory <= ^uint32(0)",
        "./methods/password",
        "TestRejectMalformedCosts",
    ),
    (
        "unverified local password accepted",
        "methods/password/service.go",
        "!account.Verified || account.Disabled",
        "false || account.Disabled",
        "./methods/password",
        "TestServiceLifecycle",
    ),
    (
        "local password comparison ignored",
        "methods/password/service.go",
        "if !valid || lookupErr != nil ||",
        "if false && !valid || lookupErr != nil ||",
        "./methods/password",
        "TestServiceLifecycle",
    ),
    (
        "challenge purposes conflated",
        "methods/password/identifier.go",
        'string(purpose) + "\\x00" + token',
        '"\\x00" + token',
        "./methods/password",
        "TestChallengePurposeSeparation",
    ),
    (
        "credential fence ignored",
        "authentication.go",
        "session.CredentialVersion != account.Version",
        "false && session.CredentialVersion != account.Version",
        "./stores/postgres",
        "TestPostgresStaleSignInFence",
    ),
    (
        "reset session revocation omitted",
        "stores/postgres/local.go",
        "return q.DeleteSubjectSessions(ctx, id)",
        "return nil // mutation: skip revocation",
        "./stores/postgres",
        "TestPostgresLocalLifecycle",
    ),
    (
        "required factor ignored",
        "authentication.go",
        'requirement.SecondFactor && e.SecondFactor == ""',
        'false && requirement.SecondFactor && e.SecondFactor == ""',
        ".",
        "TestEvidenceRequirements",
    ),
    (
        "freshness ignored",
        "authentication.go",
        "!now.Before(e.PrimaryAt.Add(requirement.MaxAge))",
        "false && !now.Before(e.PrimaryAt.Add(requirement.MaxAge))",
        ".",
        "TestAuthenticatedRotationPreservesFreshness",
    ),
    (
        "rotation loses authentication time",
        "manager.go",
        "session.Authentication,",
        "Evidence{},",
        ".",
        "TestAuthenticatedRotationPreservesFreshness",
    ),
    (
        "legacy issuance ignores factor policy",
        "authentication.go",
        "session.Authentication.IsZero() && !account.SecondFactorRequired",
        "session.Authentication.IsZero()",
        "./stores/postgres",
        "TestPostgresAuthenticationEvidenceAndRequiredFactor",
    ),
    (
        "expired ceremony accepts factor",
        "ceremony.go",
        "!now.Before(c.expires)",
        "false && !now.Before(c.expires)",
        ".",
        "TestCeremonyRequiresVerifiedPrimaryAndFactor",
    ),
    (
        "database issuance deadline ignored",
        "stores/postgres/internal/db/local_queries.sql.go",
        "clock_timestamp() < $8::timestamptz",
        "true",
        "./stores/postgres",
        "TestPostgresExpiredIssuanceRollsBackSession",
    ),
    (
        "OIDC nonce binding ignored",
        "methods/oidc/client.go",
        "[]byte(verified.Nonce),",
        "[]byte(tx.Nonce),",
        "./methods/oidc",
        "TestCodeFlow",
    ),
    (
        "OIDC multi-audience authorized party ignored",
        "methods/oidc/client.go",
        "len(verified.Audience) > 1",
        "false && len(verified.Audience) > 1",
        "./methods/oidc",
        "TestCodeFlow",
    ),
    (
        "OIDC stored issuer binding ignored",
        "methods/oidc/client.go",
        "tx.Issuer != c.issuer ||",
        "false && tx.Issuer != c.issuer ||",
        "./methods/oidc",
        "TestCodeFlow",
    ),
    (
        "OIDC callback browser binding ignored in SQL",
        "stores/postgres/internal/db/oidc_queries.sql.go",
        "AND browser_digest = $2",
        "AND ($2::bytea IS NOT NULL)",
        "./stores/postgres/oidc",
        "TestEncryptedTransactions",
    ),
    (
        "OIDC pending capacity ignored",
        "stores/postgres/internal/db/oidc_queries.sql.go",
        "< $5::bigint",
        "< $5::bigint + 100",
        "./stores/postgres/oidc",
        "TestEncryptedTransactions",
    ),
    (
        "OIDC begin Origin guard removed",
        "methods/oidc/oidchttp/http.go",
        "transport.Guard(mux)",
        "mux",
        "./stores/postgres/oidc",
        "TestBrowserSignInAndAccountFence",
    ),
    (
        "atomic TOTP counter ignored",
        "stores/postgres/totp/commit.go",
        "c.Step <= f.LastStep",
        "c.Step < f.LastStep",
        "./stores/postgres/totp",
        "TestAtomicTOTPCounterAcrossActions",
    ),
    (
        "TOTP replay counter ignored",
        "methods/totp/totp.go",
        "step > last",
        "step >= last",
        "./methods/totp",
        "TestVectorsAndWindow",
    ),
    (
        "TOTP browser binding ignored",
        "stores/postgres/totp/store.go",
        "p.browser_digest=$2",
        "($2::bytea IS NOT NULL)",
        "./stores/postgres/totp",
        "TestNativeSignInReplayAndRecovery",
    ),
    (
        "recovery code retained",
        "stores/postgres/totp/commit.go",
        (
            "DELETE FROM pluto_auth_totp_recovery\n     WHERE "
            "account_id=$1 AND digest=$2"
        ),
        (
            "SELECT digest FROM pluto_auth_totp_recovery\n    "
            " WHERE account_id=$1 AND digest=$2"
        ),
        "./stores/postgres/totp",
        "TestNativeSignInReplayAndRecovery",
    ),
    (
        "refresh reuse not detected",
        "stores/memory/device.go",
        "if token.used {",
        "if false && token.used {",
        "./device/devicehttp",
        "TestRefreshRotationAndReuseRevokesFamily",
    ),
    (
        "rotation keeps prior access token",
        "stores/memory/device.go",
        "if access.grant == grant.ID {",
        "if false && access.grant == grant.ID {",
        "./device/devicehttp",
        "TestRefreshRotationAndReuseRevokesFamily",
    ),
    (
        "refresh may widen scopes",
        "stores/memory/device.go",
        "for _, scope := range rotation.Narrow {\n\t\tif !slices.Contains(",
        "for _, scope := range rotation.Narrow {\n\t\tif false && !slices.Contains(",
        "./device/devicehttp",
        "TestRefreshNarrowsButNeverWidens",
    ),
    (
        "store decision may widen scopes",
        "stores/memory/device.go",
        "if !slices.Contains(authorization.Scopes, scope) {",
        "if false && !slices.Contains(authorization.Scopes, scope) {",
        "./stores/memory",
        "TestDeviceStoreRefusesWidenedDecision",
    ),
    (
        "polling not rate limited",
        "stores/memory/device.go",
        "now.Before(authorization.LastPolled.Add(authorization.Interval))",
        "false",
        "./device/devicehttp",
        "TestPollingIsRateLimited",
    ),
    (
        "delegate may approve",
        "device/service.go",
        "if _, delegated := identity.Delegation(); delegated {",
        "if false {",
        "./device/devicehttp",
        "TestDelegateCannotApproveOrManage",
    ),
    (
        "approve without Origin guard",
        "device/devicehttp/handler.go",
        "config.Transport.Guard(config.Transport.RequireIdentity(next))",
        "config.Transport.RequireIdentity(next)",
        "./device/devicehttp",
        "TestApproveNeedsTrustedOriginAndSession",
    ),
    (
        "code not bound to client",
        "stores/memory/device.go",
        "authorization.ClientID != redemption.ClientID",
        "false",
        "./device/devicehttp",
        "TestClientBinding",
    ),
    (
        "revocation does not revoke family",
        "stores/memory/device.go",
        "grant.RevokedAt = now",
        "_ = now",
        "./device/devicehttp",
        "TestRevocation",
    ),
    (
        "user code lookups not rate limited",
        "device/service.go",
        'if err := s.config.Limiter.Allow(ctx, "device:"+subject); err != nil {',
        'if err := error(nil); err != nil {',
        "./device/devicehttp",
        "TestOwnerLookupsAreRateLimited",
    ),
    (
        "factor Origin guard removed",
        "methods/totp/totphttp/http.go",
        "transport.Guard(mux)",
        "mux",
        "./methods/totp/totphttp",
        "TestDeniedRequests",
    ),
    (
        "integration rotation keeps old secret",
        "stores/memory/integration.go",
        "\tdelete(s.byDigest, record.digest)\n\n\trecord.digest = digest",
        "\trecord.digest = digest",
        ".",
        "TestIntegrationRevokeAndRotate",
    ),
    (
        "integration revoke is a no-op",
        "stores/memory/integration.go",
        "\trecord.revoked = true\n\tdelete(s.byDigest, record.digest)",
        "\t_ = record",
        ".",
        "TestIntegrationRevokeAndRotate",
    ),
    (
        "integration rotation revives revoked token",
        "stores/memory/integration.go",
        "if !exists || record.revoked {\n\t\treturn auth.IntegrationToken{}, "
        "auth.ErrNotFound\n\t}\n\n\tif _, taken",
        "if !exists {\n\t\treturn auth.IntegrationToken{}, "
        "auth.ErrNotFound\n\t}\n\n\tif _, taken",
        ".",
        "TestIntegrationRevokeAndRotate",
    ),
    (
        "integration unknown token not an auth failure",
        "integration.go",
        "if errors.Is(err, ErrNotFound) {\n\t\treturn ServiceIdentity{}, "
        "ErrUnauthenticated",
        "if false && errors.Is(err, ErrNotFound) {\n\t\treturn "
        "ServiceIdentity{}, ErrUnauthenticated",
        ".",
        "TestIntegrationValidationAndCancellation",
    ),
    (
        "service auth accepts session cookie alongside bearer",
        "httpauth/service.go",
        "if cookie.Name == CookieName {",
        "if false && cookie.Name == CookieName {",
        "./httpauth",
        "TestRequireServiceResolvesServiceIdentity",
    ),
    (
        "postgres integration lookup ignores revocation",
        "stores/postgres/internal/db/integration_queries.sql.go",
        "WHERE token_digest = $1 AND revoked_at IS NULL",
        "WHERE token_digest = $1",
        "./stores/postgres",
        "TestIntegrationIssueLookupRotateRevoke",
    ),
    (
        "postgres integration rotation revives revoked token",
        "stores/postgres/internal/db/integration_queries.sql.go",
        "WHERE id = $1 AND revoked_at IS NULL\nRETURNING",
        "WHERE id = $1\nRETURNING",
        "./stores/postgres",
        "TestIntegrationIssueLookupRotateRevoke",
    ),
    (
        "tenant ceremony binding ignored",
        "methods/oidc/tenant_verify.go",
        "if tx.TenantKey != tenant || tx.ProviderID != provider {",
        "if false && (tx.TenantKey != tenant ||\n\t\ttx.ProviderID != provider) {",
        "./methods/oidc",
        "TestCeremonyCannotCrossTenants",
    ),
    (
        "tenant provider record binding ignored",
        "methods/oidc/tenant_verify.go",
        "if tx.TenantKey != tenant || tx.ProviderID != provider {",
        "if tx.TenantKey != tenant || (false &&\n\t\ttx.ProviderID != provider) {",
        "./methods/oidc",
        "TestCeremonyBindsProviderRecord",
    ),
    (
        "tenant email domain check ignored",
        "methods/oidc/tenant_verify.go",
        "\tif !slices.Contains(\n\t\tc.binding.domains,",
        "\tif false && !slices.Contains(\n\t\tc.binding.domains,",
        "./methods/oidc",
        "TestEmailDomainEnforced",
    ),
    (
        "tenant unverified email accepted",
        "methods/oidc/tenant_verify.go",
        "verified.Claims(&claims) != nil || !claims.Verified",
        "verified.Claims(&claims) != nil",
        "./methods/oidc",
        "TestEmailDomainEnforced",
    ),
    (
        "disabled tenant provider accepted",
        "methods/oidc/tenant.go",
        "if creds.Disabled {",
        "if false && creds.Disabled {",
        "./methods/oidc",
        "TestDisabledProviderBlocksSignIn",
    ),
    (
        "tenant provider not rechecked after exchange",
        "methods/oidc/tenant.go",
        "current, err := s.resolve(ctx, tenantKey)",
        "current, err := creds, error(nil)",
        "./methods/oidc",
        "TestDisableDuringExchangeBlocksSession",
    ),
    (
        "secret rotation keeps the old sealed value",
        "methods/oidc/memory_providers.go",
        "\n\trecord.sealed, record.SecretRotatedAt = sealed, now\n",
        "\n\t_ = sealed\n\trecord.SecretRotatedAt = now\n",
        "./methods/oidc",
        "TestRotatedSecretUsedForNextExchange",
    ),
    (
        "issuer change keeps the old client secret",
        "methods/oidc/memory_providers.go",
        "if sealed == nil && (update.Issuer != record.Issuer ||",
        "if false && (update.Issuer != record.Issuer ||",
        "./methods/oidc",
        "TestProviderAdminLifecycle",
    ),
    (
        "postgres issuer change keeps the old client secret",
        "stores/postgres/internal/db/provider_queries.sql.go",
        "AND ($4::bytea IS NOT NULL",
        "AND (true",
        "./stores/postgres/oidc",
        "TestProviderStoreAdministration",
    ),
    (
        "postgres secret rotation does not replace the sealed value",
        "stores/postgres/internal/db/provider_queries.sql.go",
        "SET sealed_secret = $1,",
        "SET sealed_secret = sealed_secret,",
        "./stores/postgres/oidc",
        "TestProviderStoreSealsAndNeverReturnsSecrets",
    ),
    (
        'SSO-required password sign-in allowed',
        'methods/password/signin_gate.go',
        'if g.exempt == nil || !g.exempt(ctx, subject, tenant) {',
        'if false && (g.exempt == nil || !g.exempt(ctx, subject, tenant)) {',
        './methods/password',
        'TestGateRefusesSSORequiredMember',
    ),
    (
        'sign-in policy lookup fails open',
        'methods/password/signin_gate.go',
        '\t\tif err != nil {\n\t\t\treturn nil, ErrPolicyUnavailable\n\t\t}\n\n\t\tif !required {',
        '\t\tif false && err != nil {\n\t\t\treturn nil, ErrPolicyUnavailable\n\t\t}\n\n\t\tif !required {',
        './methods/password',
        'TestGateFailsClosedOnLookupError',
    ),
    (
        'missing exemption predicate exempts everyone',
        'methods/password/signin_gate.go',
        'if g.exempt == nil || !g.exempt(ctx, subject, tenant) {',
        'if g.exempt != nil && !g.exempt(ctx, subject, tenant) {',
        './methods/password',
        'TestGateWithoutPredicateExemptsNobody',
    ),
    (
        'exempted sign-in not recorded',
        'methods/password/signin_gate.go',
        'for _, tenant := range tenants {\n\t\tg.events.Record(',
        'for _, tenant := range tenants[:0] {\n\t\tg.events.Record(',
        './methods/password',
        'TestGateExemptionRecordsEvent',
    ),
    (
        'sign-in gate skipped in service',
        'methods/password/service.go',
        'if err = s.gate.Verify(ctx, account.ID); err != nil {\n\t\t\treturn Account{}, gateResult(',
        'if err = s.gate.Verify(ctx, account.ID); false && err != nil {\n\t\t\treturn Account{}, gateResult(',
        './methods/password',
        'TestGateRefusesSSORequiredMember',
    ),
    (
        'recovery gate skipped',
        'methods/password/service.go',
        'return s.gate.Verify(ctx, account.ID) == nil, nil',
        '_ = account\n\n\treturn true, nil',
        './methods/password',
        'TestGateDeniesRecoveryAndReset',
    ),
    (
        'gate decision reads no tenant policy',
        'methods/password/signin_gate.go',
        'for _, tenant := range tenants {\n\t\trequired, err :=',
        'for _, tenant := range tenants[:0] {\n\t\trequired, err :=',
        './methods/password',
        'TestGatePolicyChangeDuringIssuanceCreatesNoSession',
    ),
    (
        'rotation re-gated like a fresh sign-in',
        'methods/password/signin_gate.go',
        '\trotation := !session.Authentication.IsZero() &&',
        '\trotation := false && !session.Authentication.IsZero() &&',
        './methods/password',
        'TestGateRotationIsNotRegated',
    ),
    (
        'service accepts a store enforcing a different gate',
        'methods/password/service.go',
        'if !ok || gated.IssuanceGate() != config.SignInGate {',
        'if !ok || gated.IssuanceGate() == nil {',
        './methods/password',
        'TestServiceRequiresFencedStoreForGate',
    ),
    (
        'store session fence skipped',
        'stores/postgres/local_sessions.go',
        'if err := admission.Admit(ctx, q); err != nil {',
        'if err := admission.Admit(ctx, q); false && err != nil {',
        './stores/postgres',
        'TestPostgresPolicyCommittedAfterEarlyCheckCreatesNoSession',
    ),
    (
        'store reset fence skipped',
        'stores/postgres/local.go',
        'if err := admission.Admit(ctx, q); err != nil {',
        'if err := admission.Admit(ctx, q); false && err != nil {',
        './stores/postgres',
        'TestPostgresResetRefusedInsideFence',
    ),
    (
        'second-factor commit fence skipped',
        'stores/postgres/totp/commit.go',
        'if err := admission.Admit(ctx, q); err != nil {',
        'if err := admission.Admit(ctx, q); false && err != nil {',
        './stores/postgres/totp',
        'TestSSOPolicyCommittedMidCeremonyDeniesSecondFactorSession',
    ),
    (
        'policy writer skips the exclusive tenant lock',
        'stores/postgres/oidc/policy_store.go',
        'queries.LockTenantPolicyExclusive(ctx, tenantKey)',
        'queries.LockTenantPolicyShared(ctx, tenantKey)',
        './stores/postgres/oidc',
        'TestPolicyWriteWaitsForInFlightIssuance',
    ),
    (
        'policy change event dropped',
        'methods/oidc/tenant_admin.go',
        'a.record(ctx, EventSSOPolicy, actor, policy.TenantKey, providerID, change)',
        '_, _ = providerID, change',
        './methods/oidc',
        'TestTenantAdminEmitsEventsWithActorAndTenant',
    ),
    (
        'SSO required without enabled provider',
        'methods/oidc/tenant_admin.go',
        'if err != nil || provider.Disabled {',
        'if false && (err != nil || provider.Disabled) {',
        './methods/oidc',
        'TestTenantAdminPolicyLifecycleAndLockoutGuards',
    ),
    (
        'policy clear ignored in SQL',
        'stores/postgres/internal/db/policy_queries.sql.go',
        'SET sso_required = EXCLUDED.sso_required,',
        'SET sso_required = pluto_auth_tenant_policies.sso_required,',
        './stores/postgres/oidc',
        'TestPolicyStoreSetClearAndRead',
    ),
]


def execute(args, cwd, timeout):
    return subprocess.run(
        args,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def main():
    if not os.environ.get("PLUTO_AUTH_TEST_DATABASE_URL"):
        raise SystemExit(
            (
                "Set PLUTO_AUTH_TEST_DATABASE_URL to a "
                "disposable DB; SQL mutants must run"
            )
        )
    baseline = execute(["./scripts/test.sh"], ROOT, 120)
    if baseline.returncode:
        raise SystemExit(baseline.stdout + baseline.stderr)

    counts = dict.fromkeys(["killed", "survived", "invalid", "timed-out"], 0)
    for name, filename, before, after, package, test in MUTATIONS:
        with tempfile.TemporaryDirectory(
            prefix="pluto-auth-mutation-"
        ) as temporary:
            checkout = Path(temporary) / "library"
            shutil.copytree(
                ROOT,
                checkout,
                ignore=shutil.ignore_patterns(
                    ".git", "bin", "*.test", "coverage.*"
                ),
            )
            path = checkout / filename
            content = path.read_text()
            if content.count(before) != 1:
                raise SystemExit(f"Mutation target drifted: {name}")
            path.write_text(content.replace(before, after, 1))
            output = ""
            try:
                binary = Path(temporary) / "mutant.test"
                built = execute(
                    ["go", "test", "-c", "-o", str(binary), package],
                    checkout,
                    60,
                )
                if built.returncode:
                    outcome = "invalid"
                    output = built.stdout + built.stderr
                else:
                    run = execute(
                        [
                            str(binary),
                            "-test.run",
                            f"^{test}$",
                            "-test.timeout",
                            "15s",
                        ],
                        checkout,
                        20,
                    )
                    output = run.stdout + run.stderr
                    if "test timed out" in output:
                        outcome = "timed-out"
                    elif run.returncode:
                        outcome = "killed"
                    else:
                        outcome = "survived"
            except subprocess.TimeoutExpired:
                outcome = "timed-out"
            counts[outcome] += 1
            print(f"{outcome}: {name}", flush=True)
            if outcome != "killed":
                print(output, flush=True)

    print(counts)
    raise SystemExit(0 if counts["killed"    (
        'fence skips the membership re-read',
        'methods/password/signin_gate.go',
        'current, err := g.Memberships(ctx, subject)',
        'current, err := early, error(nil)',
        './methods/password',
        'TestGateMembershipAddedBeforeCommitCreatesNoSession',
    ),
    (
        'fence skips the membership re-read (reset)',
        'methods/password/signin_gate.go',
        'current, err := g.Memberships(ctx, subject)',
        'current, err := early, error(nil)',
        './methods/password',
        'TestGateResetRefusedForLateMember',
    ),
    (
        'fence ignores tenants added by the re-read',
        'methods/password/signin_gate.go',
        'more, err := g.Admit(ctx, subject, added, policies)',
        'more, err := g.Admit(ctx, subject, added[:0], policies)',
        './methods/password',
        'TestGateMembershipAddedBeforeCommitCreatesNoSession',
    ),
    (
        'store fence skips the membership re-read',
        'methods/password/signin_gate.go',
        'current, err := g.Memberships(ctx, subject)',
        'current, err := early, error(nil)',
        './stores/postgres',
        'TestPostgresMembershipAddedAfterEarlyReadCreatesNoSession',
    ),
    (
        'store reset fence skips the membership re-read',
        'methods/password/signin_gate.go',
        'current, err := g.Memberships(ctx, subject)',
        'current, err := early, error(nil)',
        './stores/postgres',
        'TestPostgresMembershipAddedAfterEarlyReadDeniesReset',
    ),
    (
        'second-factor fence skips the membership re-read',
        'methods/password/signin_gate.go',
        'current, err := g.Memberships(ctx, subject)',
        'current, err := early, error(nil)',
        './stores/postgres/totp',
        'TestSSOMembershipAddedMidCommitDeniesSecondFactorSession',
    ),
    (
        'fence deadline never expires',
        'methods/password/signin_gate.go',
        'context.WithTimeout(ctx, g.timeout)\n\tdefer cancel()\n\n\texempted, err',
        'context.WithTimeout(ctx, time.Hour)\n\tdefer cancel()\n\n\texempted, err',
        './methods/password',
        'TestGateBlockedDirectoryInsideFenceDeniesAndReleasesLocks',
    ),
] == len(MUTATIONS) else 1)


if __name__ == "__main__":
    main()
