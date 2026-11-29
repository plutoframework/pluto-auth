package oidc

import (
	"context"
	"errors"
	"testing"
)

func TestTenantsSignInIndependently(t *testing.T) {
	rig := newRig(t)
	ctx := context.Background()

	for tenant, p := range map[string]*idp{"tenant-a": rig.a, "tenant-b": rig.b} {
		state := rig.begin(t, tenant, p)

		issued, err := rig.service.SignIn(
			ctx, tenant, state, testBrowser, "code")
		if err != nil {
			t.Fatalf("%s: %v", tenant, err)
		}

		if issued.Token == "" {
			t.Fatalf("%s: no session issued", tenant)
		}

		if p.count() != 1 {
			t.Fatalf("%s: provider exchanges %d", tenant, p.count())
		}

		issuer, err := rig.service.Issuer(ctx, tenant)
		if err != nil || issuer != p.issuer() {
			t.Fatalf("%s: issuer %q %v", tenant, issuer, err)
		}
	}

	if rig.a.count() != 1 || rig.b.count() != 1 {
		t.Fatal("tenants used each other's provider")
	}
}

func TestCeremonyCannotCrossTenants(t *testing.T) {
	rig := newRig(t)
	ctx := context.Background()

	state := rig.begin(t, "tenant-a", rig.b)

	_, err := rig.service.SignIn(ctx, "tenant-b", state, testBrowser, "code")
	if !errors.Is(err, ErrTenantMismatch) || !errors.Is(err, ErrDenied) {
		t.Fatalf("expected ErrTenantMismatch, got %v", err)
	}

	if rig.b.count() != 0 || rig.a.count() != 0 {
		t.Fatal("exchanged a code for a cross-tenant ceremony")
	}

	// The ceremony was consumed, so tenant A cannot redeem it afterwards.
	if _, err = rig.service.SignIn(
		ctx, "tenant-a", state, testBrowser, "code"); err == nil {
		t.Fatal("redeemed a consumed ceremony")
	}
}

func TestCeremonyBindsProviderRecord(t *testing.T) {
	rig := newRig(t)
	ctx := context.Background()

	state := rig.begin(t, "tenant-a", rig.a)

	rig.store.mu.Lock()

	tx := rig.store.txs[state]
	rig.store.mu.Unlock()

	if tx.TenantKey != "tenant-a" || tx.ProviderID == "" {
		t.Fatalf("ceremony not bound: %+v", tx)
	}

	// Recreated provider for the same tenant has a new record id.
	if _, err := rig.providers.DisableProvider(ctx, "tenant-a"); err != nil {
		t.Fatal(err)
	}

	rig.providers.mu.Lock()

	rig.providers.records["tenant-a"].ID = "oidcp_replaced"
	rig.providers.records["tenant-a"].Disabled = false
	rig.providers.mu.Unlock()

	_, err := rig.service.SignIn(ctx, "tenant-a", state, testBrowser, "code")
	if !errors.Is(err, ErrTenantMismatch) || rig.a.count() != 0 {
		t.Fatalf("redeemed under a different provider record: %v", err)
	}
}

func TestEnvironmentClientRejectsTenantCeremony(t *testing.T) {
	rig := newRig(t)
	ctx := context.Background()

	state := rig.begin(t, "tenant-a", rig.a)

	rig.store.mu.Lock()

	tx := rig.store.txs[state]
	rig.store.mu.Unlock()

	client := &Client{
		issuer: rig.a.issuer(), clock: rig.service.config.Clock,
		transactions: rig.store,
	}

	if _, err := client.Complete(
		ctx,
		tx.State,
		testBrowser,
		"code",
	); !errors.Is(err, ErrTenantMismatch) {
		t.Fatalf("environment client accepted tenant ceremony: %v", err)
	}
}

func TestForeignIDTokenRejected(t *testing.T) {
	ctx := context.Background()

	t.Run("issuer", func(t *testing.T) {
		rig := newRig(t)

		// Tenant B's token endpoint returns a token tenant A's provider signed
		// for tenant A's client: different issuer and audience.
		rig.b.rawToken = func() string {
			rig.a.nonce = rig.b.nonce

			return rig.a.token()
		}
		state := rig.begin(t, "tenant-b", rig.b)

		_, err := rig.service.SignIn(ctx, "tenant-b", state, testBrowser, "c")
		if !errors.Is(err, ErrIssuerMismatch) {
			t.Fatalf("expected ErrIssuerMismatch, got %v", err)
		}
	})

	t.Run("audience", func(t *testing.T) {
		rig := newRig(t)

		// Correct issuer, but minted for tenant A's client.
		rig.b.audience = "client-a"
		state := rig.begin(t, "tenant-b", rig.b)

		_, err := rig.service.SignIn(ctx, "tenant-b", state, testBrowser, "c")
		if !errors.Is(err, ErrAudienceMismatch) {
			t.Fatalf("expected ErrAudienceMismatch, got %v", err)
		}
	})

	t.Run("multi-audience", func(t *testing.T) {
		rig := newRig(t)
		rig.b.audience = []string{"client-a", "client-c"}
		state := rig.begin(t, "tenant-b", rig.b)

		_, err := rig.service.SignIn(ctx, "tenant-b", state, testBrowser, "c")
		if !errors.Is(err, ErrAudienceMismatch) {
			t.Fatalf("expected ErrAudienceMismatch, got %v", err)
		}
	})

	t.Run("claimed issuer", func(t *testing.T) {
		rig := newRig(t)
		rig.b.issuerOvr = rig.a.issuer()
		state := rig.begin(t, "tenant-b", rig.b)

		_, err := rig.service.SignIn(ctx, "tenant-b", state, testBrowser, "c")
		if !errors.Is(err, ErrIssuerMismatch) {
			t.Fatalf("expected ErrIssuerMismatch, got %v", err)
		}
	})
}

func TestEmailDomainEnforced(t *testing.T) {
	ctx := context.Background()

	for name, mutate := range map[string]func(*idp){
		"other domain":    func(p *idp) { p.email = "eve@evil.example" },
		"subdomain":       func(p *idp) { p.email = "eve@sub.b.example" },
		"unverified":      func(p *idp) { p.verified = false },
		"missing email":   func(p *idp) { p.email = "" },
		"suffix trick":    func(p *idp) { p.email = "eve@evilb.example" },
		"two at signs":    func(p *idp) { p.email = "b@evil.example@b.example" },
		"no local part":   func(p *idp) { p.email = "@b.example" },
		"other tenant ok": func(p *idp) { p.email = "ann@a.example" },
	} {
		t.Run(name, func(t *testing.T) {
			rig := newRig(t)
			mutate(rig.b)

			state := rig.begin(t, "tenant-b", rig.b)

			_, err := rig.service.SignIn(
				ctx, "tenant-b", state, testBrowser, "c")
			if !errors.Is(err, ErrDomainNotAllowed) {
				t.Fatalf("expected ErrDomainNotAllowed, got %v", err)
			}
		})
	}

	t.Run("case-insensitive match", func(t *testing.T) {
		rig := newRig(t)
		rig.b.email = "Bob@B.Example"

		state := rig.begin(t, "tenant-b", rig.b)
		if _, err := rig.service.SignIn(
			ctx, "tenant-b", state, testBrowser, "c"); err != nil {
			t.Fatal(err)
		}
	})
}

func TestDisabledProviderBlocksSignIn(t *testing.T) {
	rig := newRig(t)
	ctx := context.Background()

	if _, err := rig.providers.DisableProvider(ctx, "tenant-a"); err != nil {
		t.Fatal(err)
	}

	if _, err := rig.service.Begin(
		ctx, "tenant-a", testBrowser); !errors.Is(err, ErrProviderDisabled) {
		t.Fatalf("begin on disabled provider: %v", err)
	}

	// Tenant B is unaffected.
	state := rig.begin(t, "tenant-b", rig.b)
	if _, err := rig.service.SignIn(
		ctx, "tenant-b", state, testBrowser, "c"); err != nil {
		t.Fatal(err)
	}

	// Disabled between begin and callback.
	if _, err := rig.providers.EnableProvider(ctx, "tenant-a"); err != nil {
		t.Fatal(err)
	}

	state = rig.begin(t, "tenant-a", rig.a)
	if _, err := rig.providers.DisableProvider(ctx, "tenant-a"); err != nil {
		t.Fatal(err)
	}

	if _, err := rig.service.SignIn(
		ctx,
		"tenant-a",
		state,
		testBrowser,
		"c",
	); !errors.Is(err, ErrProviderDisabled) ||
		rig.a.count() != 0 {
		t.Fatalf("completed on disabled provider: %v", err)
	}
}

func TestDisableDuringExchangeBlocksSession(t *testing.T) {
	rig := newRig(t)
	ctx := context.Background()
	state := rig.begin(t, "tenant-a", rig.a)

	rig.a.rawToken = func() string {

		// Called inside the provider exchange.
		rig.a.mu.Unlock()

		_, err := rig.providers.DisableProvider(ctx, "tenant-a")
		rig.a.mu.Lock()

		if err != nil {
			t.Error(err)
		}

		return rig.a.token()
	}

	if _, err := rig.service.SignIn(
		ctx,
		"tenant-a",
		state,
		testBrowser,
		"c",
	); !errors.Is(err, ErrProviderDisabled) {
		t.Fatalf("issued a session after disable: %v", err)
	}
}

func TestUnknownTenantRejected(t *testing.T) {
	rig := newRig(t)
	ctx := context.Background()

	for _, tenant := range []string{"nobody", "", "tenant-a\x00", "Tenant-A"} {
		if _, err := rig.service.Begin(
			ctx, tenant, testBrowser); !errors.Is(err, ErrTenantUnavailable) {
			t.Fatalf("tenant %q: %v", tenant, err)
		}
	}
}

func TestRotatedSecretUsedForNextExchange(t *testing.T) {
	rig := newRig(t)
	ctx := context.Background()

	state := rig.begin(t, "tenant-a", rig.a)
	if _, err := rig.service.SignIn(
		ctx, "tenant-a", state, testBrowser, "c"); err != nil {
		t.Fatal(err)
	}

	if rig.a.basic != "secret-for-client-a" {
		t.Fatalf("exchange used %q", rig.a.basic)
	}

	if _, err := rig.providers.RotateProviderSecret(
		ctx, "tenant-a", "rotated-secret-value"); err != nil {
		t.Fatal(err)
	}

	state = rig.begin(t, "tenant-a", rig.a)
	if _, err := rig.service.SignIn(
		ctx, "tenant-a", state, testBrowser, "c"); err != nil {
		t.Fatal(err)
	}

	if rig.a.basic != "rotated-secret-value" {
		t.Fatalf("exchange used stale secret %q", rig.a.basic)
	}
}

func TestTenantServiceConfig(t *testing.T) {
	if _, err := NewTenantService(TenantConfig{}); !errors.Is(err, ErrConfig) {
		t.Fatalf("accepted empty config: %v", err)
	}
}
