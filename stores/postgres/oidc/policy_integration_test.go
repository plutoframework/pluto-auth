package oidcpostgres

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/plutoframework/pluto-auth/methods/oidc"
	"github.com/plutoframework/pluto-auth/stores/postgres"

	"github.com/jackc/pgx/v5/pgxpool"
)

func policyDatabase(t *testing.T) *pgxpool.Pool {
	t.Helper()

	pool := providerDatabase(t)
	if _, err := pool.Exec(
		context.Background(), postgres.TenantPoliciesSchema); err != nil {
		t.Fatal(err)
	}

	return pool
}

func TestPolicyStoreSetClearAndRead(t *testing.T) {
	pool := policyDatabase(t)
	ctx := context.Background()

	store, err := NewPolicies(pool)
	if err != nil {
		t.Fatal(err)
	}

	if _, err = NewPolicies(nil); !errors.Is(err, oidc.ErrConfig) {
		t.Fatalf("nil database: %v", err)
	}

	// No row reads as the zero policy: SSO not required.
	policy, err := store.GetPolicy(ctx, "acme")
	if err != nil || policy.SSORequired || policy.Version != 0 ||
		policy.TenantKey != "acme" {
		t.Fatalf("default %+v %v", policy, err)
	}

	set, err := store.SetSSORequired(ctx, "acme", true)
	if err != nil || !set.SSORequired || set.Version != 1 ||
		set.UpdatedAt.IsZero() {
		t.Fatalf("set %+v %v", set, err)
	}

	if required, err := store.SSORequired(
		ctx, "acme"); err != nil || !required {
		t.Fatalf("read %v %v", required, err)
	}

	// Another tenant is unaffected.
	if required, err := store.SSORequired(
		ctx, "globex"); err != nil || required {
		t.Fatalf("other tenant %v %v", required, err)
	}

	cleared, err := store.SetSSORequired(ctx, "acme", false)
	if err != nil || cleared.SSORequired || cleared.Version != 2 ||
		cleared.UpdatedAt.Before(set.UpdatedAt) {
		t.Fatalf("clear %+v %v", cleared, err)
	}

	for _, key := range []string{"", "bad\x00key", strings.Repeat("k", 256)} {
		if _, err = store.SetSSORequired(
			ctx, key, true); !errors.Is(err, oidc.ErrInvalidProvider) {
			t.Fatalf("set key %q: %v", key, err)
		}

		if _, err = store.SSORequired(ctx, key); err == nil {
			t.Fatalf("invalid key %q read as not required", key)
		}
	}

	// A closed pool is an error, never "not required".
	pool.Close()

	if _, err = store.SSORequired(ctx, "acme"); err == nil {
		t.Fatal("lookup failure read as not required")
	}
}

func TestPolicyStoreConcurrentSets(t *testing.T) {
	pool := policyDatabase(t)
	ctx := context.Background()

	store, err := NewPolicies(pool)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup

	const writers = 16

	for i := range writers {
		wg.Add(1)

		go func() {
			defer wg.Done()

			if _, err := store.SetSSORequired(
				ctx, "acme", i%2 == 0); err != nil {
				t.Error(err)
			}
		}()
	}

	wg.Wait()

	policy, err := store.GetPolicy(ctx, "acme")
	if err != nil || policy.Version != writers {
		t.Fatalf("upsert lost an update: %+v %v", policy, err)
	}
}

func TestPostgresTenantAdminAuditedLifecycle(t *testing.T) {
	pool := policyDatabase(t)
	ctx := context.Background()

	providers, err := NewProviders(pool, newProtector(t))
	if err != nil {
		t.Fatal(err)
	}

	policies, err := NewPolicies(pool)
	if err != nil {
		t.Fatal(err)
	}

	var (
		mu     sync.Mutex
		events []oidc.Event
	)

	admin, err := oidc.NewTenantAdmin(oidc.TenantAdminConfig{
		Providers: providers, Policies: policies,
		Events: eventFunc(func(_ context.Context, e oidc.Event) {
			mu.Lock()
			defer mu.Unlock()

			events = append(events, e)
		}),
	})
	if err != nil {
		t.Fatal(err)
	}

	created, err := admin.CreateProvider(ctx, "admin-1", oidc.NewProvider{
		TenantKey: "acme", Issuer: "https://login.acme.example",
		ClientID: "acme-client", ClientSecret: clientSecret,
		AllowedDomains: []string{"acme.example"},
	})
	if err != nil {
		t.Fatal(err)
	}

	metadata := oidc.ProviderUpdate{
		Issuer: "https://login.acme.example", ClientID: "acme-client",
		AllowedDomains: []string{"acme.example", "acme.test"},
	}

	updated, err := admin.UpdateProvider(ctx, "admin-4", "acme", metadata)
	if err != nil || len(updated.AllowedDomains) != 2 {
		t.Fatalf("update %+v %v", updated, err)
	}

	// Failed or refused changes must not emit an event.
	if _, err = admin.UpdateProvider(
		ctx, "admin-4", "nowhere", metadata); !errors.Is(
		err, oidc.ErrProviderNotFound) {
		t.Fatalf("update of a missing provider: %v", err)
	}

	if _, err = admin.UpdateProvider(
		ctx, "", "acme", metadata); err == nil {
		t.Fatal("update without an actor succeeded")
	}

	changed := metadata
	changed.ClientID = "acme-client-2"

	if _, err = admin.UpdateProvider(
		ctx, "admin-4", "acme", changed); !errors.Is(
		err, oidc.ErrSecretRequired) {
		t.Fatalf("client change without secret: %v", err)
	}

	if _, err = admin.SetSSORequired(ctx, "admin-2", "nowhere",
		true); !errors.Is(err, oidc.ErrSSOUnavailable) {
		t.Fatalf("require without provider: %v", err)
	}

	if _, err = admin.SetSSORequired(
		ctx, "admin-2", "acme", true); err != nil {
		t.Fatal(err)
	}

	if err = admin.DeleteProvider(
		ctx, "admin-3", "acme"); !errors.Is(err, oidc.ErrSSORequiredActive) {
		t.Fatalf("delete while required: %v", err)
	}

	if _, err = admin.SetSSORequired(
		ctx, "admin-2", "acme", false); err != nil {
		t.Fatal(err)
	}

	if err = admin.DeleteProvider(ctx, "admin-3", "acme"); err != nil {
		t.Fatal(err)
	}

	if _, err = providers.GetProvider(
		ctx, "acme"); !errors.Is(err, oidc.ErrProviderNotFound) {
		t.Fatalf("provider survived delete: %v", err)
	}

	if _, err = providers.ResolveProvider(
		ctx, "acme"); !errors.Is(err, oidc.ErrProviderNotFound) {
		t.Fatalf("sealed secret survived delete: %v", err)
	}

	if err = providers.DeleteProvider(
		ctx, "acme"); !errors.Is(err, oidc.ErrProviderNotFound) {
		t.Fatalf("second delete: %v", err)
	}

	// The cleared policy row stays (version history) and is not required.
	policy, err := policies.GetPolicy(ctx, "acme")
	if err != nil || policy.SSORequired || policy.Version != 2 {
		t.Fatalf("policy %+v %v", policy, err)
	}

	want := []struct {
		kind   oidc.EventType
		actor  string
		change string
	}{
		{oidc.EventProviderCreated, "admin-1", "created"},
		{oidc.EventProviderUpdated, "admin-4", "metadata"},
		{oidc.EventSSOPolicy, "admin-2", "sso_required=true"},
		{oidc.EventSSOPolicy, "admin-2", "sso_required=false"},
		{oidc.EventProviderDeleted, "admin-3", "deleted"},
	}

	mu.Lock()
	defer mu.Unlock()

	if len(events) != len(want) {
		t.Fatalf("events %+v", events)
	}

	for i, w := range want {
		got := events[i]
		if got.Type != w.kind || got.Actor != w.actor ||
			got.Change != w.change || got.Tenant != "acme" {
			t.Fatalf("event %d: %+v", i, got)
		}
	}

	if events[0].Resource != created.ID {
		t.Fatalf("resource %q", events[0].Resource)
	}
}

type eventFunc func(context.Context, oidc.Event)

func (f eventFunc) Record(ctx context.Context, e oidc.Event) { f(ctx, e) }
