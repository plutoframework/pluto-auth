package oidc

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

type eventLog struct {
	mu     sync.Mutex
	events []Event
}

func (l *eventLog) Record(_ context.Context, event Event) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.events = append(l.events, event)
}

func (l *eventLog) take() []Event {
	l.mu.Lock()
	defer l.mu.Unlock()

	out := l.events
	l.events = nil

	return out
}

func newAdmin(t *testing.T) (*TenantAdmin, *MemoryPolicies, *eventLog) {
	t.Helper()

	policies := NewMemoryPolicies(nil)
	log := &eventLog{}

	admin, err := NewTenantAdmin(TenantAdminConfig{
		Providers: newProviders(t), Policies: policies, Events: log,
	})
	if err != nil {
		t.Fatal(err)
	}

	return admin, policies, log
}

func TestTenantAdminRequiresCollaborators(t *testing.T) {
	providers, policies := newProviders(t), NewMemoryPolicies(nil)

	for _, config := range []TenantAdminConfig{
		{},
		{Providers: providers, Policies: policies},
		{Providers: providers, Events: &eventLog{}},
		{Policies: policies, Events: &eventLog{}},
	} {
		if _, err := NewTenantAdmin(config); !errors.Is(err, ErrConfig) {
			t.Fatalf("incomplete admin accepted: %v", err)
		}
	}
}

func TestTenantAdminEmitsEventsWithActorAndTenant(t *testing.T) {
	ctx := context.Background()
	admin, _, log := newAdmin(t)

	created, err := admin.CreateProvider(ctx, "admin-1", validProvider())
	if err != nil {
		t.Fatal(err)
	}

	update := ProviderUpdate{
		Issuer: created.Issuer, ClientID: created.ClientID,
		AllowedDomains: []string{"new.example"},
	}

	steps := []struct {
		kind   EventType
		change string
		run    func() error
	}{
		{EventProviderUpdated, "metadata", func() error {
			_, err := admin.UpdateProvider(ctx, "admin-2", "acme", update)

			return err
		}},
		{EventProviderUpdated, "secret_rotated", func() error {
			_, err := admin.RotateProviderSecret(
				ctx, "admin-2", "acme", "rotated-secret-value")

			return err
		}},
		{EventProviderUpdated, "disabled", func() error {
			_, err := admin.DisableProvider(ctx, "admin-2", "acme")

			return err
		}},
		{EventProviderUpdated, "enabled", func() error {
			_, err := admin.EnableProvider(ctx, "admin-2", "acme")

			return err
		}},
		{EventSSOPolicy, "sso_required=true", func() error {
			_, err := admin.SetSSORequired(ctx, "admin-3", "acme", true)

			return err
		}},
		{EventSSOPolicy, "sso_required=false", func() error {
			_, err := admin.SetSSORequired(ctx, "admin-3", "acme", false)

			return err
		}},
		{EventProviderDeleted, "deleted", func() error {
			return admin.DeleteProvider(ctx, "admin-4", "acme")
		}},
	}

	first := log.take()
	if len(first) != 1 || first[0].Type != EventProviderCreated ||
		first[0].Actor != "admin-1" || first[0].Tenant != "acme" ||
		first[0].Resource != created.ID || first[0].Time.IsZero() {
		t.Fatalf("create event: %+v", first)
	}

	actors := map[EventType]string{
		EventProviderUpdated: "admin-2", EventSSOPolicy: "admin-3",
		EventProviderDeleted: "admin-4",
	}

	for _, step := range steps {
		if err = step.run(); err != nil {
			t.Fatalf("%s: %v", step.change, err)
		}

		events := log.take()
		if len(events) != 1 {
			t.Fatalf("%s: events %+v", step.change, events)
		}

		got := events[0]
		if got.Type != step.kind || got.Change != step.change ||
			got.Actor != actors[step.kind] || got.Tenant != "acme" {
			t.Fatalf("%s: event %+v", step.change, got)
		}

		if strings.Contains(got.Change, secretValue) {
			t.Fatal("event leaked a secret")
		}
	}
}

func TestTenantAdminEmitsNothingOnFailure(t *testing.T) {
	ctx := context.Background()
	admin, _, log := newAdmin(t)

	if _, err := admin.CreateProvider(
		ctx, "", validProvider()); !errors.Is(err, ErrActorRequired) {
		t.Fatalf("missing actor: %v", err)
	}

	if _, err := admin.CreateProvider(
		ctx, "admin\n", validProvider()); !errors.Is(err, ErrActorRequired) {
		t.Fatalf("control character actor: %v", err)
	}

	if _, err := admin.CreateProvider(
		ctx, "admin-1", NewProvider{}); err == nil {
		t.Fatal("invalid provider accepted")
	}

	if _, err := admin.DisableProvider(
		ctx, "admin-1", "missing"); !errors.Is(err, ErrProviderNotFound) {
		t.Fatalf("unknown tenant: %v", err)
	}

	if err := admin.DeleteProvider(
		ctx, "admin-1", "missing"); !errors.Is(err, ErrProviderNotFound) {
		t.Fatalf("unknown tenant delete: %v", err)
	}

	if _, err := admin.SetSSORequired(
		ctx, "", "acme", false); !errors.Is(err, ErrActorRequired) {
		t.Fatalf("policy without actor: %v", err)
	}

	if events := log.take(); len(events) != 0 {
		t.Fatalf("failed operations emitted %+v", events)
	}
}

func TestTenantAdminPolicyLifecycleAndLockoutGuards(t *testing.T) {
	ctx := context.Background()
	admin, policies, _ := newAdmin(t)

	if _, err := admin.SetSSORequired(
		ctx, "admin", "acme", true); !errors.Is(err, ErrSSOUnavailable) {
		t.Fatalf("SSO without a provider: %v", err)
	}

	if _, err := admin.CreateProvider(
		ctx, "admin", validProvider()); err != nil {
		t.Fatal(err)
	}

	policy, err := admin.GetPolicy(ctx, "acme")
	if err != nil || policy.SSORequired || policy.Version != 0 {
		t.Fatalf("default policy %+v %v", policy, err)
	}

	if _, err = admin.DisableProvider(ctx, "admin", "acme"); err != nil {
		t.Fatal(err)
	}

	if _, err = admin.SetSSORequired(
		ctx, "admin", "acme", true); !errors.Is(err, ErrSSOUnavailable) {
		t.Fatalf("SSO with a disabled provider: %v", err)
	}

	if _, err = admin.EnableProvider(ctx, "admin", "acme"); err != nil {
		t.Fatal(err)
	}

	set, err := admin.SetSSORequired(ctx, "admin", "acme", true)
	if err != nil || !set.SSORequired || set.Version != 1 ||
		set.UpdatedAt.IsZero() {
		t.Fatalf("set %+v %v", set, err)
	}

	if required, err := policies.SSORequired(
		ctx, "acme"); err != nil || !required {
		t.Fatalf("reader %v %v", required, err)
	}

	if err = admin.DeleteProvider(
		ctx, "admin", "acme"); !errors.Is(err, ErrSSORequiredActive) {
		t.Fatalf("delete while required: %v", err)
	}

	cleared, err := admin.SetSSORequired(ctx, "admin", "acme", false)
	if err != nil || cleared.SSORequired || cleared.Version != 2 {
		t.Fatalf("clear %+v %v", cleared, err)
	}

	if err = admin.DeleteProvider(ctx, "admin", "acme"); err != nil {
		t.Fatal(err)
	}

	// Policies are scoped per tenant key and never leak across tenants.
	other, err := policies.GetPolicy(ctx, "globex")
	if err != nil || other.SSORequired {
		t.Fatalf("other tenant %+v %v", other, err)
	}

	for _, key := range []string{"", "bad\x00key", strings.Repeat("k", 256)} {
		if _, err = policies.SetSSORequired(
			ctx, key, true); !errors.Is(err, ErrInvalidProvider) {
			t.Fatalf("key %q: %v", key, err)
		}

		if _, err = policies.SSORequired(ctx, key); err == nil {
			t.Fatalf("invalid key %q read as not required", key)
		}
	}
}

func TestMemoryPoliciesClockAndCancellation(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 6789, time.UTC)
	policies := NewMemoryPolicies(func() time.Time { return at })

	policy, err := policies.SetSSORequired(context.Background(), "acme", true)
	if err != nil || !policy.UpdatedAt.Equal(at.Truncate(time.Microsecond)) {
		t.Fatalf("%+v %v", policy, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err = policies.SSORequired(ctx, "acme"); err == nil {
		t.Fatal("cancelled lookup must error so callers fail closed")
	}
}

// Requiring SSO affects only password sign-in. OIDC identity resolution stays
// keyed by issuer and subject: a provider email equal to a local account's
// email never selects that account.
func TestSSOPolicyDoesNotChangeOIDCAccountResolution(t *testing.T) {
	rig := newRig(t)
	ctx := context.Background()

	policies := NewMemoryPolicies(nil)
	if _, err := policies.SetSSORequired(ctx, "tenant-b", true); err != nil {
		t.Fatal(err)
	}

	// A local account exists with the provider's email, id "local-account-bob".
	book := &lookalikeBook{}

	config := rig.service.config
	config.Accounts = book

	service, err := NewTenantService(config)
	if err != nil {
		t.Fatal(err)
	}

	rig.service = service

	state := rig.begin(t, "tenant-b", rig.b)

	issued, err := service.SignIn(ctx, "tenant-b", state, testBrowser, "code")
	if err != nil {
		t.Fatal(err)
	}

	if issued.Session.SubjectID == "local-account-bob" {
		t.Fatal("OIDC sign-in merged into the local account by email")
	}

	if len(book.resolved) != 1 || book.resolved[0] == "" {
		t.Fatalf("resolution did not use issuer and subject: %v",
			book.resolved)
	}
}
