package oidcpostgres

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	auth "github.com/plutoframework/pluto-auth"
	"github.com/plutoframework/pluto-auth/methods/password"
	"github.com/plutoframework/pluto-auth/stores/postgres"
)

type fixedMembership []string

func (m fixedMembership) SubjectTenants(
	context.Context,
	string,
) ([]string, error) {
	return m, nil
}

type discardEvents struct{}

func (discardEvents) Record(context.Context, password.Event) {}

// issue runs the production issuance path: a fresh password ceremony turned
// into a session by the gated LocalStore.
func issue(
	ctx context.Context,
	store *postgres.LocalStore,
) error {
	manager, err := auth.New(store, auth.DefaultConfig())
	if err != nil {
		return err
	}

	now := time.Now().UTC()

	ceremony, err := auth.NewCeremony(auth.AccountState{
		SubjectID: "fence-account", Version: 1,
	}, false, now, 5*time.Minute)
	if err != nil {
		return err
	}

	ceremony, err = ceremony.PrimaryVerified(auth.MethodPassword, now)
	if err != nil {
		return err
	}

	proof, err := ceremony.Complete(now)
	if err != nil {
		return err
	}

	_, err = manager.StartAuthenticated(ctx, proof)

	return err
}

func fenceStore(
	t *testing.T,
	tenant string,
	exempt password.SSOExemption,
) (*postgres.LocalStore, *PolicyStore) {
	t.Helper()

	pool := policyDatabase(t)
	ctx := context.Background()

	gate, err := password.NewSignInGate(password.SignInGateConfig{
		Membership: fixedMembership{tenant},
		Policies:   neverPolicies{}, Events: discardEvents{},
		Exempt: exempt,
	})
	if err != nil {
		t.Fatal(err)
	}

	store, err := postgres.NewLocal(pool, postgres.WithSignInGate(gate))
	if err != nil {
		t.Fatal(err)
	}

	digest := auth.Digest{}
	if _, err = rand.Read(digest[:]); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()

	if err = store.Enroll(ctx, password.Account{
		ID: "fence-account", Email: "fence@example.com", Hash: "hash",
		Version: 1,
	}, password.Challenge{
		Digest: digest, Purpose: password.VerifyEmail,
		CreatedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	if err = store.Verify(ctx, digest, now); err != nil {
		t.Fatal(err)
	}

	policies, err := NewPolicies(pool)
	if err != nil {
		t.Fatal(err)
	}

	return store, policies
}

// neverPolicies is the service's advisory reader; the fence under test reads
// the table itself inside the session transaction.
type neverPolicies struct{}

func (neverPolicies) SSORequired(context.Context, string) (bool, error) {
	return false, nil
}

func TestStoreFenceRefusesRequiredTenantWithoutSessionRow(t *testing.T) {
	store, policies := fenceStore(t, "acme", nil)
	ctx := context.Background()

	if err := issue(ctx, store); err != nil {
		t.Fatalf("tenant without the flag: %v", err)
	}

	if _, err := policies.SetSSORequired(ctx, "acme", true); err != nil {
		t.Fatal(err)
	}

	if err := issue(ctx, store); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Fatalf("fence did not refuse: %v", err)
	}

	if _, err := policies.SetSSORequired(ctx, "acme", false); err != nil {
		t.Fatal(err)
	}

	if err := issue(ctx, store); err != nil {
		t.Fatalf("cleared policy: %v", err)
	}
}

// TestPolicyWriteWaitsForInFlightIssuance proves the writer and the sign-in
// fence share one lock. The exemption predicate runs inside the issuance
// transaction, after the flag was read, so while it blocks the transaction
// holds the tenant's shared lock. A policy write must wait for the session
// row to commit; it can never slip between the read and the insert.
func TestPolicyWriteWaitsForInFlightIssuance(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	tenant := "lock-" + rand.Text()

	store, policies := fenceStore(t, tenant,
		func(context.Context, string, string) bool {
			close(entered)
			<-release

			return true
		})
	ctx := context.Background()

	// The tenant must require SSO for the predicate to be consulted.
	if _, err := policies.SetSSORequired(ctx, tenant, true); err != nil {
		t.Fatal(err)
	}

	issued := make(chan error, 1)

	go func() { issued <- issue(ctx, store) }()

	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("issuance never reached the fence")
	}

	written := make(chan error, 1)

	go func() {
		_, err := policies.SetSSORequired(ctx, tenant, false)
		written <- err
	}()

	select {
	case err := <-written:
		t.Fatalf("policy write did not wait for issuance: %v", err)
	case <-time.After(500 * time.Millisecond):
	}

	close(release)

	if err := <-issued; err != nil {
		t.Fatalf("exempt issuance: %v", err)
	}

	select {
	case err := <-written:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("policy write never completed")
	}
}
