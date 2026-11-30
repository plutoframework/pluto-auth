package totppostgres

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/plutoframework/pluto-auth/methods/password"
	"github.com/plutoframework/pluto-auth/methods/totp"

	"github.com/jackc/pgx/v5/pgxpool"
)

// tableGate reads migration 008 for the early check and records events.
type tableGate struct {
	pool   *pgxpool.Pool
	mu     sync.Mutex
	events []password.Event

	// hideFirst makes the first lookups return no tenants, simulating a
	// membership added after the early read.
	hideFirst int
	calls     int
}

func (g *tableGate) SubjectTenants(
	context.Context,
	string,
) ([]string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.calls++
	if g.calls <= g.hideFirst {
		return nil, nil
	}

	return []string{"acme"}, nil
}

// SSORequired is the advisory early check. The ceremony finishes later, so it
// is deliberately stale: only the transaction's own read can refuse.
func (g *tableGate) SSORequired(context.Context, string) (bool, error) {
	return false, nil
}

func (g *tableGate) Record(_ context.Context, event password.Event) {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.events = append(g.events, event)
}

// hideNext hides the tenant from the next n lookups.
func (g *tableGate) hideNext(n int) {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.hideFirst = g.calls + n
}

func (g *tableGate) setRequired(t *testing.T, value bool) {
	t.Helper()

	if _, err := g.pool.Exec(context.Background(), `INSERT INTO
		pluto_auth_tenant_policies (tenant_key, sso_required, created_at,
		updated_at) VALUES ('acme', $1, now(), now())
		ON CONFLICT (tenant_key) DO UPDATE SET sso_required = $1`,
		value); err != nil {
		t.Fatal(err)
	}
}

func gatedHarness(
	t *testing.T,
	exempt password.SSOExemption,
) (*harness, *tableGate) {
	t.Helper()

	shared := &tableGate{}

	return setupGated(t, func(pool *pgxpool.Pool) *password.SignInGate {
		shared.pool = pool

		gate, err := password.NewSignInGate(password.SignInGateConfig{
			Membership: shared, Policies: shared, Events: shared,
			Exempt: exempt,
		})
		if err != nil {
			t.Fatal(err)
		}

		return gate
	}), shared
}

func (h *harness) sessions(t *testing.T) int {
	t.Helper()

	var count int
	if err := h.pool.QueryRow(context.Background(),
		`SELECT count(*) FROM pluto_auth_local_sessions`).
		Scan(&count); err != nil {
		t.Fatal(err)
	}

	return count
}

// TestSSOPolicyCommittedMidCeremonyDeniesSecondFactorSession flips the policy
// after the password step and before the second factor completes. The session
// is created in the same transaction that consumes the proof, so the flip
// must deny it: generic denial, no row, and the one-time code not consumed.
func TestSSOPolicyCommittedMidCeremonyDeniesSecondFactorSession(t *testing.T) {
	h, gate := gatedHarness(t, nil)
	ctx := context.Background()

	before := h.sessions(t)
	browser := totp.Browser()
	pending := h.begin(t, browser, totp.SignIn)
	code := otp(h.seed, time.Now().Unix()/30)

	gate.setRequired(t, true)

	if _, err := h.service.Finish(
		ctx, pending.Challenge, browser, code, false, "",
	); !errors.Is(err, totp.ErrDenied) {
		t.Fatalf("mid-ceremony policy did not deny: %v", err)
	}

	if h.sessions(t) != before {
		t.Fatal("a session row exists for the refused second factor")
	}

	// The refusal rolled back with the whole commit: the same code and
	// ceremony still work once the tenant no longer requires SSO.
	gate.setRequired(t, false)

	result, err := h.service.Finish(
		ctx, pending.Challenge, browser, code, false, "")
	if err != nil {
		t.Fatalf("refusal consumed the proof: %v", err)
	}

	if result.Issued.Token == "" || h.sessions(t) != before+1 {
		t.Fatal("no session after the policy was cleared")
	}
}

func TestSSOExemptionRecordedOnlyForCommittedSecondFactorSession(
	t *testing.T,
) {
	h, gate := gatedHarness(t, func(_ context.Context, subject, tenant string,
	) bool {
		return subject != "" && tenant == "acme"
	})
	ctx := context.Background()

	gate.setRequired(t, true)

	browser := totp.Browser()
	pending := h.begin(t, browser, totp.SignIn)

	// A wrong code commits nothing and records nothing.
	if _, err := h.service.Finish(
		ctx, pending.Challenge, browser, "000000", false, "",
	); err == nil {
		t.Fatal("wrong code accepted")
	}

	gate.mu.Lock()

	recorded := len(gate.events)
	gate.mu.Unlock()

	if recorded != 0 {
		t.Fatalf("event for a failed ceremony: %d", recorded)
	}

	if _, err := h.service.Finish(
		ctx, pending.Challenge, browser,
		otp(h.seed, time.Now().Unix()/30), false, "",
	); err != nil {
		t.Fatalf("exempt subject refused: %v", err)
	}

	gate.mu.Lock()
	defer gate.mu.Unlock()

	if len(gate.events) != 1 ||
		gate.events[0].Type != password.EventSSOExemptSignIn ||
		gate.events[0].Tenant != "acme" || gate.events[0].Actor == "" {
		t.Fatalf("events: %+v", gate.events)
	}
}

// TestSSOMembershipAddedMidCommitDeniesSecondFactorSession hides the tenant
// from the pre-lock read. Only the re-read inside the commit transaction sees
// it; the refusal rolls back and the proof is not consumed.
func TestSSOMembershipAddedMidCommitDeniesSecondFactorSession(t *testing.T) {
	h, gate := gatedHarness(t, nil)
	ctx := context.Background()

	gate.setRequired(t, true)

	browser := totp.Browser()
	pending := h.begin(t, browser, totp.SignIn)
	code := otp(h.seed, time.Now().Unix()/30)
	before := h.sessions(t)

	gate.hideNext(1)

	if _, err := h.service.Finish(
		ctx, pending.Challenge, browser, code, false, "",
	); !errors.Is(err, totp.ErrDenied) {
		t.Fatalf("late membership did not deny: %v", err)
	}

	if h.sessions(t) != before {
		t.Fatal("a session row exists for a late SSO member")
	}

	gate.setRequired(t, false)

	if _, err := h.service.Finish(
		ctx, pending.Challenge, browser, code, false, ""); err != nil {
		t.Fatalf("refusal consumed the proof: %v", err)
	}
}
