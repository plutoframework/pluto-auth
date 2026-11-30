package postgres_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	auth "github.com/plutoframework/pluto-auth"
	"github.com/plutoframework/pluto-auth/httpauth"
	"github.com/plutoframework/pluto-auth/methods/password"
	"github.com/plutoframework/pluto-auth/methods/password/passwordhttp"
	"github.com/plutoframework/pluto-auth/stores/postgres"

	"github.com/jackc/pgx/v5/pgxpool"
)

// tablePolicies reads migration 008 directly. The production reader is
// stores/postgres/oidc PolicyStore, tested in that module; this keeps the
// password fence tests independent of it.
type tablePolicies struct {
	pool *pgxpool.Pool
	fail bool

	// stale makes the service's early, advisory check read "not required"
	// whatever the table says, simulating a policy committed after that check.
	// Only the store's in-transaction read then decides.
	stale bool
}

func (p *tablePolicies) SSORequired(
	ctx context.Context,
	tenant string,
) (bool, error) {
	if p.fail {
		return false, errors.New("policy store unavailable")
	}

	if p.stale {
		return false, nil
	}

	var required bool

	err := p.pool.QueryRow(ctx, `SELECT COALESCE((SELECT sso_required
		FROM pluto_auth_tenant_policies WHERE tenant_key = $1), false)`,
		tenant).Scan(&required)

	return required, err
}

type staticMembership struct {
	tenants map[string][]string

	// failAfter makes lookups fail once this many have happened (0: never).
	failAfter int
	calls     int

	// hideFirst makes the first lookups return no tenants, simulating a
	// membership that is added after the early read.
	hideFirst int
}

func (m *staticMembership) SubjectTenants(
	_ context.Context,
	subject string,
) ([]string, error) {
	m.calls++

	if m.failAfter > 0 && m.calls > m.failAfter {
		return nil, errors.New("directory unavailable")
	}

	if m.calls <= m.hideFirst {
		return nil, nil
	}

	return m.tenants[subject], nil
}

type recordedEvents struct {
	mu     sync.Mutex
	events []password.Event
}

func (r *recordedEvents) Record(_ context.Context, event password.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.events = append(r.events, event)
}

func (r *recordedEvents) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()

	return len(r.events)
}

type policyRig struct {
	service  *password.Service
	sender   *localSender
	pool     *pgxpool.Pool
	policies *tablePolicies
	member   *staticMembership
	events   *recordedEvents
	subject  string
}

func newPolicyRig(t *testing.T, exempt password.SSOExemption) *policyRig {
	t.Helper()

	pool := testPool(t)
	ctx := context.Background()

	if _, err := pool.Exec(ctx, postgres.LocalSchema+"\n"+
		postgres.AuthenticationSchema+"\n"+postgres.ExternalSchema+"\n"+
		postgres.TenantPoliciesSchema); err != nil {
		t.Fatal(err)
	}

	hasher, err := password.NewHasher(password.Config{
		MemoryKiB: 19 * 1024, Iterations: 2, Parallelism: 1,
		MaxConcurrent: 1,
	})
	if err != nil {
		t.Fatal(err)
	}

	limiter, err := password.NewWindowLimiter(1000, 100, time.Minute, time.Now)
	if err != nil {
		t.Fatal(err)
	}

	rig := &policyRig{
		sender: &localSender{pool: pool, t: t}, pool: pool,
		policies: &tablePolicies{pool: pool},
		member: &staticMembership{
			tenants: map[string][]string{},
		},
		events: &recordedEvents{},
	}

	gate, err := password.NewSignInGate(password.SignInGateConfig{
		Membership: rig.member, Policies: rig.policies,
		Events: rig.events, Exempt: exempt,
	})
	if err != nil {
		t.Fatal(err)
	}

	// The store enforces the same gate inside its transactions.
	store, err := postgres.NewLocal(pool, postgres.WithSignInGate(gate))
	if err != nil {
		t.Fatal(err)
	}

	config := password.DefaultLifecycleConfig()
	config.SignInGate = gate

	rig.service, err = password.NewService(ctx, store, hasher, limiter,
		rig.sender, auth.DefaultConfig(), config)
	if err != nil {
		t.Fatal(err)
	}

	enrollVerified(t, rig.service, rig.sender)

	if err = pool.QueryRow(ctx, `SELECT id FROM pluto_auth_accounts
		WHERE email = 'alice@example.com'`).Scan(&rig.subject); err != nil {
		t.Fatal(err)
	}

	return rig
}

func (r *policyRig) setRequired(t *testing.T, tenant string, value bool) {
	t.Helper()

	if _, err := r.pool.Exec(context.Background(), `INSERT INTO
		pluto_auth_tenant_policies (tenant_key, sso_required, created_at,
		updated_at) VALUES ($1, $2, now(), now()) ON CONFLICT (tenant_key)
		DO UPDATE SET sso_required = $2`, tenant, value); err != nil {
		t.Fatal(err)
	}
}

func (r *policyRig) sessions(t *testing.T) int {
	t.Helper()

	var count int
	if err := r.pool.QueryRow(context.Background(),
		`SELECT count(*) FROM pluto_auth_local_sessions`,
	).Scan(&count); err != nil {
		t.Fatal(err)
	}

	return count
}

func TestPostgresTenantPolicyMigration(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()

	if _, err := pool.Exec(ctx, postgres.TenantPoliciesSchema); err != nil {
		t.Fatal(err)
	}

	insert := `INSERT INTO pluto_auth_tenant_policies
		(tenant_key, sso_required, version, created_at, updated_at)
		VALUES ($1, true, $2, now(), now())`

	if _, err := pool.Exec(ctx, insert, "acme", 1); err != nil {
		t.Fatal(err)
	}

	for name, args := range map[string][]any{
		"duplicate":    {"acme", 1},
		"empty key":    {"", 1},
		"long key":     {strings.Repeat("k", 256), 1},
		"zero version": {"other", 0},
	} {
		if _, err := pool.Exec(ctx, insert, args...); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestPostgresSSORequiredBlocksPasswordSignIn(t *testing.T) {
	rig := newPolicyRig(t, nil)
	ctx := context.Background()

	rig.member.tenants[rig.subject] = []string{"acme"}

	// Tenant without the flag: unchanged behavior.
	issued, err := rig.service.SignIn(
		ctx, "alice@example.com", []byte(enrollmentPassword))
	if err != nil {
		t.Fatal(err)
	}

	if _, err = rig.service.Sessions().
		Authenticate(ctx, issued.Token); err != nil {
		t.Fatal(err)
	}

	before := rig.sessions(t)

	rig.setRequired(t, "acme", true)

	if _, err = rig.service.SignIn(ctx, "alice@example.com",
		[]byte(enrollmentPassword)); !errors.Is(
		err, password.ErrInvalidCredentials) {
		t.Fatalf("SSO-required member signed in: %v", err)
	}

	if rig.sessions(t) != before {
		t.Fatal("a session row was created for the refused sign-in")
	}

	// Subjects outside any SSO-required tenant keep password sign-in.
	rig.member.tenants[rig.subject] = []string{"globex"}

	if _, err = rig.service.SignIn(ctx, "alice@example.com",
		[]byte(enrollmentPassword)); err != nil {
		t.Fatalf("non-member refused: %v", err)
	}

	// Clearing the flag restores sign-in.
	rig.member.tenants[rig.subject] = []string{"acme"}
	rig.setRequired(t, "acme", false)

	if _, err = rig.service.SignIn(ctx, "alice@example.com",
		[]byte(enrollmentPassword)); err != nil {
		t.Fatalf("cleared policy still refused: %v", err)
	}
}

func TestPostgresPolicyLookupFailureFailsClosed(t *testing.T) {
	rig := newPolicyRig(t, func(context.Context, string, string) bool {
		return true
	})
	rig.member.tenants[rig.subject] = []string{"acme"}
	rig.policies.fail = true

	before := rig.sessions(t)

	if _, err := rig.service.SignIn(context.Background(),
		"alice@example.com", []byte(enrollmentPassword)); !errors.Is(
		err, password.ErrUnavailable) {
		t.Fatalf("lookup failure did not deny: %v", err)
	}

	if rig.sessions(t) != before || rig.events.count() != 0 {
		t.Fatal("lookup failure created a session or event")
	}
}

func TestPostgresExemptSubjectSignsInAndIsRecorded(t *testing.T) {
	rig := newPolicyRig(t, nil)
	rig.member.tenants[rig.subject] = []string{"acme"}
	rig.setRequired(t, "acme", true)

	// Without a predicate nobody is exempt.
	if _, err := rig.service.SignIn(context.Background(),
		"alice@example.com", []byte(enrollmentPassword)); err == nil {
		t.Fatal("exempted without a predicate")
	}

	exempt := newPolicyRig(t, func(_ context.Context, subject, tenant string,
	) bool {
		return tenant == "acme" && subject != ""
	})
	exempt.member.tenants[exempt.subject] = []string{"acme"}
	exempt.setRequired(t, "acme", true)

	if _, err := exempt.service.SignIn(context.Background(),
		"alice@example.com", []byte(enrollmentPassword)); err != nil {
		t.Fatalf("exempt subject refused: %v", err)
	}

	exempt.events.mu.Lock()
	defer exempt.events.mu.Unlock()

	if len(exempt.events.events) != 1 {
		t.Fatalf("events: %+v", exempt.events.events)
	}

	event := exempt.events.events[0]
	if event.Type != password.EventSSOExemptSignIn ||
		event.Actor != exempt.subject || event.Tenant != "acme" {
		t.Fatalf("event: %+v", event)
	}
}

func TestPostgresSSORequiredBlocksRecoveryAndReset(t *testing.T) {
	rig := newPolicyRig(t, nil)
	ctx := context.Background()

	if err := rig.service.RequestRecovery(
		ctx,
		"alice@example.com",
	); err != nil {
		t.Fatal(err)
	}

	early := rig.sender.last()

	rig.member.tenants[rig.subject] = []string{"acme"}
	rig.setRequired(t, "acme", true)

	sent := len(rig.sender.messages)

	if err := rig.service.RequestRecovery(
		ctx, "alice@example.com"); err != nil {
		t.Fatalf("recovery must stay generic: %v", err)
	}

	if len(rig.sender.messages) != sent {
		t.Fatal("recovery delivered to an SSO-required member")
	}

	if err := rig.service.ResetPassword(ctx, early.Token,
		[]byte(replacementPassword)); !errors.Is(
		err, password.ErrInvalidChallenge) {
		t.Fatalf("reset for SSO member: %v", err)
	}

	if rig.sessions(t) != 0 {
		t.Fatal("denied recovery/reset left a session")
	}

	// The challenge was not consumed and the password did not change.
	rig.setRequired(t, "acme", false)

	if _, err := rig.service.SignIn(ctx, "alice@example.com",
		[]byte(enrollmentPassword)); err != nil {
		t.Fatalf("password changed by a denied reset: %v", err)
	}
}

func TestPostgresSSORequiredHTTPDeniesGenerically(t *testing.T) {
	rig := newPolicyRig(t, nil)
	rig.member.tenants[rig.subject] = []string{"acme"}
	rig.setRequired(t, "acme", true)

	handler, err := passwordhttp.New(rig.service, passwordhttp.Config{
		Transport: httpauth.Config{
			TrustedOrigins: []string{"https://app.example.com"},
		},
		Ingress: func(next http.Handler) http.Handler { return next },
	})
	if err != nil {
		t.Fatal(err)
	}

	post := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/signin", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "https://app.example.com")

		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)

		return w
	}

	denied := post(`{"email":"alice@example.com","password":"` +
		enrollmentPassword + `"}`)
	wrong := post(`{"email":"alice@example.com","password":"wrong password"}`)

	if denied.Code != 401 || denied.Body.String() != wrong.Body.String() {
		t.Fatalf("not the generic denial: %d %q", denied.Code,
			denied.Body.String())
	}

	if len(denied.Result().Cookies()) != 0 || rig.sessions(t) != 0 {
		t.Fatal("cookie or session issued to an SSO-required member")
	}
}

func TestPostgresPolicyCommittedAfterEarlyCheckCreatesNoSession(t *testing.T) {
	rig := newPolicyRig(t, nil)
	ctx := context.Background()

	rig.member.tenants[rig.subject] = []string{"acme"}
	rig.setRequired(t, "acme", true)

	// The service's early check is stale, so only the read inside the
	// session transaction can refuse. No row, no cookie, generic denial.
	rig.policies.stale = true

	before := rig.sessions(t)

	issued, err := rig.service.SignIn(
		ctx, "alice@example.com", []byte(enrollmentPassword))
	if !errors.Is(err, password.ErrInvalidCredentials) || issued.Token != "" {
		t.Fatalf("fence did not refuse: %v", err)
	}

	if rig.sessions(t) != before {
		t.Fatal("a session row was created and revoked instead of refused")
	}

	rig.setRequired(t, "acme", false)

	if _, err = rig.service.SignIn(ctx, "alice@example.com",
		[]byte(enrollmentPassword)); err != nil {
		t.Fatalf("cleared policy still refused: %v", err)
	}
}

func TestPostgresFenceFailsClosedWhenMembershipFails(t *testing.T) {
	rig := newPolicyRig(t, func(context.Context, string, string) bool {
		return true
	})
	rig.member.tenants[rig.subject] = []string{"acme"}

	// The early check and the pre-lock read pass; the re-read inside the
	// fence fails.
	rig.member.failAfter = rig.member.calls + 2

	before := rig.sessions(t)

	if _, err := rig.service.SignIn(context.Background(),
		"alice@example.com", []byte(enrollmentPassword)); !errors.Is(
		err, password.ErrUnavailable) {
		t.Fatalf("fence lookup failure did not deny: %v", err)
	}

	if rig.sessions(t) != before || rig.events.count() != 0 {
		t.Fatal("a failed fence lookup created a session or event")
	}
}

func TestPostgresResetRefusedInsideFence(t *testing.T) {
	rig := newPolicyRig(t, nil)
	ctx := context.Background()

	if err := rig.service.RequestRecovery(
		ctx, "alice@example.com"); err != nil {
		t.Fatal(err)
	}

	token := rig.sender.last().Token

	rig.member.tenants[rig.subject] = []string{"acme"}
	rig.setRequired(t, "acme", true)

	rig.policies.stale = true

	if err := rig.service.ResetPassword(ctx, token,
		[]byte(replacementPassword)); !errors.Is(
		err, password.ErrInvalidChallenge) {
		t.Fatalf("raced reset: %v", err)
	}

	rig.setRequired(t, "acme", false)

	if _, err := rig.service.SignIn(ctx, "alice@example.com",
		[]byte(enrollmentPassword)); err != nil {
		t.Fatalf("password changed by a refused reset: %v", err)
	}
}

func TestPostgresExemptionEventMatchesCommittedSession(t *testing.T) {
	rig := newPolicyRig(t, func(context.Context, string, string) bool {
		return true
	})
	ctx := context.Background()

	rig.member.tenants[rig.subject] = []string{"acme"}
	rig.setRequired(t, "acme", true)

	issued, err := rig.service.SignIn(
		ctx, "alice@example.com", []byte(enrollmentPassword))
	if err != nil {
		t.Fatal(err)
	}

	// One event per issued session: the early check records nothing.
	if rig.events.count() != 1 || rig.sessions(t) != 1 {
		t.Fatalf("events=%d sessions=%d", rig.events.count(), rig.sessions(t))
	}

	// Rotation renews an admitted session without a second event.
	if _, err = rig.service.Sessions().Rotate(ctx, issued.Token); err != nil {
		t.Fatal(err)
	}

	if rig.events.count() != 1 {
		t.Fatal("rotation recorded another exemption")
	}
}

func TestPostgresServiceRequiresMatchingStoreGate(t *testing.T) {
	rig := newPolicyRig(t, nil)

	gate, err := password.NewSignInGate(password.SignInGateConfig{
		Membership: rig.member, Policies: rig.policies, Events: rig.events,
	})
	if err != nil {
		t.Fatal(err)
	}

	for name, options := range map[string][]postgres.LocalOption{
		"no gate":        nil,
		"different gate": {postgres.WithSignInGate(gateOther(t, rig))},
	} {
		store, err := postgres.NewLocal(rig.pool, options...)
		if err != nil {
			t.Fatal(err)
		}

		config := password.DefaultLifecycleConfig()
		config.SignInGate = gate

		hasher, err := password.NewHasher(password.Config{
			MemoryKiB: 19 * 1024, Iterations: 2, Parallelism: 1,
			MaxConcurrent: 1,
		})
		if err != nil {
			t.Fatal(err)
		}

		limiter, err := password.NewWindowLimiter(
			10, 10, time.Minute, time.Now)
		if err != nil {
			t.Fatal(err)
		}

		if _, err = password.NewService(context.Background(), store, hasher,
			limiter, rig.sender, auth.DefaultConfig(),
			config); !errors.Is(err, password.ErrInvalidConfig) {
			t.Fatalf("%s accepted: %v", name, err)
		}
	}
}

func gateOther(t *testing.T, rig *policyRig) *password.SignInGate {
	t.Helper()

	gate, err := password.NewSignInGate(password.SignInGateConfig{
		Membership: rig.member, Policies: rig.policies, Events: rig.events,
	})
	if err != nil {
		t.Fatal(err)
	}

	return gate
}

// TestPostgresMembershipAddedAfterEarlyReadCreatesNoSession adds the subject
// to an SSO-required tenant after the early and pre-lock reads. Only the
// re-read under the tenant locks can see it.
func TestPostgresMembershipAddedAfterEarlyReadCreatesNoSession(t *testing.T) {
	rig := newPolicyRig(t, nil)
	ctx := context.Background()

	rig.member.tenants[rig.subject] = []string{"acme"}
	rig.setRequired(t, "acme", true)

	// Lookups: service early check, pre-lock read, then the fence re-read.
	rig.member.hideFirst = rig.member.calls + 2
	rig.policies.stale = true

	before := rig.sessions(t)

	issued, err := rig.service.SignIn(
		ctx, "alice@example.com", []byte(enrollmentPassword))
	if !errors.Is(err, password.ErrInvalidCredentials) || issued.Token != "" {
		t.Fatalf("late membership was not refused: %v", err)
	}

	if rig.sessions(t) != before {
		t.Fatal("a session row exists for a late SSO member")
	}
}

func TestPostgresMembershipAddedAfterEarlyReadDeniesReset(t *testing.T) {
	rig := newPolicyRig(t, nil)
	ctx := context.Background()

	if err := rig.service.RequestRecovery(
		ctx, "alice@example.com"); err != nil {
		t.Fatal(err)
	}

	token := rig.sender.last().Token

	rig.member.tenants[rig.subject] = []string{"acme"}
	rig.setRequired(t, "acme", true)

	rig.member.hideFirst = rig.member.calls + 2
	rig.policies.stale = true

	if err := rig.service.ResetPassword(ctx, token,
		[]byte(replacementPassword)); !errors.Is(
		err, password.ErrInvalidChallenge) {
		t.Fatalf("reset for a late SSO member: %v", err)
	}

	rig.setRequired(t, "acme", false)

	if _, err := rig.service.SignIn(ctx, "alice@example.com",
		[]byte(enrollmentPassword)); err != nil {
		t.Fatalf("password changed by a refused reset: %v", err)
	}
}
