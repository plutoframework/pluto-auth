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
}

func (p *tablePolicies) SSORequired(
	ctx context.Context,
	tenant string,
) (bool, error) {
	if p.fail {
		return false, errors.New("policy store unavailable")
	}

	var required bool

	err := p.pool.QueryRow(ctx, `SELECT COALESCE((SELECT sso_required
		FROM pluto_auth_tenant_policies WHERE tenant_key = $1), false)`,
		tenant).Scan(&required)

	return required, err
}

type staticMembership map[string][]string

func (m staticMembership) SubjectTenants(
	_ context.Context,
	subject string,
) ([]string, error) {
	return m[subject], nil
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
	member   staticMembership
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

	store, err := postgres.NewLocal(pool)
	if err != nil {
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
		policies: &tablePolicies{pool: pool}, member: staticMembership{},
		events: &recordedEvents{},
	}

	gate, err := password.NewSignInGate(password.SignInGateConfig{
		Membership: rig.member, Policies: rig.policies,
		Events: rig.events, Exempt: exempt,
	})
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

	rig.member[rig.subject] = []string{"acme"}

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
	rig.member[rig.subject] = []string{"globex"}

	if _, err = rig.service.SignIn(ctx, "alice@example.com",
		[]byte(enrollmentPassword)); err != nil {
		t.Fatalf("non-member refused: %v", err)
	}

	// Clearing the flag restores sign-in.
	rig.member[rig.subject] = []string{"acme"}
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
	rig.member[rig.subject] = []string{"acme"}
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
	rig.member[rig.subject] = []string{"acme"}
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
	exempt.member[exempt.subject] = []string{"acme"}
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

	rig.member[rig.subject] = []string{"acme"}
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
	rig.member[rig.subject] = []string{"acme"}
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
