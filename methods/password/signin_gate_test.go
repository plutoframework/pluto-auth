package password

import (
	"context"
	"errors"
	"sync"
	"testing"

	auth "github.com/plutoframework/pluto-auth"
)

type gateMembership struct {
	tenants map[string][]string
	err     error
}

func (m *gateMembership) SubjectTenants(
	_ context.Context,
	subject string,
) ([]string, error) {
	return m.tenants[subject], m.err
}

type gatePolicies struct {
	mu       sync.Mutex
	required map[string]bool
	err      error
	calls    int

	// flipAfter makes every tenant required once this many lookups happened.
	flipAfter int
}

func (p *gatePolicies) SSORequired(
	_ context.Context,
	tenant string,
) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.calls++
	if p.err != nil {
		return false, p.err
	}

	if p.flipAfter > 0 && p.calls > p.flipAfter {
		return true, nil
	}

	return p.required[tenant], nil
}

type gateEvents struct {
	mu     sync.Mutex
	events []Event
}

func (e *gateEvents) Record(_ context.Context, event Event) {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.events = append(e.events, event)
}

type deleteCounter struct {
	auth.SessionStore
	deletes int
}

func (d *deleteCounter) Delete(ctx context.Context, digest auth.Digest) error {
	d.deletes++

	return d.SessionStore.Delete(ctx, digest)
}

type gateFixture struct {
	service    *Service
	store      *accountMemory
	sender     *recordingSender
	membership *gateMembership
	policies   *gatePolicies
	events     *gateEvents
	subject    string
}

func newGateFixture(t *testing.T, exempt SSOExemption) *gateFixture {
	t.Helper()

	fixture := &gateFixture{
		membership: &gateMembership{tenants: map[string][]string{}},
		policies:   &gatePolicies{required: map[string]bool{}},
		events:     &gateEvents{},
	}

	gate, err := NewSignInGate(SignInGateConfig{
		Membership: fixture.membership, Policies: fixture.policies,
		Events: fixture.events, Exempt: exempt,
	})
	if err != nil {
		t.Fatal(err)
	}

	store := newAccountMemory(t)
	sender := &recordingSender{}

	config := DefaultLifecycleConfig()
	config.SignInGate = gate

	service, err := NewService(context.Background(), store, testHasher(t),
		&testLimiter{}, sender, auth.DefaultConfig(), config)
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()

	if err = service.Enroll(
		ctx, "alice@example.com", []byte(oldPassword)); err != nil {
		t.Fatal(err)
	}

	if err = service.VerifyEmail(ctx, sender.last().Token); err != nil {
		t.Fatal(err)
	}

	account, err := store.LookupAccount(ctx, "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}

	fixture.service, fixture.store = service, store
	fixture.sender, fixture.subject = sender, account.ID
	store.creates = 0

	return fixture
}

func (f *gateFixture) signIn() (auth.IssuedSession, error) {
	return f.service.SignIn(
		context.Background(), "alice@example.com", []byte(oldPassword))
}

func TestGateRefusesSSORequiredMember(t *testing.T) {
	f := newGateFixture(t, nil)
	f.membership.tenants[f.subject] = []string{"acme"}
	f.policies.required["acme"] = true

	issued, err := f.signIn()
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("want generic denial, got %v", err)
	}

	if issued.Token != "" || f.store.creates != 0 {
		t.Fatal("session issued for an SSO-required member")
	}

	// The begin step used by second-factor adapters is gated too.
	if _, err = f.service.BeginSignIn(
		context.Background(), "alice@example.com",
		[]byte(oldPassword)); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("BeginSignIn: %v", err)
	}

	// A wrong password is indistinguishable from the SSO denial.
	if _, err = f.service.SignIn(
		context.Background(), "alice@example.com",
		[]byte("wrong password value")); !errors.Is(
		err, ErrInvalidCredentials) {
		t.Fatalf("wrong password: %v", err)
	}

	if len(f.events.events) != 0 {
		t.Fatal("refusal recorded an exemption event")
	}
}

func TestGateFailsClosedOnLookupError(t *testing.T) {
	for name, set := range map[string]func(*gateFixture){
		"policy": func(f *gateFixture) {
			f.membership.tenants[f.subject] = []string{"acme"}
			f.policies.err = errors.New("database down")
		},
		"membership": func(f *gateFixture) {
			f.membership.err = errors.New("directory down")
		},
		"invalid tenant": func(f *gateFixture) {
			f.membership.tenants[f.subject] = []string{""}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newGateFixture(t, func(context.Context, string, string) bool {
				return true
			})
			set(f)

			if _, err := f.signIn(); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("want fail-closed denial, got %v", err)
			}

			if f.store.creates != 0 || len(f.events.events) != 0 {
				t.Fatal("lookup failure allowed a session or event")
			}
		})
	}
}

func TestGateKeepsPasswordBehaviorOutsideSSO(t *testing.T) {
	f := newGateFixture(t, nil)

	// No membership at all.
	if _, err := f.signIn(); err != nil {
		t.Fatalf("no membership: %v", err)
	}

	// Member of tenants without the flag, plus an unrelated required tenant.
	f.membership.tenants[f.subject] = []string{"free", "also-free", "free"}
	f.policies.required["other"] = true

	if _, err := f.signIn(); err != nil {
		t.Fatalf("unflagged tenants: %v", err)
	}

	if len(f.events.events) != 0 {
		t.Fatal("no exemption was used, no event expected")
	}

	// Recovery is unchanged too.
	if err := f.service.RequestRecovery(
		context.Background(), "alice@example.com"); err != nil {
		t.Fatal(err)
	}

	if f.sender.last().Purpose != RecoverPassword {
		t.Fatal("recovery not delivered for an unflagged tenant")
	}
}

func TestGateExemptionRecordsEvent(t *testing.T) {
	var asked [][2]string

	f := newGateFixture(t, func(_ context.Context, subject, tenant string,
	) bool {
		asked = append(asked, [2]string{subject, tenant})

		return tenant == "acme"
	})
	f.membership.tenants[f.subject] = []string{"acme"}
	f.policies.required["acme"] = true

	if _, err := f.signIn(); err != nil {
		t.Fatalf("exempt sign-in: %v", err)
	}

	if len(f.events.events) != 1 {
		t.Fatalf("events: %+v", f.events.events)
	}

	event := f.events.events[0]
	if event.Type != EventSSOExemptSignIn || event.Actor != f.subject ||
		event.Tenant != "acme" || event.Time.IsZero() {
		t.Fatalf("event: %+v", event)
	}

	if len(asked) == 0 || asked[0] != [2]string{f.subject, "acme"} {
		t.Fatalf("predicate saw %v", asked)
	}

	// Exempt for one required tenant but not another: still refused.
	f.membership.tenants[f.subject] = []string{"acme", "globex"}
	f.policies.required["globex"] = true
	f.events.events = nil

	if _, err := f.signIn(); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("partial exemption: %v", err)
	}

	if len(f.events.events) != 0 {
		t.Fatalf("event for a refused sign-in: %+v", f.events.events)
	}
}

func TestGateWithoutPredicateExemptsNobody(t *testing.T) {
	f := newGateFixture(t, nil)
	f.membership.tenants[f.subject] = []string{"acme"}
	f.policies.required["acme"] = true

	if _, err := f.signIn(); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("no predicate must exempt nobody: %v", err)
	}
}

func TestGateRequiresCollaborators(t *testing.T) {
	for _, config := range []SignInGateConfig{
		{},
		{Membership: &gateMembership{}, Policies: &gatePolicies{}},
		{Membership: &gateMembership{}, Events: &gateEvents{}},
		{Policies: &gatePolicies{}, Events: &gateEvents{}},
	} {
		if _, err := NewSignInGate(config); !errors.Is(
			err, ErrInvalidConfig) {
			t.Fatalf("incomplete gate accepted: %v", err)
		}
	}
}

func TestGateDeniesRecoveryAndReset(t *testing.T) {
	f := newGateFixture(t, nil)
	ctx := context.Background()

	// A challenge issued before the tenant required SSO must not reset.
	if err := f.service.RequestRecovery(ctx, "alice@example.com"); err != nil {
		t.Fatal(err)
	}

	early := f.sender.last()

	f.membership.tenants[f.subject] = []string{"acme"}
	f.policies.required["acme"] = true

	if err := f.service.ResetPassword(
		ctx, early.Token, []byte(newPassword)); !errors.Is(
		err, ErrInvalidChallenge) {
		t.Fatalf("reset for SSO member: %v", err)
	}

	before := len(f.sender.messages)

	// Recovery gets the same generic response as an unknown address.
	if err := f.service.RequestRecovery(ctx, "alice@example.com"); err != nil {
		t.Fatalf("recovery must stay generic: %v", err)
	}

	if err := f.service.RequestRecovery(
		ctx, "unknown@example.com"); err != nil {
		t.Fatal(err)
	}

	if len(f.sender.messages) != before {
		t.Fatal("recovery message delivered to an SSO-required member")
	}

	if f.store.creates != 0 {
		t.Fatal("recovery issued a session")
	}

	// The password is unchanged and the member still cannot sign in locally.
	f.policies.required["acme"] = false

	if _, err := f.signIn(); err != nil {
		t.Fatalf("password changed by a denied reset: %v", err)
	}

	// Policy lookup failure denies recovery and reset as well.
	f.policies.required["acme"] = true
	f.policies.err = errors.New("database down")

	if err := f.service.ResetPassword(
		ctx, early.Token, []byte(newPassword)); err == nil {
		t.Fatal("reset allowed while the policy lookup failed")
	}

	if err := f.service.RequestRecovery(ctx, "alice@example.com"); err != nil {
		t.Fatal(err)
	}

	if len(f.sender.messages) != before {
		t.Fatal("recovery delivered while the policy lookup failed")
	}
}

func TestGateExemptMemberMayRecover(t *testing.T) {
	f := newGateFixture(t, func(context.Context, string, string) bool {
		return true
	})
	f.membership.tenants[f.subject] = []string{"acme"}
	f.policies.required["acme"] = true

	if err := f.service.RequestRecovery(
		context.Background(), "alice@example.com"); err != nil {
		t.Fatal(err)
	}

	if f.sender.last().Purpose != RecoverPassword {
		t.Fatal("exempt member could not recover")
	}

	if len(f.events.events) != 0 {
		t.Fatal("recovery must not record a sign-in exemption")
	}
}

func TestGateRevokesSessionWhenPolicyChangesDuringIssuance(t *testing.T) {
	f := newGateFixture(t, nil)
	counter := &deleteCounter{SessionStore: f.store.SessionStore}
	f.store.SessionStore = counter
	f.membership.tenants[f.subject] = []string{"acme"}

	// The first lookup (the gate) sees no flag; the recheck after issuance
	// sees it.
	f.policies.flipAfter = 1

	issued, err := f.signIn()
	if !errors.Is(err, ErrInvalidCredentials) || issued.Token != "" {
		t.Fatalf("raced sign-in: %v", err)
	}

	if f.store.creates != 1 || counter.deletes != 1 {
		t.Fatalf("creates=%d deletes=%d: session not revoked",
			f.store.creates, counter.deletes)
	}
}
