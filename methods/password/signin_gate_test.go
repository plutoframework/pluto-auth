package password

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	auth "github.com/plutoframework/pluto-auth"
)

type gateMembership struct {
	mu      sync.Mutex
	tenants map[string][]string
	err     error
	calls   int

	// switchAfter makes lookups return next once this many lookups happened.
	switchAfter int
	next        map[string][]string

	// failAfter makes lookups return failErr once this many lookups happened.
	failAfter int
	failErr   error

	// block makes lookups wait on it, ignoring their context, once blockAfter
	// lookups happened. It models a directory that hangs.
	block      chan struct{}
	blockAfter int
}

func (m *gateMembership) SubjectTenants(
	_ context.Context,
	subject string,
) ([]string, error) {
	m.mu.Lock()

	m.calls++
	hang := m.block != nil && m.calls > m.blockAfter
	block := m.block
	m.mu.Unlock()

	if hang {
		<-block
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.failErr != nil && m.calls > m.failAfter {
		return nil, m.failErr
	}

	if m.switchAfter > 0 && m.calls > m.switchAfter {
		return m.next[subject], m.err
	}

	return m.tenants[subject], m.err
}

// setLate makes lookups return next after skip more lookups; skip 0 resets.
func (m *gateMembership) setLate(skip int, next map[string][]string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.switchAfter, m.next = 0, next
	if skip > 0 {
		m.switchAfter = m.calls + skip
	}
}

type gatePolicies struct {
	mu       sync.Mutex
	required map[string]bool
	err      error
	calls    int

	// flipAfter makes every tenant required once this many lookups happened.
	flipAfter int

	// failAfter makes lookups return err once this many lookups happened.
	failAfter int
}

func (p *gatePolicies) SSORequired(
	_ context.Context,
	tenant string,
) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.calls++
	if p.err != nil && p.calls > p.failAfter {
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

	return newTimedGateFixture(t, exempt, 0)
}

func newTimedGateFixture(
	t *testing.T,
	exempt SSOExemption,
	timeout time.Duration,
) *gateFixture {
	t.Helper()

	fixture := &gateFixture{
		membership: &gateMembership{tenants: map[string][]string{}},
		policies:   &gatePolicies{required: map[string]bool{}},
		events:     &gateEvents{},
	}

	gate, err := NewSignInGate(SignInGateConfig{
		Membership: fixture.membership, Policies: fixture.policies,
		Events: fixture.events, Exempt: exempt, FenceTimeout: timeout,
	})
	if err != nil {
		t.Fatal(err)
	}

	store := newAccountMemory(t)
	store.gate = gate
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

func TestGatePolicyChangeDuringIssuanceCreatesNoSession(t *testing.T) {
	f := newGateFixture(t, nil)
	f.membership.tenants[f.subject] = []string{"acme"}

	// The service's early check (first lookup) sees no flag; the lookup inside
	// the store's issuance fence sees it. No row may be written, and the
	// caller sees the generic denial.
	f.policies.flipAfter = 1

	issued, err := f.signIn()
	if !errors.Is(err, ErrInvalidCredentials) || issued.Token != "" {
		t.Fatalf("raced sign-in: %v", err)
	}

	if f.store.creates != 0 {
		t.Fatal("a session row was written for a refused sign-in")
	}

	if f.policies.calls != 2 {
		t.Fatalf(
			"policy reads: %d, want early check plus fence",
			f.policies.calls,
		)
	}
}

func TestGatePolicyFailureInsideFenceDenies(t *testing.T) {
	f := newGateFixture(t, nil)
	f.membership.tenants[f.subject] = []string{"acme"}

	// Early check passes; the fenced read fails.
	f.policies.failAfter = 1
	f.policies.err = errors.New("database down")

	if _, err := f.signIn(); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("want fail-closed, got %v", err)
	}

	if f.store.creates != 0 {
		t.Fatal("a session row was written while the lookup failed")
	}
}

func TestGateResetRefusedInsideFence(t *testing.T) {
	f := newGateFixture(t, nil)
	ctx := context.Background()

	if err := f.service.RequestRecovery(ctx, "alice@example.com"); err != nil {
		t.Fatal(err)
	}

	token := f.sender.last().Token
	f.membership.tenants[f.subject] = []string{"acme"}

	// The early check (first lookup) passes; the store's fenced check refuses.
	f.policies.flipAfter = 1

	if err := f.service.ResetPassword(
		ctx, token, []byte(newPassword)); !errors.Is(
		err, ErrInvalidChallenge) {
		t.Fatalf("raced reset: %v", err)
	}

	f.policies.flipAfter = 0

	if _, err := f.signIn(); err != nil {
		t.Fatalf("a refused reset changed the password: %v", err)
	}
}

func TestGateRotationIsNotRegated(t *testing.T) {
	f := newGateFixture(t, nil)

	issued, err := f.signIn()
	if err != nil {
		t.Fatal(err)
	}

	// A policy committed later does not cancel the established session.
	f.membership.tenants[f.subject] = []string{"acme"}
	f.policies.required["acme"] = true

	rotated, err := f.service.Sessions().Rotate(
		context.Background(), issued.Token)
	if err != nil || rotated.Token == "" {
		t.Fatalf("rotation of an admitted session: %v", err)
	}
}

func TestServiceRequiresFencedStoreForGate(t *testing.T) {
	gate, err := NewSignInGate(SignInGateConfig{
		Membership: &gateMembership{}, Policies: &gatePolicies{},
		Events: &gateEvents{},
	})
	if err != nil {
		t.Fatal(err)
	}

	config := DefaultLifecycleConfig()
	config.SignInGate = gate

	// The store enforces no gate at all, or a different one.
	for _, other := range []*SignInGate{nil, {}} {
		store := newAccountMemory(t)
		store.gate = other

		if _, err = NewService(context.Background(), store, testHasher(t),
			&testLimiter{}, &recordingSender{}, auth.DefaultConfig(),
			config); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("unfenced store accepted: %v", err)
		}
	}

	// A store that cannot enforce the gate is refused outright.
	if _, err = NewService(context.Background(),
		struct{ AccountStore }{newAccountMemory(t)}, testHasher(t),
		&testLimiter{}, &recordingSender{}, auth.DefaultConfig(),
		config); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("store without a gate accepted: %v", err)
	}
}

// Sign-in reads membership three times: the service's early check, the store's
// pre-lock read and the re-read inside the fence. These tests change it after
// the second read, the window between the early read and the commit.
func TestGateMembershipAddedBeforeCommitCreatesNoSession(t *testing.T) {
	f := newGateFixture(t, nil)
	f.policies.required["acme"] = true
	f.membership.switchAfter = 2
	f.membership.next = map[string][]string{f.subject: {"acme"}}

	issued, err := f.signIn()
	if !errors.Is(err, ErrInvalidCredentials) || issued.Token != "" {
		t.Fatalf("sign-in after a late membership: %v", err)
	}

	if f.store.creates != 0 {
		t.Fatal("a session row was written for a late SSO member")
	}
}

func TestGateLateMemberExemptionIsRecorded(t *testing.T) {
	f := newGateFixture(t, func(context.Context, string, string) bool {
		return true
	})
	f.policies.required["acme"] = true
	f.membership.switchAfter = 2
	f.membership.next = map[string][]string{f.subject: {"acme"}}

	if _, err := f.signIn(); err != nil {
		t.Fatalf("exempt late member: %v", err)
	}

	if len(f.events.events) != 1 || f.events.events[0].Tenant != "acme" ||
		f.events.events[0].Actor != f.subject {
		t.Fatalf("exemption events: %+v", f.events.events)
	}
}

func TestGateLateMemberOfOpenTenantSignsIn(t *testing.T) {
	f := newGateFixture(t, nil)
	f.membership.switchAfter = 2
	f.membership.next = map[string][]string{f.subject: {"open"}}

	if _, err := f.signIn(); err != nil {
		t.Fatalf("late member of a tenant without the flag: %v", err)
	}
}

func TestGateMembershipRereadFailureInsideFenceDenies(t *testing.T) {
	f := newGateFixture(t, nil)
	f.membership.failAfter = 2
	f.membership.failErr = errors.New("directory down")

	if _, err := f.signIn(); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("want fail-closed, got %v", err)
	}

	if f.store.creates != 0 {
		t.Fatal("a session row was written while membership failed")
	}
}

func TestGateResetRefusedForLateMember(t *testing.T) {
	f := newGateFixture(t, nil)
	ctx := context.Background()

	if err := f.service.RequestRecovery(ctx, "alice@example.com"); err != nil {
		t.Fatal(err)
	}

	token := f.sender.last().Token
	f.policies.required["acme"] = true

	f.membership.setLate(2, map[string][]string{f.subject: {"acme"}})

	if err := f.service.ResetPassword(
		ctx, token, []byte(newPassword)); !errors.Is(
		err, ErrInvalidChallenge) {
		t.Fatalf("reset for a late member: %v", err)
	}

	f.membership.setLate(0, nil)

	if _, err := f.signIn(); err != nil {
		t.Fatalf("a refused reset changed the password: %v", err)
	}
}

func TestGateBlockedDirectoryInsideFenceDeniesAndReleasesLocks(t *testing.T) {
	f := newTimedGateFixture(t, nil, 50*time.Millisecond)
	release := make(chan struct{})
	f.membership.block = release
	f.membership.blockAfter = 2

	t.Cleanup(func() { close(release) })

	type result struct {
		issued auth.IssuedSession
		err    error
	}

	first := make(chan result, 1)

	go func() {
		issued, err := f.signIn()
		first <- result{issued, err}
	}()

	select {
	case got := <-first:
		if !errors.Is(got.err, ErrUnavailable) || got.issued.Token != "" {
			t.Fatalf("blocked directory: want fail-closed, got %v", got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the fence did not enforce its deadline")
	}

	if f.store.creates != 0 {
		t.Fatal("a session row was written while the directory hung")
	}

	// The store lock was released: the next operation does not deadlock.
	done := make(chan error, 1)

	go func() {
		f.membership.mu.Lock()

		f.membership.block = nil
		f.membership.mu.Unlock()

		_, err := f.signIn()
		done <- err
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("sign-in after the hang: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the issuance lock was not released")
	}
}

func TestGateBlockedExemptionPredicateDenies(t *testing.T) {
	release := make(chan struct{})

	t.Cleanup(func() { close(release) })

	var calls atomic.Int32

	// The first call is the early check; the second runs inside the fence.
	f := newTimedGateFixture(t, func(context.Context, string, string) bool {
		if calls.Add(1) > 1 {
			<-release
		}

		return true
	}, 50*time.Millisecond)
	f.policies.required["acme"] = true
	f.membership.tenants[f.subject] = []string{"acme"}

	if _, err := f.signIn(); !errors.Is(err, ErrUnavailable) ||
		f.store.creates != 0 {
		t.Fatalf("hung predicate must deny without a session: %v", err)
	}
}

func TestGateRejectsNegativeFenceTimeout(t *testing.T) {
	_, err := NewSignInGate(SignInGateConfig{
		Membership: &gateMembership{}, Policies: &gatePolicies{},
		Events: &gateEvents{}, FenceTimeout: -time.Second,
	})
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("negative timeout: %v", err)
	}
}

// A failed policy or membership lookup denies recovery and reset: recovery
// delivers nothing, reset reports the outage and changes nothing, and neither
// path issues a session.
func TestGateRecoveryAndResetFailClosedOnLookupError(t *testing.T) {
	for name, set := range map[string]func(*gateFixture){
		"policy": func(f *gateFixture) {
			f.membership.tenants[f.subject] = []string{"acme"}
			f.policies.err = errors.New("database down")
		},
		"membership": func(f *gateFixture) {
			f.membership.err = errors.New("directory down")
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newGateFixture(t, func(context.Context, string, string) bool {
				return true
			})
			ctx := context.Background()

			if err := f.service.RequestRecovery(
				ctx, "alice@example.com"); err != nil {
				t.Fatal(err)
			}

			token, before := f.sender.last().Token, len(f.sender.messages)

			set(f)

			if err := f.service.RequestRecovery(
				ctx, "alice@example.com"); err != nil {
				t.Fatalf("recovery must stay generic: %v", err)
			}

			if len(f.sender.messages) != before {
				t.Fatal("recovery delivered while the lookup failed")
			}

			if err := f.service.ResetPassword(
				ctx, token, []byte(newPassword)); !errors.Is(
				err, ErrUnavailable) {
				t.Fatalf("want fail-closed reset, got %v", err)
			}

			if f.store.creates != 0 || len(f.events.events) != 0 {
				t.Fatal("a failed lookup issued a session or event")
			}

			f.policies.err, f.membership.err = nil, nil

			if _, err := f.signIn(); err != nil {
				t.Fatalf("a refused reset changed the password: %v", err)
			}
		})
	}
}
