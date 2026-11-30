package password

import (
	"errors"
	"testing"
)

// HTTPRig exposes the gate fixture to the external passwordhttp-facing tests,
// which cannot live in package password without an import cycle.
type HTTPRig struct {
	Service *Service
	Subject string

	// Email and Password are the verified account's local credentials.
	Email, Password, NewPassword string

	fixture *gateFixture
}

// NewHTTPRig builds a verified local account backed by a fenced store.
func NewHTTPRig(t *testing.T, exempt SSOExemption) *HTTPRig {
	t.Helper()

	fixture := newGateFixture(t, exempt)

	return &HTTPRig{
		Service: fixture.service, Subject: fixture.subject,
		Email: "alice@example.com", Password: oldPassword,
		NewPassword: newPassword, fixture: fixture,
	}
}

// Join makes the subject a member of tenant.
func (r *HTTPRig) Join(tenant string) {
	r.fixture.membership.tenants[r.subject()] = append(
		r.fixture.membership.tenants[r.subject()], tenant)
}

// Require sets or clears the SSO-required flag for tenant.
func (r *HTTPRig) Require(tenant string, required bool) {
	r.fixture.policies.required[tenant] = required
}

// FailPolicies makes every policy lookup fail, or stop failing when off.
func (r *HTTPRig) FailPolicies(fail bool) {
	r.fixture.policies.err = nil
	if fail {
		r.fixture.policies.err = errors.New("policy store down")
	}
}

// RecoveryToken requests recovery and returns the delivered token.
func (r *HTTPRig) RecoveryToken(t *testing.T) string {
	t.Helper()

	if err := r.Service.RequestRecovery(t.Context(), r.Email); err != nil {
		t.Fatal(err)
	}

	return r.fixture.sender.last().Token
}

// Sessions counts session rows created since the rig was built.
func (r *HTTPRig) Sessions() int { return r.fixture.store.creates }

// Messages counts delivered notifications.
func (r *HTTPRig) Messages() int {
	r.fixture.sender.mu.Lock()
	defer r.fixture.sender.mu.Unlock()

	return len(r.fixture.sender.messages)
}

// ExemptEvents returns the recorded exempt sign-in events.
func (r *HTTPRig) ExemptEvents() []Event {
	r.fixture.events.mu.Lock()
	defer r.fixture.events.mu.Unlock()

	return append([]Event(nil), r.fixture.events.events...)
}

func (r *HTTPRig) subject() string { return r.fixture.subject }
