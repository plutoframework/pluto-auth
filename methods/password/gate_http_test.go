package password_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/plutoframework/pluto-auth/httpauth"
	"github.com/plutoframework/pluto-auth/methods/password"
	"github.com/plutoframework/pluto-auth/methods/password/passwordhttp"
)

type httpResult struct {
	code    int
	body    string
	cookies int
}

func newGateHandler(t *testing.T, rig *password.HTTPRig) http.Handler {
	t.Helper()

	handler, err := passwordhttp.New(rig.Service, passwordhttp.Config{
		Transport: httpauth.Config{
			TrustedOrigins: []string{"https://app.example.com"},
		},
		Ingress: func(next http.Handler) http.Handler { return next },
	})
	if err != nil {
		t.Fatal(err)
	}

	return handler
}

func post(handler http.Handler, path, body string) httpResult {
	r := httptest.NewRequest("POST", path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "https://app.example.com")

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)

	return httpResult{
		code: w.Code, body: w.Body.String(),
		cookies: len(w.Result().Cookies()),
	}
}

func signInBody(rig *password.HTTPRig, secret string) string {
	return `{"email":"` + rig.Email + `","password":"` + secret + `"}`
}

func resetBody(token, secret string) string {
	return `{"token":"` + token + `","password":"` + secret + `"}`
}

// An SSO-required member gets the generic denial over HTTP: the same status
// and body as a wrong password, no cookie and no session row.
func TestHTTPSignInDeniedForSSORequiredMember(t *testing.T) {
	rig := password.NewHTTPRig(t, nil)
	handler := newGateHandler(t, rig)

	rig.Join("acme")
	rig.Require("acme", true)

	denied := post(handler, "/signin", signInBody(rig, rig.Password))
	wrong := post(handler, "/signin", signInBody(rig, "wrong password value"))

	if denied.code != 401 || denied.body != wrong.body {
		t.Fatalf("not the generic denial: %+v vs %+v", denied, wrong)
	}

	if denied.cookies != 0 || rig.Sessions() != 0 {
		t.Fatal("cookie or session issued to an SSO-required member")
	}
}

// Recovery and reset over HTTP answer an SSO-required member exactly as they
// answer an unknown address or an unknown token, and issue no session.
func TestHTTPRecoveryAndResetDeniedForSSORequiredMember(t *testing.T) {
	rig := password.NewHTTPRig(t, nil)
	handler := newGateHandler(t, rig)

	// Issued while the tenant did not yet require SSO.
	token := rig.RecoveryToken(t)
	before := rig.Messages()

	rig.Join("acme")
	rig.Require("acme", true)

	member := post(handler, "/recovery", `{"email":"`+rig.Email+`"}`)
	unknown := post(handler, "/recovery", `{"email":"nobody@example.com"}`)

	if member != unknown || member.code != 202 {
		t.Fatalf("recovery not generic: %+v vs %+v", member, unknown)
	}

	if rig.Messages() != before {
		t.Fatal("recovery message delivered to an SSO-required member")
	}

	reset := post(handler, "/reset", resetBody(token, rig.NewPassword))
	bogus := post(handler, "/reset",
		resetBody("not-a-real-recovery-token-value", rig.NewPassword))

	if reset.code != 400 || reset != bogus {
		t.Fatalf("reset not generic: %+v vs %+v", reset, bogus)
	}

	if reset.cookies != 0 || rig.Sessions() != 0 {
		t.Fatal("recovery or reset issued a cookie or session")
	}

	// The refused reset did not change the password.
	rig.Require("acme", false)

	if got := post(
		handler,
		"/signin",
		signInBody(rig, rig.Password),
	); got.code != 200 {
		t.Fatalf("password changed by a denied reset: %+v", got)
	}
}

// A policy lookup error denies sign-in, recovery and reset: no cookie, no
// session row and no recovery message.
func TestHTTPPolicyLookupFailureFailsClosed(t *testing.T) {
	rig := password.NewHTTPRig(t, nil)
	handler := newGateHandler(t, rig)

	token := rig.RecoveryToken(t)
	before := rig.Messages()

	rig.Join("acme")
	rig.FailPolicies(true)

	signin := post(handler, "/signin", signInBody(rig, rig.Password))
	if signin.code != 503 || signin.cookies != 0 {
		t.Fatalf("sign-in not denied: %+v", signin)
	}

	recovery := post(handler, "/recovery", `{"email":"`+rig.Email+`"}`)
	if recovery.code != 202 || rig.Messages() != before {
		t.Fatalf("recovery not denied quietly: %+v", recovery)
	}

	reset := post(handler, "/reset", resetBody(token, rig.NewPassword))
	if reset.code != 503 || reset.cookies != 0 {
		t.Fatalf("reset not denied: %+v", reset)
	}

	if rig.Sessions() != 0 {
		t.Fatal("a session row was written while the lookup failed")
	}

	// Once the policy store recovers the unchanged password still works.
	rig.FailPolicies(false)

	if got := post(
		handler,
		"/signin",
		signInBody(rig, rig.Password),
	); got.code != 200 {
		t.Fatalf("password changed while failing closed: %+v", got)
	}
}

// Members outside any SSO-required tenant keep password behavior over HTTP.
func TestHTTPPasswordBehaviorUnchangedOutsideSSO(t *testing.T) {
	rig := password.NewHTTPRig(t, nil)
	handler := newGateHandler(t, rig)

	rig.Join("free")
	rig.Require("other", true)

	signin := post(handler, "/signin", signInBody(rig, rig.Password))
	if signin.code != 200 || signin.cookies != 1 || rig.Sessions() != 1 {
		t.Fatalf("regression: %+v", signin)
	}

	before := rig.Messages()

	recovery := post(handler, "/recovery", `{"email":"`+rig.Email+`"}`)
	if recovery.code != 202 || rig.Messages() != before+1 {
		t.Fatalf("recovery regression: %+v", recovery)
	}
}

// An exempt subject signs in over HTTP and the exemption is audited.
func TestHTTPExemptSubjectSignsInAndIsRecorded(t *testing.T) {
	rig := password.NewHTTPRig(t,
		func(context.Context, string, string) bool { return true })
	handler := newGateHandler(t, rig)

	rig.Join("acme")
	rig.Require("acme", true)

	signin := post(handler, "/signin", signInBody(rig, rig.Password))
	if signin.code != 200 || signin.cookies != 1 {
		t.Fatalf("exempt sign-in: %+v", signin)
	}

	events := rig.ExemptEvents()
	if len(events) != 1 || events[0].Type != password.EventSSOExemptSignIn ||
		events[0].Actor != rig.Subject || events[0].Tenant != "acme" {
		t.Fatalf("events: %+v", events)
	}
}
