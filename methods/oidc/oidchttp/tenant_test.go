package oidchttp_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	auth "github.com/plutoframework/pluto-auth"
	"github.com/plutoframework/pluto-auth/httpauth"
	"github.com/plutoframework/pluto-auth/methods/oidc"
	"github.com/plutoframework/pluto-auth/methods/oidc/oidchttp"
	"github.com/plutoframework/pluto-auth/stores/memory"

	"github.com/go-jose/go-jose/v4"
)

type provider struct {
	server   *httptest.Server
	signer   jose.Signer
	key      *rsa.PrivateKey
	clientID string
	email    string

	mu        sync.Mutex
	nonce     string
	exchanges int
}

func (p *provider) calls() int {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.exchanges
}

func (p *provider) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	issuer := p.server.URL

	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
			"token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	case "/keys":
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{
			Keys: []jose.JSONWebKey{{
				Key: &p.key.PublicKey, Algorithm: "RS256", Use: "sig",
			}},
		})
	case "/token":
		p.mu.Lock()
		defer p.mu.Unlock()

		p.exchanges++
		now := time.Now()
		payload, _ := json.Marshal(map[string]any{
			"iss": issuer, "sub": "user-" + p.clientID, "aud": p.clientID,
			"exp": now.Add(time.Minute).Unix(), "iat": now.Unix(),
			"nonce": p.nonce, "email": p.email, "email_verified": true,
		})
		signed, _ := p.signer.Sign(payload)
		raw, _ := signed.CompactSerialize()

		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "x", "token_type": "Bearer", "id_token": raw,
		})
	default:
		http.NotFound(w, r)
	}
}

type pending struct {
	mu  sync.Mutex
	txs map[string]oidc.Transaction
}

func (p *pending) Save(_ context.Context, tx oidc.Transaction) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.txs[tx.State] = tx

	return nil
}

func (p *pending) Consume(
	_ context.Context,
	state string,
	browser [32]byte,
	now time.Time,
) (oidc.Transaction, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	tx, ok := p.txs[state]
	if !ok || tx.BrowserDigest != browser || !now.Before(tx.Expires) {
		return oidc.Transaction{}, oidc.ErrDenied
	}

	delete(p.txs, state)

	return tx, nil
}

type accounts struct{}

func (accounts) ResolveIdentity(
	_ context.Context,
	identity oidc.Identity,
	_ bool,
) (auth.AccountState, error) {
	return auth.AccountState{
		SubjectID: "acct-" + identity.Subject(), Version: 1,
	}, nil
}

type sessions struct{ *memory.Store }

func (s sessions) CreateAuthenticated(
	ctx context.Context,
	digest auth.Digest,
	session auth.Session,
) error {
	return s.Create(ctx, digest, session)
}

type fixture struct {
	handler http.Handler
	pending *pending
	a, b    *provider
}

func newFixture(t *testing.T) *fixture {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}

	f := &fixture{pending: &pending{txs: make(map[string]oidc.Transaction)}}

	make1 := func(clientID, email string) *provider {
		p := &provider{
			signer: signer, key: key, clientID: clientID, email: email,
		}
		p.server = httptest.NewTLSServer(http.HandlerFunc(p.serve))
		t.Cleanup(p.server.Close)

		return p
	}
	f.a, f.b = make1(
		"client-a",
		"ann@a.example",
	), make1(
		"client-b",
		"bob@b.example",
	)

	secretKey := make([]byte, 32)
	_, _ = rand.Read(secretKey)

	protector, err := oidc.NewAESProtector(1, map[uint32][]byte{1: secretKey})
	if err != nil {
		t.Fatal(err)
	}

	providers, err := oidc.NewMemoryProviders(protector, nil)
	if err != nil {
		t.Fatal(err)
	}

	for tenant, p := range map[string]*provider{"tenant-a": f.a, "tenant-b": f.b} {
		_, err = providers.CreateProvider(
			context.Background(),
			oidc.NewProvider{
				TenantKey:    tenant,
				Issuer:       p.server.URL,
				ClientID:     p.clientID,
				ClientSecret: "secret",
				AllowedDomains: []string{
					p.email[strings.IndexByte(p.email, '@')+1:],
				},
			},
		)
		if err != nil {
			t.Fatal(err)
		}
	}

	store, err := memory.New(100)
	if err != nil {
		t.Fatal(err)
	}

	manager, err := auth.New(sessions{store}, auth.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}

	hc := f.a.server.Client()
	hc.Timeout = 5 * time.Second

	service, err := oidc.NewTenantService(oidc.TenantConfig{
		Providers: providers, Transactions: f.pending, Accounts: accounts{},
		Sessions: manager, HTTPClient: hc,
		RedirectURL: func(tenant string) string {
			return "https://" + tenant + ".app.example/callback"
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	hosts := map[string]string{
		"a.app.example": "tenant-a", "b.app.example": "tenant-b",
	}

	f.handler, err = oidchttp.NewTenant(service, oidchttp.TenantConfig{
		Config: oidchttp.Config{
			Transport: httpauth.Config{TrustedOrigins: []string{
				"https://a.app.example", "https://b.app.example",
			}},
			Ingress:         func(h http.Handler) http.Handler { return h },
			SuccessPath:     "/home",
			CookieNamespace: "tenants",
		},
		TenantKey: func(r *http.Request) (string, error) {
			if tenant, ok := hosts[r.Host]; ok {
				return tenant, nil
			}

			return "", oidc.ErrTenantUnavailable
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	return f
}

func (f *fixture) begin(
	t *testing.T,
	host string,
	p *provider,
) (*http.Cookie, string) {
	t.Helper()

	req := httptest.NewRequest("POST", "https://"+host+"/begin", nil)
	req.Header.Set("Origin", "https://"+host)

	result := httptest.NewRecorder()
	f.handler.ServeHTTP(result, req)

	if result.Code != http.StatusSeeOther {
		t.Fatalf("begin %s: %d", host, result.Code)
	}

	parsed, _ := url.Parse(result.Header().Get("Location"))
	if !strings.HasPrefix(result.Header().Get("Location"), p.server.URL) {
		t.Fatalf("%s redirected to %s", host, result.Header().Get("Location"))
	}

	p.mu.Lock()

	p.nonce = parsed.Query().Get("nonce")
	p.mu.Unlock()

	return result.Result().Cookies()[0], parsed.Query().Get("state")
}

func (f *fixture) callback(
	host string,
	cookie *http.Cookie,
	state string,
) *httptest.ResponseRecorder {
	req := httptest.NewRequest(
		"GET", "https://"+host+"/callback?state="+state+"&code=c", nil)
	req.AddCookie(cookie)

	result := httptest.NewRecorder()
	f.handler.ServeHTTP(result, req)

	return result
}

func TestTenantHandlerSignsInEachTenantAgainstItsProvider(t *testing.T) {
	f := newFixture(t)

	names := map[string]bool{}

	for host, p := range map[string]*provider{
		"a.app.example": f.a, "b.app.example": f.b,
	} {
		cookie, state := f.begin(t, host, p)
		names[cookie.Name] = true

		result := f.callback(host, cookie, state)
		if result.Code != http.StatusSeeOther ||
			result.Header().Get("Location") != "/home" {
			t.Fatalf("%s: callback %d", host, result.Code)
		}

		if p.calls() != 1 {
			t.Fatalf("%s: %d exchanges", host, p.calls())
		}
	}

	if len(names) != 2 {
		t.Fatal("tenants share a pending-login cookie name")
	}
}

func TestTenantHandlerRejectsCrossTenantCeremony(t *testing.T) {
	f := newFixture(t)

	cookieA, state := f.begin(t, "a.app.example", f.a)
	cookieB, _ := f.begin(t, "b.app.example", f.b)

	forged := *cookieB
	forged.Value = cookieA.Value

	if f.callback(
		"b.app.example",
		&forged,
		state,
	).Code != http.StatusUnauthorized {
		t.Fatal("tenant A ceremony redeemed under tenant B")
	}

	if f.a.calls()+f.b.calls() != 0 {
		t.Fatal("provider exchange for a cross-tenant ceremony")
	}
}

func TestTenantHandlerRefusesUnknownHostAndBadConfig(t *testing.T) {
	f := newFixture(t)

	req := httptest.NewRequest("POST", "https://evil.example/begin", nil)
	req.Header.Set("Origin", "https://a.app.example")

	result := httptest.NewRecorder()
	f.handler.ServeHTTP(result, req)

	if result.Code != http.StatusUnauthorized {
		t.Fatalf("unknown host status %d", result.Code)
	}

	if strings.Contains(result.Body.String(), "tenant") {
		t.Fatal("response reveals tenant detail")
	}

	if _, err := oidchttp.NewTenant(nil, oidchttp.TenantConfig{}); err == nil {
		t.Fatal("accepted nil service")
	}
}
