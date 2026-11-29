package oidcpostgres

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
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
	"github.com/plutoframework/pluto-auth/stores/postgres"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5/pgxpool"
)

func providerDatabase(t *testing.T) *pgxpool.Pool {
	t.Helper()

	pool := database(t)
	if _, err := pool.Exec(
		context.Background(), postgres.OIDCProvidersSchema); err != nil {
		t.Fatal(err)
	}

	return pool
}

func randomKey() []byte {
	key := make([]byte, 32)
	_, _ = rand.Read(key)

	return key
}

func newProtector(t *testing.T) *oidc.AESProtector {
	t.Helper()

	key := make([]byte, 32)
	_, _ = rand.Read(key)

	protector, err := oidc.NewAESProtector(1, map[uint32][]byte{1: key})
	if err != nil {
		t.Fatal(err)
	}

	return protector
}

const clientSecret = "pg-client-secret-value-98765"

func TestProviderStoreSealsAndNeverReturnsSecrets(t *testing.T) {
	pool := providerDatabase(t)
	ctx := context.Background()

	store, err := NewProviders(pool, newProtector(t))
	if err != nil {
		t.Fatal(err)
	}

	var logs bytes.Buffer

	log := slog.New(slog.NewJSONHandler(&logs, nil))

	input := oidc.NewProvider{
		TenantKey: "acme", Issuer: "https://login.acme.example",
		ClientID: "acme-client", ClientSecret: clientSecret,
		AllowedDomains: []string{"Acme.Example", "acme.org"},
	}

	created, err := store.CreateProvider(ctx, input)
	if err != nil {
		t.Fatal(err)
	}

	if _, err = store.CreateProvider(
		ctx, input); !errors.Is(err, oidc.ErrProviderExists) {
		t.Fatalf("duplicate tenant: %v", err)
	}

	var sealed []byte
	if err = pool.QueryRow(
		ctx,
		"SELECT sealed_secret FROM pluto_auth_oidc_providers WHERE tenant_key=$1",
		"acme",
	).Scan(&sealed); err != nil {
		t.Fatal(err)
	}

	if bytes.Contains(sealed, []byte(clientSecret)) {
		t.Fatal("client secret stored in plaintext")
	}

	rotated, err := store.RotateProviderSecret(
		ctx, "acme", oidc.Secret(clientSecret+"-rotated"))
	if err != nil || rotated.Version != created.Version+1 {
		t.Fatalf("rotate: %v", err)
	}

	var after []byte
	if err = pool.QueryRow(
		ctx,
		"SELECT sealed_secret FROM pluto_auth_oidc_providers WHERE tenant_key=$1",
		"acme",
	).Scan(&after); err != nil || bytes.Equal(sealed, after) ||
		bytes.Contains(after, []byte(clientSecret)) {
		t.Fatalf("rotation did not replace sealed value: %v", err)
	}

	resolved, err := store.ResolveProvider(ctx, "acme")
	if err != nil || resolved.ClientSecret.Reveal() != clientSecret+"-rotated" {
		t.Fatalf("resolve after rotation: %v", err)
	}

	read, err := store.GetProvider(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}

	list, err := store.ListProviders(ctx, "", 10)
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %v", err)
	}

	var output strings.Builder

	for _, value := range []any{created, rotated, read, list, resolved} {
		fmt.Fprintf(&output, "%v %+v %#v", value, value, value)

		encoded, _ := json.Marshal(value)
		output.Write(encoded)
		log.Info("provider", "value", value)
	}

	if strings.Contains(output.String(), clientSecret) ||
		strings.Contains(logs.String(), clientSecret) ||
		strings.Contains(output.String(), "-rotated") {
		t.Fatal("secret leaked through API output or logs")
	}

	// Sealed data is bound to its tenant: a moved row must not open.
	if _, err = pool.Exec(
		ctx,
		"UPDATE pluto_auth_oidc_providers SET tenant_key='moved' WHERE tenant_key='acme'",
	); err != nil {
		t.Fatal(err)
	}

	if _, err = store.ResolveProvider(ctx, "moved"); err == nil {
		t.Fatal("sealed secret opened under another tenant key")
	}
}

func TestProviderStoreAdministration(t *testing.T) {
	pool := providerDatabase(t)
	ctx := context.Background()

	store, err := NewProviders(pool, newProtector(t))
	if err != nil {
		t.Fatal(err)
	}

	for _, key := range []string{"c", "a", "b"} {
		_, err = store.CreateProvider(ctx, oidc.NewProvider{
			TenantKey: key, Issuer: "https://login.example",
			ClientID: "id-" + key, ClientSecret: "s-" + oidc.Secret(key),
			AllowedDomains: []string{"example.com"},
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	page, err := store.ListProviders(ctx, "", 2)
	if err != nil || len(page) != 2 || page[0].TenantKey != "a" ||
		page[1].TenantKey != "b" {
		t.Fatalf("first page %+v %v", page, err)
	}

	if page, err = store.ListProviders(ctx, "b", 2); err != nil ||
		len(page) != 1 || page[0].TenantKey != "c" {
		t.Fatalf("second page %+v %v", page, err)
	}

	if _, err = store.ListProviders(
		ctx, "", 0); !errors.Is(err, oidc.ErrInvalidProvider) {
		t.Fatalf("unbounded page: %v", err)
	}

	current, err := store.GetProvider(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}

	update := oidc.ProviderUpdate{
		Issuer: current.Issuer, ClientID: current.ClientID,
		AllowedDomains: []string{"other.example"},
	}

	updated, err := store.UpdateProvider(ctx, "a", update)
	if err != nil || updated.Version != current.Version+1 ||
		len(updated.AllowedDomains) != 1 ||
		updated.AllowedDomains[0] != "other.example" ||
		!updated.SecretRotatedAt.Equal(current.SecretRotatedAt) {
		t.Fatalf("metadata update %+v: %v", updated, err)
	}

	update.ClientID = "different-client"
	if _, err = store.UpdateProvider(
		ctx, "a", update); !errors.Is(err, oidc.ErrSecretRequired) {
		t.Fatalf("client change without secret: %v", err)
	}

	update.ClientSecret = "new-client-secret"
	if _, err = store.UpdateProvider(ctx, "a", update); err != nil {
		t.Fatal(err)
	}

	resolved, err := store.ResolveProvider(ctx, "a")
	if err != nil || resolved.ClientID != "different-client" ||
		resolved.ClientSecret.Reveal() != "new-client-secret" {
		t.Fatalf("resolve after update: %v", err)
	}

	if _, err = store.UpdateProvider(
		ctx, "missing", update); !errors.Is(err, oidc.ErrProviderNotFound) {
		t.Fatalf("update missing: %v", err)
	}

	if _, err = store.RotateProviderSecret(
		ctx, "missing", "x"); !errors.Is(err, oidc.ErrProviderNotFound) {
		t.Fatalf("rotate missing: %v", err)
	}

	if _, err = store.DisableProvider(
		ctx, "missing"); !errors.Is(err, oidc.ErrProviderNotFound) {
		t.Fatalf("disable missing: %v", err)
	}

	disabled, err := store.DisableProvider(ctx, "a")
	if err != nil || !disabled.Disabled {
		t.Fatalf("disable: %v", err)
	}

	if resolved, err = store.ResolveProvider(ctx, "a"); err != nil ||
		!resolved.Disabled {
		t.Fatal("disabled flag not visible to the resolver")
	}

	if enabled, err := store.EnableProvider(ctx, "a"); err != nil ||
		enabled.Disabled {
		t.Fatalf("enable: %v", err)
	}

	if _, err = store.GetProvider(
		ctx, "nobody"); !errors.Is(err, oidc.ErrProviderNotFound) {
		t.Fatalf("get missing: %v", err)
	}

	if _, err = NewProviders(nil, newProtector(t)); err == nil {
		t.Fatal("accepted nil database")
	}

	if _, err = NewProviders(pool, nil); err == nil {
		t.Fatal("accepted nil protector")
	}

	// The table rejects direct writes that bypass validation.
	if _, err = pool.Exec(
		ctx,
		`INSERT INTO pluto_auth_oidc_providers
		(id,tenant_key,issuer,client_id,sealed_secret,allowed_domains,
		created_at,updated_at,secret_rotated_at)
		VALUES ('x','nodomains','https://i','c','\x01','{}',now(),now(),now())`,
	); err == nil {
		t.Fatal("accepted a provider with no allowed domains")
	}
}

// fakeIDP is a TLS OIDC provider. All fakes in a test share one signing key.
type fakeIDP struct {
	t        *testing.T
	server   *httptest.Server
	signer   jose.Signer
	key      *rsa.PrivateKey
	clientID string

	mu        sync.Mutex
	nonce     string
	email     string
	audience  any
	exchanges int
	secret    string
	override  func() string
}

func newFakeIDP(
	t *testing.T,
	key *rsa.PrivateKey,
	signer jose.Signer,
	clientID, email string,
) *fakeIDP {
	t.Helper()

	p := &fakeIDP{
		t: t, key: key, signer: signer, clientID: clientID, email: email,
	}
	p.server = httptest.NewTLSServer(http.HandlerFunc(p.serve))
	t.Cleanup(p.server.Close)

	return p
}

func (p *fakeIDP) issuer() string { return p.server.URL }

func (p *fakeIDP) calls() int {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.exchanges
}

func (p *fakeIDP) token() string {
	now := time.Now()

	claims := map[string]any{
		"iss": p.issuer(), "sub": "subject-" + p.clientID, "aud": p.clientID,
		"exp": now.Add(time.Minute).Unix(), "iat": now.Unix(),
		"nonce": p.nonce, "email": p.email, "email_verified": true,
	}
	if p.audience != nil {
		claims["aud"] = p.audience
	}

	payload, _ := json.Marshal(claims)

	signed, err := p.signer.Sign(payload)
	if err != nil {
		p.t.Error(err)

		return ""
	}

	raw, _ := signed.CompactSerialize()

	return raw
}

func (p *fakeIDP) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	issuer := p.issuer()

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
		_, p.secret, _ = r.BasicAuth()

		raw := p.token()
		if p.override != nil {
			raw = p.override()
		}

		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "private", "token_type": "Bearer", "id_token": raw,
		})
	default:
		http.NotFound(w, r)
	}
}

type tenantEnv struct {
	pool      *pgxpool.Pool
	providers *ProviderStore
	service   *oidc.TenantService
	manager   *auth.Manager
	handler   http.Handler
	a, b      *fakeIDP
}

func newTenantEnv(t *testing.T) *tenantEnv {
	t.Helper()

	pool := providerDatabase(t)
	ctx := context.Background()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}

	env := &tenantEnv{
		pool: pool,
		a:    newFakeIDP(t, key, signer, "client-a", "ann@a.example"),
		b:    newFakeIDP(t, key, signer, "client-b", "bob@b.example"),
	}

	env.providers, err = NewProviders(pool, newProtector(t))
	if err != nil {
		t.Fatal(err)
	}

	for tenant, p := range map[string]*fakeIDP{
		"tenant-a": env.a, "tenant-b": env.b,
	} {
		_, err = env.providers.CreateProvider(ctx, oidc.NewProvider{
			TenantKey:    tenant,
			Issuer:       p.issuer(),
			ClientID:     p.clientID,
			ClientSecret: oidc.Secret("secret-for-" + p.clientID),
			AllowedDomains: []string{
				p.email[strings.IndexByte(p.email, '@')+1:],
			},
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	pending, err := New(pool, randomKey(), 100)
	if err != nil {
		t.Fatal(err)
	}

	sessions, err := postgres.NewLocal(pool)
	if err != nil {
		t.Fatal(err)
	}

	env.manager, err = auth.New(sessions, auth.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}

	hc := env.a.server.Client()
	hc.Timeout = 5 * time.Second

	env.service, err = oidc.NewTenantService(oidc.TenantConfig{
		Providers: env.providers, Transactions: pending, Accounts: pending,
		Sessions: env.manager, HTTPClient: hc, AllowEnrollment: true,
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

	env.handler, err = oidchttp.NewTenant(env.service, oidchttp.TenantConfig{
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

	return env
}

func (e *tenantEnv) begin(
	t *testing.T,
	host string,
	p *fakeIDP,
) (*http.Cookie, string) {
	t.Helper()

	req := httptest.NewRequest("POST", "https://"+host+"/begin", nil)
	req.Header.Set("Origin", "https://"+host)

	result := httptest.NewRecorder()
	e.handler.ServeHTTP(result, req)

	if result.Code != 303 {
		t.Fatalf("begin %s: %d %s", host, result.Code, result.Body.String())
	}

	parsed, _ := url.Parse(result.Header().Get("Location"))
	query := parsed.Query()

	p.mu.Lock()

	p.nonce = query.Get("nonce")
	p.mu.Unlock()

	return result.Result().Cookies()[0], query.Get("state")
}

func (e *tenantEnv) callback(
	host string,
	cookie *http.Cookie,
	state string,
) *httptest.ResponseRecorder {
	req := httptest.NewRequest(
		"GET", "https://"+host+"/callback?state="+state+"&code=test", nil)
	req.AddCookie(cookie)

	result := httptest.NewRecorder()
	e.handler.ServeHTTP(result, req)

	return result
}

func TestTwoTenantsSignInIndependently(t *testing.T) {
	env := newTenantEnv(t)
	ctx := context.Background()

	var subjects []string

	for host, p := range map[string]*fakeIDP{
		"a.app.example": env.a, "b.app.example": env.b,
	} {
		cookie, state := env.begin(t, host, p)

		result := env.callback(host, cookie, state)
		if result.Code != 303 || result.Header().Get("Location") != "/home" {
			t.Fatalf("%s: callback %d %s", host, result.Code,
				result.Body.String())
		}

		var token string

		for _, c := range result.Result().Cookies() {
			if c.Name == httpauth.CookieName {
				token = c.Value
			}
		}

		session, err := env.manager.Authenticate(ctx, token)
		if err != nil || session.Authentication.Primary != auth.MethodOIDC {
			t.Fatalf("%s: session %v", host, err)
		}

		subjects = append(subjects, session.SubjectID)

		if p.calls() != 1 {
			t.Fatalf("%s: %d exchanges at own provider", host, p.calls())
		}
	}

	if subjects[0] == subjects[1] {
		t.Fatal("distinct tenant identities collapsed into one account")
	}

	if env.a.secret != "secret-for-client-a" ||
		env.b.secret != "secret-for-client-b" {
		t.Fatal("tenant used another tenant's client secret")
	}
}

func TestCeremonyCannotCrossTenantsOverHTTP(t *testing.T) {
	env := newTenantEnv(t)

	cookieA, state := env.begin(t, "a.app.example", env.a)
	cookieB, _ := env.begin(t, "b.app.example", env.b)

	// The attacker presents tenant A's state and browser value as tenant B.
	forged := *cookieB
	forged.Value = cookieA.Value

	if result := env.callback(
		"b.app.example",
		&forged,
		state,
	); result.Code != 401 {
		t.Fatalf("cross-tenant callback status %d", result.Code)
	}

	// Without B's cookie name the browser binding does not even match.
	if result := env.callback(
		"b.app.example",
		cookieA,
		state,
	); result.Code != 401 {
		t.Fatalf("cross-tenant cookie status %d", result.Code)
	}

	if env.a.calls() != 0 || env.b.calls() != 0 {
		t.Fatal("provider exchange for a cross-tenant ceremony")
	}
}

func TestTypedCrossTenantErrors(t *testing.T) {
	ctx := context.Background()

	const browser = "server-browser-binding-01234567890123456789"

	begin := func(env *tenantEnv, tenant string, p *fakeIDP) string {
		t.Helper()

		location, err := env.service.Begin(ctx, tenant, browser)
		if err != nil {
			t.Fatal(err)
		}

		parsed, _ := url.Parse(location)

		p.mu.Lock()

		p.nonce = parsed.Query().Get("nonce")
		p.mu.Unlock()

		return parsed.Query().Get("state")
	}

	t.Run("state started for A completed under B", func(t *testing.T) {
		env := newTenantEnv(t)
		state := begin(env, "tenant-a", env.b)

		_, err := env.service.SignIn(ctx, "tenant-b", state, browser, "code")
		if !errors.Is(err, oidc.ErrTenantMismatch) {
			t.Fatalf("expected ErrTenantMismatch, got %v", err)
		}

		if env.a.calls()+env.b.calls() != 0 {
			t.Fatal("exchanged a cross-tenant ceremony")
		}
	})

	t.Run("token from A's issuer in B", func(t *testing.T) {
		env := newTenantEnv(t)
		env.b.override = func() string {
			env.a.nonce = env.b.nonce

			return env.a.token()
		}
		state := begin(env, "tenant-b", env.b)

		_, err := env.service.SignIn(ctx, "tenant-b", state, browser, "code")
		if !errors.Is(err, oidc.ErrIssuerMismatch) {
			t.Fatalf("expected ErrIssuerMismatch, got %v", err)
		}
	})

	t.Run("token with A's audience in B", func(t *testing.T) {
		env := newTenantEnv(t)
		env.b.audience = "client-a"
		state := begin(env, "tenant-b", env.b)

		_, err := env.service.SignIn(ctx, "tenant-b", state, browser, "code")
		if !errors.Is(err, oidc.ErrAudienceMismatch) {
			t.Fatalf("expected ErrAudienceMismatch, got %v", err)
		}
	})

	t.Run("email domain outside the allowed list", func(t *testing.T) {
		env := newTenantEnv(t)
		env.b.email = "eve@evil.example"
		state := begin(env, "tenant-b", env.b)

		_, err := env.service.SignIn(ctx, "tenant-b", state, browser, "code")
		if !errors.Is(err, oidc.ErrDomainNotAllowed) {
			t.Fatalf("expected ErrDomainNotAllowed, got %v", err)
		}
	})

	t.Run("disabled provider blocks new sign-ins", func(t *testing.T) {
		env := newTenantEnv(t)
		state := begin(env, "tenant-a", env.a)

		if _, err := env.providers.DisableProvider(
			ctx, "tenant-a"); err != nil {
			t.Fatal(err)
		}

		_, err := env.service.SignIn(ctx, "tenant-a", state, browser, "code")
		if !errors.Is(err, oidc.ErrProviderDisabled) || env.a.calls() != 0 {
			t.Fatalf("completed on a disabled provider: %v", err)
		}

		if _, err = env.service.Begin(
			ctx,
			"tenant-a",
			browser,
		); !errors.Is(err, oidc.ErrProviderDisabled) {
			t.Fatalf("began on a disabled provider: %v", err)
		}

		// Other tenants are unaffected.
		state = begin(env, "tenant-b", env.b)
		if _, err = env.service.SignIn(
			ctx, "tenant-b", state, browser, "code"); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("rotation replaces the exchanged secret", func(t *testing.T) {
		env := newTenantEnv(t)
		state := begin(env, "tenant-a", env.a)

		if _, err := env.service.SignIn(
			ctx, "tenant-a", state, browser, "code"); err != nil {
			t.Fatal(err)
		}

		if _, err := env.providers.RotateProviderSecret(
			ctx, "tenant-a", "rotated-client-secret"); err != nil {
			t.Fatal(err)
		}

		state = begin(env, "tenant-a", env.a)
		if _, err := env.service.SignIn(
			ctx, "tenant-a", state, browser, "code"); err != nil {
			t.Fatal(err)
		}

		if env.a.secret != "rotated-client-secret" {
			t.Fatalf("exchange used %q after rotation", env.a.secret)
		}
	})

	t.Run("unknown tenant", func(t *testing.T) {
		env := newTenantEnv(t)

		if _, err := env.service.Begin(
			ctx,
			"tenant-z",
			browser,
		); !errors.Is(err, oidc.ErrTenantUnavailable) {
			t.Fatalf("unknown tenant: %v", err)
		}
	})
}
