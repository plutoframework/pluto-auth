package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	auth "github.com/plutoframework/pluto-auth"
	"github.com/plutoframework/pluto-auth/stores/memory"

	"github.com/go-jose/go-jose/v4"
)

// idp is a fake TLS OIDC provider. All providers in a test share one signing
// key so cross-tenant rejection cannot be explained by a bad signature.
type idp struct {
	t        *testing.T
	server   *httptest.Server
	signer   jose.Signer
	key      *rsa.PrivateKey
	clientID string

	mu        sync.Mutex
	nonce     string
	email     string
	verified  bool
	subject   string
	exchanges int
	basic     string
	rawToken  func() string
	audience  any
	issuerOvr string
}

func newKey(t *testing.T) (*rsa.PrivateKey, jose.Signer) {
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

	return key, signer
}

func newIDP(
	t *testing.T,
	key *rsa.PrivateKey,
	signer jose.Signer,
	clientID, email string,
) *idp {
	t.Helper()

	p := &idp{
		t: t, key: key, signer: signer, clientID: clientID,
		email: email, verified: true, subject: "user-" + clientID,
	}
	p.server = httptest.NewTLSServer(http.HandlerFunc(p.serve))
	t.Cleanup(p.server.Close)

	return p
}

func (p *idp) issuer() string { return p.server.URL }

func (p *idp) setNonce(nonce string) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.nonce = nonce
}

func (p *idp) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.exchanges
}

func (p *idp) sign(claims map[string]any) string {
	payload, _ := json.Marshal(claims)

	signed, err := p.signer.Sign(payload)
	if err != nil {
		p.t.Error(err)

		return ""
	}

	raw, err := signed.CompactSerialize()
	if err != nil {
		p.t.Error(err)
	}

	return raw
}

// token signs a valid ID token for this provider with optional overrides.
func (p *idp) token() string {
	now := time.Now()
	claims := map[string]any{
		"iss": p.issuer(), "sub": p.subject, "aud": p.clientID,
		"exp": now.Add(time.Minute).Unix(), "iat": now.Unix(),
		"nonce": p.nonce,
	}

	if p.email != "" {
		claims["email"], claims["email_verified"] = p.email, p.verified
	}

	if p.audience != nil {
		claims["aud"] = p.audience
	}

	if p.issuerOvr != "" {
		claims["iss"] = p.issuerOvr
	}

	return p.sign(claims)
}

func (p *idp) serve(w http.ResponseWriter, r *http.Request) {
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
		_, p.basic, _ = r.BasicAuth()

		raw := p.token()
		if p.rawToken != nil {
			raw = p.rawToken()
		}

		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "private", "token_type": "Bearer", "id_token": raw,
		})
	default:
		http.NotFound(w, r)
	}
}

// flowStore is a map-backed Transactions that records the last transaction.
type flowStore struct {
	mu   sync.Mutex
	txs  map[string]Transaction
	last Transaction
}

func newFlowStore() *flowStore {
	return &flowStore{txs: make(map[string]Transaction)}
}

func (s *flowStore) Save(_ context.Context, tx Transaction) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.txs[tx.State], s.last = tx, tx

	return nil
}

func (s *flowStore) Consume(
	_ context.Context,
	state string,
	browser [32]byte,
	now time.Time,
) (Transaction, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, ok := s.txs[state]
	if !ok || tx.BrowserDigest != browser || !now.Before(tx.Expires) {
		return Transaction{}, ErrDenied
	}

	delete(s.txs, state)

	return tx, nil
}

// accountBook is an Accounts fake keyed by issuer and subject.
type accountBook struct {
	mu       sync.Mutex
	accounts map[[2]string]string
}

func (a *accountBook) ResolveIdentity(
	_ context.Context,
	identity Identity,
	enroll bool,
) (auth.AccountState, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.accounts == nil {
		a.accounts = make(map[[2]string]string)
	}

	key := [2]string{identity.Issuer(), identity.Subject()}

	id, ok := a.accounts[key]
	if !ok {
		if !enroll {
			return auth.AccountState{}, ErrDenied
		}

		sum := sha256.Sum256([]byte(key[0] + "\x00" + key[1]))
		id = "acct_" + string(rune('a'+sum[0]%26)) + key[1]
		a.accounts[key] = id
	}

	return auth.AccountState{SubjectID: id, Version: 1}, nil
}

// accountSessions lets the process-local store back authenticated issuance.
type accountSessions struct{ *memory.Store }

func (a accountSessions) CreateAuthenticated(
	ctx context.Context,
	digest auth.Digest,
	session auth.Session,
) error {
	return a.Create(ctx, digest, session)
}

const testBrowser = "server-browser-binding-01234567890123456789"

type tenantRig struct {
	service   *TenantService
	providers *MemoryProviders
	store     *flowStore
	a, b      *idp
	secrets   *AESProtector
}

func newRig(t *testing.T) *tenantRig {
	t.Helper()

	key, signer := newKey(t)
	rig := &tenantRig{
		store: newFlowStore(),
		a:     newIDP(t, key, signer, "client-a", "ann@a.example"),
		b:     newIDP(t, key, signer, "client-b", "bob@b.example"),
	}

	var err error

	rig.secrets, err = NewAESProtector(
		1, map[uint32][]byte{1: sealingKey(t)})
	if err != nil {
		t.Fatal(err)
	}

	rig.providers, err = NewMemoryProviders(rig.secrets, nil)
	if err != nil {
		t.Fatal(err)
	}

	for tenant, p := range map[string]*idp{"tenant-a": rig.a, "tenant-b": rig.b} {
		_, err = rig.providers.CreateProvider(
			context.Background(),
			NewProvider{
				TenantKey: tenant, Issuer: p.issuer(), ClientID: p.clientID,
				ClientSecret:   Secret("secret-for-" + p.clientID),
				AllowedDomains: []string{domainOf(p.email)},
			},
		)
		if err != nil {
			t.Fatal(err)
		}
	}

	sessions, err := memory.New(100)
	if err != nil {
		t.Fatal(err)
	}

	manager, err := auth.New(accountSessions{sessions}, auth.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}

	hc := rig.a.server.Client()
	hc.Timeout = 5 * time.Second

	rig.service, err = NewTenantService(TenantConfig{
		Providers: rig.providers, Transactions: rig.store,
		Accounts: &accountBook{}, Sessions: manager,
		RedirectURL: func(tenant string) string {
			return "https://" + tenant + ".app.example/callback"
		},
		HTTPClient: hc, AllowEnrollment: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	return rig
}

func domainOf(email string) string {
	for i := len(email) - 1; i >= 0; i-- {
		if email[i] == '@' {
			return email[i+1:]
		}
	}

	return ""
}

func sealingKey(t *testing.T) []byte {
	t.Helper()

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}

	return key
}

// begin starts a ceremony and returns its state, wiring the nonce to the idp.
func (r *tenantRig) begin(t *testing.T, tenant string, p *idp) string {
	t.Helper()

	if _, err := r.service.Begin(
		context.Background(), tenant, testBrowser); err != nil {
		t.Fatal(err)
	}

	r.store.mu.Lock()

	tx := r.store.last
	r.store.mu.Unlock()

	if p != nil {
		p.setNonce(tx.Nonce)
	}

	return tx.State
}

// lookalikeBook resolves strictly by issuer and subject, as production stores
// do, and records what it was asked to resolve.
type lookalikeBook struct{ resolved []string }

func (l *lookalikeBook) ResolveIdentity(
	_ context.Context,
	identity Identity,
	_ bool,
) (auth.AccountState, error) {
	l.resolved = append(l.resolved, identity.Issuer()+"|"+identity.Subject())

	return auth.AccountState{
		SubjectID: "external:" + identity.Issuer() + "|" + identity.Subject(),
		Version:   1,
	}, nil
}
