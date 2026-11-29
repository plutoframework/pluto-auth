// Package oidchttp adapts OIDC sign-in to browser cookies. Mount with StripPrefix.
package oidchttp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	auth "github.com/plutoframework/pluto-auth"
	"github.com/plutoframework/pluto-auth/httpauth"
	"github.com/plutoframework/pluto-auth/methods/oidc"
)

type Config struct {
	Transport httpauth.Config
	Ingress   func(http.Handler) http.Handler

	// SuccessPath is a fixed local path, never supplied by the browser/provider.
	SuccessPath string

	// CookieNamespace must be stable and unique for each configured client.
	CookieNamespace string
}

type Handler struct {
	flow      flow
	transport *httpauth.Transport
	handler   http.Handler
	namespace string
	success   string
}

// flow is the sign-in backend. tenant is empty for the single environment-
// configured service and never empty for a tenant service.
type flow struct {
	tenant func(*http.Request) (string, error)
	begin  func(ctx context.Context, tenant, binding string) (string, error)
	signIn func(ctx context.Context, tenant, state, binding,
		code string) (auth.IssuedSession, error)
	issuer func(ctx context.Context, tenant string) (string, error)
}

func New(service *oidc.Service, config Config) (*Handler, error) {
	if service == nil {
		return nil, oidc.ErrConfig
	}

	return build(service.Sessions(), config, flow{
		tenant: func(*http.Request) (string, error) { return "", nil },
		begin: func(ctx context.Context, _, binding string) (string, error) {
			return service.Begin(ctx, binding)
		},
		signIn: func(ctx context.Context, _, state, binding,
			code string,
		) (auth.IssuedSession, error) {
			return service.SignIn(ctx, state, binding, code)
		},
		issuer: func(context.Context, string) (string, error) {
			return service.Issuer(), nil
		},
	})
}

func build(
	sessions *auth.Manager,
	config Config,
	f flow,
) (*Handler, error) {
	u, err := url.Parse(config.SuccessPath)
	if sessions == nil || config.Ingress == nil ||
		config.CookieNamespace == "" ||
		err != nil ||
		!strings.HasPrefix(config.SuccessPath, "/") ||
		strings.HasPrefix(config.SuccessPath, "//") ||
		strings.ContainsAny(config.SuccessPath, "\\\r\n") ||
		strings.HasPrefix(
			u.Path,
			"//",
		) || strings.ContainsAny(u.Path, "\\\r\n") ||
		u.Host != "" ||
		u.Scheme != "" ||
		u.RawQuery != "" ||
		u.Fragment != "" {
		return nil, oidc.ErrConfig
	}

	transport, err := httpauth.New(sessions, config.Transport)
	if err != nil {
		return nil, err
	}

	h := &Handler{
		flow:      f,
		transport: transport,
		namespace: config.CookieNamespace,
		success:   config.SuccessPath,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /begin", h.begin)
	mux.HandleFunc("GET /callback", h.callback)

	h.handler = config.Ingress(transport.Guard(mux))
	if h.handler == nil {
		return nil, oidc.ErrConfig
	}

	return h, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	h.handler.ServeHTTP(w, r)
}

// cookieName is stable per namespace. Tenant handlers add the tenant key so a
// pending ceremony cookie from one tenant is never presented to another.
func (h *Handler) cookieName(tenant string) string {
	name := h.namespace
	if tenant != "" {
		name += "\x00" + tenant
	}

	digest := sha256.Sum256([]byte(name))

	return "__Host-pluto_oidc_" + hex.EncodeToString(digest[:8])
}

func deny(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)

	_ = json.NewEncoder(w).
		Encode(map[string]any{"error": map[string]string{"code": "authentication_failed"}})
}

func (h *Handler) begin(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength != 0 || r.URL.RawQuery != "" {
		deny(w)

		return
	}

	var bytes [32]byte

	_, _ = rand.Read(bytes[:])
	binding := base64.RawURLEncoding.EncodeToString(bytes[:])

	tenant, err := h.flow.tenant(r)
	if err != nil {
		deny(w)

		return
	}

	location, err := h.flow.begin(r.Context(), tenant, binding)
	if err != nil {
		deny(w)

		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     h.cookieName(tenant),
		Value:    binding,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   600,
	})

	if r.Header.Get("Accept") == "application/json" {
		w.Header().Set("Content-Type", "application/json")

		_ = json.NewEncoder(w).
			Encode(map[string]any{"data": map[string]string{"authorization_url": location}})

		return
	}

	http.Redirect(w, r, location, http.StatusSeeOther)
}

func (h *Handler) callback(w http.ResponseWriter, r *http.Request) {
	if len(r.URL.RawQuery) > 8192 {
		deny(w)

		return
	}

	tenant, err := h.flow.tenant(r)
	if err != nil {
		deny(w)

		return
	}

	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || query.Get("error") != "" {
		deny(w)

		return
	}

	if iss := query.Get("iss"); iss != "" {
		issuer, issuerErr := h.flow.issuer(r.Context(), tenant)
		if issuerErr != nil || iss != issuer {
			deny(w)

			return
		}
	}

	for _, values := range query {
		if len(values) != 1 {
			deny(w)

			return
		}
	}

	var binding string

	count := 0

	for _, cookie := range r.Cookies() {
		if cookie.Name == h.cookieName(tenant) {
			binding = cookie.Value
			count++
		}
	}

	if count != 1 {
		deny(w)

		return
	}

	issued, err := h.flow.signIn(
		r.Context(),
		tenant,
		query.Get("state"),
		binding,
		query.Get("code"),
	)
	if err != nil {
		deny(w)

		return
	}

	if err := h.transport.WriteCookie(w, issued); err != nil {
		deny(w)

		return
	}

	http.SetCookie(w, &http.Cookie{
		Name: h.cookieName(tenant), Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: -1, Expires: time.Unix(1, 0),
	})
	http.Redirect(w, r, h.success, http.StatusSeeOther)
}
