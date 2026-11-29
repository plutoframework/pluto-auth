package oidchttp

import (
	"net/http"

	"github.com/plutoframework/pluto-auth/methods/oidc"
)

// TenantConfig configures the per-tenant handler. It is opt-in: the single
// provider handler from New is unchanged.
type TenantConfig struct {
	Config

	// TenantKey derives the tenant key from trusted application state, such as
	// a verified Host header mapped by the application or a server-side route
	// that the application authorizes. It must not read the key from a query
	// parameter, form field or header a client can choose freely. Begin and
	// callback must resolve to the same key; a ceremony begun under another key
	// is rejected. Return an error to refuse the request.
	TenantKey func(*http.Request) (string, error)
}

// NewTenant mounts begin and callback for a TenantService. The pending-login
// cookie name includes the tenant key, so one tenant's cookie is never sent
// as another tenant's browser binding. Every failure, including tenant,
// provider, issuer, audience and email-domain rejection, returns the same
// generic authentication_failed response; typed reasons are for the host's
// logs only.
func NewTenant(
	service *oidc.TenantService,
	config TenantConfig,
) (*Handler, error) {
	if service == nil || config.TenantKey == nil {
		return nil, oidc.ErrConfig
	}

	return build(service.Sessions(), config.Config, flow{
		tenant: func(r *http.Request) (string, error) {
			key, err := config.TenantKey(r)
			if err != nil {
				return "", err
			}

			if oidc.ValidateTenantKey(key) != nil {
				return "", oidc.ErrTenantUnavailable
			}

			return key, nil
		},
		begin:  service.Begin,
		signIn: service.SignIn,
		issuer: service.Issuer,
	})
}
