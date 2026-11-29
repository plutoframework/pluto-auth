package oidc

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"

	protocol "github.com/coreos/go-oidc/v3/oidc"
)

// tenantBinding scopes a Client to one resolved tenant provider.
type tenantBinding struct {
	tenant   string
	provider string
	domains  []string
}

func (c *Client) tenantKey() string {
	if c.binding == nil {
		return ""
	}

	return c.binding.tenant
}

// checkTenant rejects a ceremony begun under another tenant or provider. The
// transaction is already consumed, so a mismatch requires a new Begin.
func (c *Client) checkTenant(tx Transaction) error {
	tenant, provider := "", ""
	if c.binding != nil {
		tenant, provider = c.binding.tenant, c.binding.provider
	}

	if tx.TenantKey != tenant || tx.ProviderID != provider {
		return ErrTenantMismatch
	}

	return nil
}

// classify names why verification already failed. It reads claims from an
// unverified token only to choose the error; it never accepts a token.
func (c *Client) classify(raw string) error {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return ErrDenied
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ErrDenied
	}

	var claims struct {
		Issuer   string          `json:"iss"`
		Audience json.RawMessage `json:"aud"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return ErrDenied
	}

	if claims.Issuer != c.issuer {
		return ErrIssuerMismatch
	}

	var audiences []string
	if json.Unmarshal(claims.Audience, &audiences) != nil {
		var one string
		if json.Unmarshal(claims.Audience, &one) == nil {
			audiences = []string{one}
		}
	}

	if !slices.Contains(audiences, c.oauth.ClientID) {
		return ErrAudienceMismatch
	}

	return ErrDenied
}

// checkEmailDomain requires a provider-verified email in an allowed domain.
// The email is used only for this check; it is not stored or used to find or
// merge an account.
func (c *Client) checkEmailDomain(verified *protocol.IDToken) error {
	if c.binding == nil {
		return nil
	}

	var claims struct {
		Email    string `json:"email"`
		Verified bool   `json:"email_verified"`
	}
	if verified.Claims(&claims) != nil || !claims.Verified {
		return ErrDomainNotAllowed
	}

	at := strings.LastIndexByte(claims.Email, '@')
	if at < 1 || strings.Count(claims.Email, "@") != 1 {
		return ErrDomainNotAllowed
	}

	if !slices.Contains(
		c.binding.domains,
		strings.ToLower(claims.Email[at+1:]),
	) {
		return ErrDomainNotAllowed
	}

	return nil
}
