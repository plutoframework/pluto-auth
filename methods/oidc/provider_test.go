package oidc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

const secretValue = "super-secret-client-value-4242"

func newProviders(t *testing.T) *MemoryProviders {
	t.Helper()

	protector, err := NewAESProtector(1, map[uint32][]byte{1: sealingKey(t)})
	if err != nil {
		t.Fatal(err)
	}

	providers, err := NewMemoryProviders(protector, nil)
	if err != nil {
		t.Fatal(err)
	}

	return providers
}

func validProvider() NewProvider {
	return NewProvider{
		TenantKey: "acme", Issuer: "https://login.acme.example",
		ClientID: "acme-client", ClientSecret: secretValue,
		AllowedDomains: []string{"Acme.Example", "acme.example", "acme.org"},
	}
}

func TestProviderAdminLifecycle(t *testing.T) {
	ctx := context.Background()
	providers := newProviders(t)

	created, err := providers.CreateProvider(ctx, validProvider())
	if err != nil {
		t.Fatal(err)
	}

	if want := []string{"acme.example", "acme.org"}; !equal(
		created.AllowedDomains, want) {
		t.Fatalf("domains %v", created.AllowedDomains)
	}

	if _, err = providers.CreateProvider(
		ctx, validProvider()); !errors.Is(err, ErrProviderExists) {
		t.Fatalf("duplicate tenant: %v", err)
	}

	update := ProviderUpdate{
		Issuer: created.Issuer, ClientID: created.ClientID,
		AllowedDomains: []string{"new.example"},
	}

	updated, err := providers.UpdateProvider(ctx, "acme", update)
	if err != nil || updated.Version != created.Version+1 ||
		!equal(updated.AllowedDomains, []string{"new.example"}) ||
		!updated.SecretRotatedAt.Equal(created.SecretRotatedAt) {
		t.Fatalf("metadata update: %+v %v", updated, err)
	}

	// A changed issuer or client without a new secret would send the old
	// secret to a different endpoint.
	for _, bad := range []ProviderUpdate{
		{
			Issuer: "https://other.example", ClientID: "acme-client",
			AllowedDomains: []string{"new.example"},
		},
		{
			Issuer: created.Issuer, ClientID: "other-client",
			AllowedDomains: []string{"new.example"},
		},
	} {
		if _, err = providers.UpdateProvider(
			ctx, "acme", bad); !errors.Is(err, ErrSecretRequired) {
			t.Fatalf("expected ErrSecretRequired, got %v", err)
		}
	}

	update.Issuer, update.ClientSecret = "https://other.example", "next-secret"

	if _, err = providers.UpdateProvider(ctx, "acme", update); err != nil {
		t.Fatal(err)
	}

	resolved, err := providers.ResolveProvider(ctx, "acme")
	if err != nil || resolved.ClientSecret.Reveal() != "next-secret" ||
		resolved.Issuer != "https://other.example" {
		t.Fatalf("resolve after update: %v", err)
	}

	if _, err = providers.UpdateProvider(
		ctx, "missing", update); !errors.Is(err, ErrProviderNotFound) {
		t.Fatalf("update missing: %v", err)
	}

	disabled, err := providers.DisableProvider(ctx, "acme")
	if err != nil || !disabled.Disabled {
		t.Fatalf("disable: %+v %v", disabled, err)
	}

	enabled, err := providers.EnableProvider(ctx, "acme")
	if err != nil || enabled.Disabled {
		t.Fatalf("enable: %+v %v", enabled, err)
	}
}

func equal(
	a, b []string,
) bool {
	return strings.Join(a, ",") == strings.Join(b, ",")
}

func TestProviderListPagesMetadata(t *testing.T) {
	ctx := context.Background()
	providers := newProviders(t)

	for _, key := range []string{"c", "a", "b"} {
		input := validProvider()
		input.TenantKey = key

		if _, err := providers.CreateProvider(ctx, input); err != nil {
			t.Fatal(err)
		}
	}

	page, err := providers.ListProviders(ctx, "", 2)
	if err != nil || len(page) != 2 || page[0].TenantKey != "a" ||
		page[1].TenantKey != "b" {
		t.Fatalf("first page %+v %v", page, err)
	}

	page, err = providers.ListProviders(ctx, "b", 2)
	if err != nil || len(page) != 1 || page[0].TenantKey != "c" {
		t.Fatalf("second page %+v %v", page, err)
	}

	for _, limit := range []int{0, -1, 1001} {
		if _, err = providers.ListProviders(
			ctx, "", limit); !errors.Is(err, ErrInvalidProvider) {
			t.Fatalf("limit %d: %v", limit, err)
		}
	}
}

func TestSecretNeverAppearsInOutputOrLogs(t *testing.T) {
	ctx := context.Background()
	providers := newProviders(t)

	var logs bytes.Buffer

	log := slog.New(slog.NewJSONHandler(&logs, nil))

	created, err := providers.CreateProvider(ctx, validProvider())
	if err != nil {
		t.Fatal(err)
	}

	rotated, err := providers.RotateProviderSecret(
		ctx, "acme", Secret(secretValue+"-rotated"))
	if err != nil {
		t.Fatal(err)
	}

	read, err := providers.GetProvider(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}

	list, err := providers.ListProviders(ctx, "", 10)
	if err != nil {
		t.Fatal(err)
	}

	resolved, err := providers.ResolveProvider(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}

	var output strings.Builder

	for _, value := range []any{
		created, rotated, read, list, resolved,
		validProvider(),
		ProviderUpdate{ClientSecret: secretValue},
	} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%x", "%d", "%q"} {
			fmt.Fprintf(&output, format, value)
		}

		encoded, marshalErr := json.Marshal(value)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}

		output.Write(encoded)
		log.Info("provider", "value", value, "secret", resolved.ClientSecret)
		log.Info("provider", slog.Any("value", value))
	}

	log.Info("error", "err", fmt.Errorf("wrapped: %v", resolved))

	for _, leak := range []string{secretValue, "-rotated"} {
		if strings.Contains(output.String(), leak) ||
			strings.Contains(logs.String(), leak) {
			t.Fatalf("secret leaked via %q", leak)
		}
	}

	if resolved.ClientSecret.Reveal() != secretValue+"-rotated" {
		t.Fatal("resolver must return the rotated secret to sign-in")
	}
}

func TestSecretSealedAtRestAndRotationReplacesIt(t *testing.T) {
	ctx := context.Background()
	providers := newProviders(t)

	if _, err := providers.CreateProvider(ctx, validProvider()); err != nil {
		t.Fatal(err)
	}

	before := append([]byte(nil), providers.records["acme"].sealed...)
	if bytes.Contains(before, []byte(secretValue)) {
		t.Fatal("secret stored in plaintext")
	}

	rotated, err := providers.RotateProviderSecret(ctx, "acme", "replacement")
	if err != nil {
		t.Fatal(err)
	}

	after := providers.records["acme"].sealed
	if bytes.Equal(before, after) || rotated.Version != 2 ||
		!rotated.SecretRotatedAt.After(rotated.CreatedAt) &&
			!rotated.SecretRotatedAt.Equal(rotated.CreatedAt) {
		t.Fatal("rotation did not replace the sealed value")
	}

	resolved, err := providers.ResolveProvider(ctx, "acme")
	if err != nil || resolved.ClientSecret.Reveal() != "replacement" {
		t.Fatalf("old secret still resolves: %v", err)
	}

	// Ciphertext moved to another tenant must not open.
	providers.records["other"] = &memoryProvider{
		Provider: Provider{TenantKey: "other", ID: "x"}, sealed: after,
	}

	if _, err = providers.ResolveProvider(ctx, "other"); err == nil {
		t.Fatal("sealed secret opened under another tenant")
	}
}

func TestProviderValidation(t *testing.T) {
	ctx := context.Background()
	providers := newProviders(t)

	mutations := map[string]func(*NewProvider){
		"empty tenant":  func(p *NewProvider) { p.TenantKey = "" },
		"long tenant":   func(p *NewProvider) { p.TenantKey = strings.Repeat("t", 256) },
		"control":       func(p *NewProvider) { p.TenantKey = "a\nb" },
		"http issuer":   func(p *NewProvider) { p.Issuer = "http://login.example" },
		"issuer query":  func(p *NewProvider) { p.Issuer = "https://login.example?x=1" },
		"no client":     func(p *NewProvider) { p.ClientID = "" },
		"no secret":     func(p *NewProvider) { p.ClientSecret = "" },
		"huge secret":   func(p *NewProvider) { p.ClientSecret = Secret(strings.Repeat("s", 1025)) },
		"no domains":    func(p *NewProvider) { p.AllowedDomains = nil },
		"wildcard":      func(p *NewProvider) { p.AllowedDomains = []string{"*.example.com"} },
		"email":         func(p *NewProvider) { p.AllowedDomains = []string{"a@example.com"} },
		"single label":  func(p *NewProvider) { p.AllowedDomains = []string{"localhost"} },
		"leading dash":  func(p *NewProvider) { p.AllowedDomains = []string{"-a.example.com"} },
		"unicode":       func(p *NewProvider) { p.AllowedDomains = []string{"bücher.example"} },
		"trailing dot":  func(p *NewProvider) { p.AllowedDomains = []string{"example.com."} },
		"too many":      func(p *NewProvider) { p.AllowedDomains = manyDomains(65) },
		"empty element": func(p *NewProvider) { p.AllowedDomains = []string{""} },
	}

	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			input := validProvider()
			mutate(&input)

			if _, err := providers.CreateProvider(
				ctx, input); !errors.Is(err, ErrInvalidProvider) {
				t.Fatalf("accepted invalid provider: %v", err)
			}
		})
	}
}

func manyDomains(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("d%d.example.com", i)
	}

	return out
}

func TestAESProtector(t *testing.T) {
	ctx := context.Background()
	key := sealingKey(t)

	protector, err := NewAESProtector(2, map[uint32][]byte{2: key})
	if err != nil {
		t.Fatal(err)
	}

	sealed, err := protector.Seal(ctx, "bind", []byte("secret"))
	if err != nil || bytes.Contains(sealed, []byte("secret")) {
		t.Fatalf("seal: %v", err)
	}

	if _, err = protector.Open(ctx, "other", sealed); err == nil {
		t.Fatal("opened under a different binding")
	}

	tampered := append([]byte(nil), sealed...)
	tampered[len(tampered)-1] ^= 1

	if _, err = protector.Open(ctx, "bind", tampered); err == nil {
		t.Fatal("opened tampered ciphertext")
	}

	if _, err = protector.Open(ctx, "bind", sealed[:3]); err == nil {
		t.Fatal("opened truncated ciphertext")
	}

	// Rotation keeps old keys readable and seals with the new active key.
	ring, err := NewAESProtector(3, map[uint32][]byte{2: key, 3: sealingKey(t)})
	if err != nil {
		t.Fatal(err)
	}

	plain, err := ring.Open(ctx, "bind", sealed)
	if err != nil || string(plain) != "secret" {
		t.Fatalf("old key unreadable after ring rotation: %v", err)
	}

	for _, bad := range []struct {
		active uint32
		keys   map[uint32][]byte
	}{
		{0, map[uint32][]byte{1: key}},
		{1, nil},
		{2, map[uint32][]byte{1: key}},
		{1, map[uint32][]byte{1: make([]byte, 32)}},
		{1, map[uint32][]byte{1: key[:16]}},
	} {
		if _, err = NewAESProtector(bad.active, bad.keys); !errors.Is(
			err, ErrConfig) {
			t.Fatalf("accepted invalid key ring: %v", err)
		}
	}

	if _, err = NewMemoryProviders(nil, nil); !errors.Is(err, ErrConfig) {
		t.Fatalf("accepted nil protector: %v", err)
	}
}

func FuzzNormalizeDomains(f *testing.F) {
	f.Add("example.com")
	f.Add("*.example.com")
	f.Fuzz(func(t *testing.T, domain string) {
		out, err := NormalizeDomains([]string{domain})
		if err != nil {
			return
		}

		if len(out) != 1 || out[0] != strings.ToLower(domain) ||
			strings.ContainsAny(out[0], "@*/ \x00") {
			t.Fatalf("unsafe domain %q -> %v", domain, out)
		}
	})
}
