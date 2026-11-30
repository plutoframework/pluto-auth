module github.com/plutoframework/pluto-auth/stores/postgres/oidc

go 1.25.5

require (
	github.com/go-jose/go-jose/v4 v4.1.4
	github.com/jackc/pgx/v5 v5.11.0
	github.com/plutoframework/pluto-auth v0.4.1-0.20261130201650-25e4329cdfda
	github.com/plutoframework/pluto-auth/methods/oidc v0.1.1
	github.com/plutoframework/pluto-auth/methods/password v0.4.0
	github.com/plutoframework/pluto-auth/stores/postgres v0.5.0
)

require (
	github.com/coreos/go-oidc/v3 v3.21.0 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.2 // indirect
	golang.org/x/crypto v0.55.0 // indirect
	golang.org/x/oauth2 v0.36.0 // indirect
	golang.org/x/sync v0.22.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	golang.org/x/text v0.41.0 // indirect
)

replace github.com/plutoframework/pluto-auth/methods/oidc => ../../../methods/oidc

replace github.com/plutoframework/pluto-auth/stores/postgres => ..

// Development exception: the SSO-required sign-in gate in methods/password
// is not tagged yet. Drop this replace and pin the released version afterwards.
replace github.com/plutoframework/pluto-auth/methods/password => ../../../methods/password
