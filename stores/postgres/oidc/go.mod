module github.com/plutoframework/pluto-auth/stores/postgres/oidc

go 1.25.5

require (
	github.com/go-jose/go-jose/v4 v4.1.4
	github.com/jackc/pgx/v5 v5.11.0
	github.com/plutoframework/pluto-auth v0.4.1-0.20261116020711-c8d27706cbc9
	github.com/plutoframework/pluto-auth/methods/oidc v0.1.1
	github.com/plutoframework/pluto-auth/stores/postgres v0.5.0
)

require (
	github.com/coreos/go-oidc/v3 v3.21.0 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.2 // indirect
	github.com/plutoframework/pluto-auth/methods/password v0.4.0 // indirect
	golang.org/x/crypto v0.55.0 // indirect
	golang.org/x/oauth2 v0.36.0 // indirect
	golang.org/x/sync v0.22.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	golang.org/x/text v0.41.0 // indirect
)

replace github.com/plutoframework/pluto-auth/methods/oidc => ../../../methods/oidc

replace github.com/plutoframework/pluto-auth/stores/postgres => ..
