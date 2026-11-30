#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
go run ./scripts/commentspacing -formatter "$PWD/scripts/golangci.sh" .
root="$PWD"

python3 - <<'PYTHON'
from pathlib import Path

for path in Path('.').rglob('*'):
    if not path.is_file() or '.git' in path.parts:
        continue
    data = path.read_bytes()
    if b'\0' not in data and len(data.splitlines()) > 1000:
        raise SystemExit(f'File exceeds 1,000 lines: {path}')
PYTHON

for module in . methods/password methods/oidc methods/totp stores/postgres stores/postgres/oidc stores/postgres/totp; do
  cd "$root/$module"
  "$root/scripts/lint.sh" ./...
  go test ./...
  go vet ./...
  go build ./...
done

# Published module graphs must resolve without the development go.work.
for module in . methods/password methods/oidc methods/totp stores/postgres stores/postgres/oidc stores/postgres/totp; do
  cd "$root/$module"
  GOWORK=off go mod tidy -diff
  GOWORK=off go test ./...
done

# Postgres integration suites skip silently without a database. Make that
# visible; a database run also executes mutation-smoke.py. Set
# PLUTO_AUTH_REQUIRE_DATABASE=1 to fail instead of skipping.
if [ -z "${PLUTO_AUTH_TEST_DATABASE_URL:-}" ]; then
  if [ "${PLUTO_AUTH_REQUIRE_DATABASE:-}" = "1" ]; then
    echo "FAIL: PLUTO_AUTH_REQUIRE_DATABASE=1 but" \
      "PLUTO_AUTH_TEST_DATABASE_URL is unset" >&2
    exit 1
  fi
  echo "SKIP: PostgreSQL integration tests and mutation-smoke.py" \
    "(PLUTO_AUTH_TEST_DATABASE_URL unset); CI must run them" >&2
else
  for module in stores/postgres stores/postgres/oidc stores/postgres/totp; do
    cd "$root/$module"
    go test -count=1 ./...
  done
  cd "$root"
  python3 scripts/mutation-smoke.py
fi
