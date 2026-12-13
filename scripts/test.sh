#!/usr/bin/env bash
# Run the test suite against a throwaway PostgreSQL container.
# Uses TEST_DATABASE_URL instead if it is already set (CI does this).
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ -z "${TEST_DATABASE_URL:-}" ]]; then
  name="honeydash-test-db-$$"
  password="$(python3 -c 'import secrets; print(secrets.token_urlsafe(16))')"
  docker run -d --rm --name "$name" -e POSTGRES_USER=honeydash -e POSTGRES_PASSWORD="$password" \
    -e POSTGRES_DB=honeydash_test -p 127.0.0.1::5432 postgres:16-alpine >/dev/null
  trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
  port="$(docker port "$name" 5432/tcp | head -1 | cut -d: -f2)"
  for _ in $(seq 1 60); do
    docker exec "$name" pg_isready -U honeydash -d honeydash_test >/dev/null 2>&1 && break
    sleep 0.5
  done
  export TEST_DATABASE_URL="postgresql+asyncpg://honeydash:${password}@127.0.0.1:${port}/honeydash_test"
fi

# The active virtualenv's interpreter if there is one; override with PYTHON=...
PYTHON="${PYTHON:-$(command -v python || command -v python3)}"
"$PYTHON" -m pytest "$@"
