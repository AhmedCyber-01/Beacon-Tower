#!/usr/bin/env bash
# My access tests. They start Beacon-Tower on my own machine with throwaway keys and check what
# each kind of user can do. I only ever point this at my own computer.
#   pip install -r requirements-dev.txt -c constraints.txt
#   bash security-assessment/evidence/access-test.sh
set -euo pipefail
cd "$(dirname "$0")/../.."

work=$(mktemp -d)
export NW_DATABASE_URL="sqlite:///$work/test.db"
NW_ADMIN_API_KEY=$(python3 -c "import secrets; print(secrets.token_hex(32))")
NW_READ_API_KEY=$(python3 -c "import secrets; print(secrets.token_hex(32))")
export NW_ADMIN_API_KEY NW_READ_API_KEY
port=8055
url="http://127.0.0.1:$port"

python3 -m alembic upgrade head >"$work/setup.log" 2>&1
python3 -m uvicorn backend.main:create_app --factory --port "$port" >"$work/server.log" 2>&1 &
server=$!
trap 'kill $server 2>/dev/null || true; rm -rf "$work"' EXIT
for _ in $(seq 30); do curl -s --noproxy '*' "$url/health" >/dev/null && break; sleep 1; done

failed=0
check() { # what I test, the answer I expect, then the request
  local name=$1 want=$2 got
  shift 2
  got=$(curl -s -o /dev/null -w '%{http_code}' --noproxy '*' "$@")
  if [ "$got" = "$want" ]; then mark=PASS; else mark=FAIL; failed=1; fi
  printf '%-4s  %-46s expected %s, got %s\n' "$mark" "$name" "$want" "$got"
}
reader="X-API-Key: $NW_READ_API_KEY"
admin="X-API-Key: $NW_ADMIN_API_KEY"

echo "Blocked cases"
check "No key reads records" 401 "$url/api/v1/records"
check "Wrong key reads records" 401 -H "X-API-Key: wrong" "$url/api/v1/records"
check "Reader opens a raw document" 403 -H "$reader" "$url/api/v1/records/1/raw"
check "Reader starts a collection" 403 -X POST -H "$reader" "$url/api/v1/sources/1/collect"
check "Reader switches a source on" 403 -X PATCH -H "$reader" -H "Content-Type: application/json" -d '{"enabled": true}' "$url/api/v1/sources/1"
echo "Allowed cases"
check "Reader reads records" 200 -H "$reader" "$url/api/v1/records"
check "Admin switches a source on" 200 -X PATCH -H "$admin" -H "Content-Type: application/json" -d '{"enabled": true}' "$url/api/v1/sources/1"

echo "Gaps I looked for"
for _ in $(seq 100); do
  curl -s -o /dev/null -w '%{http_code}\n' --noproxy '*' -H "X-API-Key: guess" "$url/api/v1/records"
done | sort | uniq -c | awk '{print "INFO  100 wrong keys in a row: " $1 " answers of " $2}'
for path in /docs /openapi.json /metrics; do
  echo "INFO  $path without a key: $(curl -s -o /dev/null -w '%{http_code}' --noproxy '*' "$url$path")"
done
exit $failed
