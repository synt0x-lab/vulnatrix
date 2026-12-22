#!/usr/bin/env bash
# Imports the exports in dist/ with the importers of the target tools. Needs
# Docker and, once, tools/contract/images.sh. Targets run in parallel, without
# access to the internet; everything started here is removed at the end.
#   tools/contract/run.sh [sysreptor|ghostwriter|defectdojo|pwndoc|pwndoc-ng ...]
set -euo pipefail
cd "$(dirname "$0")/../.."
here=$PWD/tools/contract
expected=$(jq '.findings | length' dist/vulnatrix.json)
net=vulnatrix-contract-$$
logs=$(mktemp -d)
in=$(mktemp -d) # a copy that the users inside the images may read
cp dist/vulnatrix* dist/contract/* "$in"
chmod -R a+rX "$in"
cleanup() {
  docker ps -aq --filter "label=$net" | xargs -r docker rm -fv >/dev/null
  docker network rm "$net" >/dev/null 2>&1 || true
  rm -rf "$logs" "$in"
}
trap cleanup EXIT
docker network create --internal "$net" >/dev/null
run() { docker run --label "$net" --network "$net" -v "$in:/in:ro" -v "$here:/contract:ro" "$@"; }

postgres() { # name
  run -d --name "$net-$1-db" --memory 512m --tmpfs /var/lib/postgresql/data -e POSTGRES_USER=t -e POSTGRES_PASSWORD=t \
    -e POSTGRES_DB=t postgres:17-alpine -c fsync=off -c full_page_writes=off -c synchronous_commit=off >/dev/null
  for _ in $(seq 60); do
    # Over TCP: the temporary server of the first start listens on the socket only.
    docker exec "$net-$1-db" pg_isready -q -h 127.0.0.1 -U t && return
    sleep 0.5
  done
  return 1
}
script() { echo "exec(open('/contract/$1.py').read().replace('EXPECTED', '$expected', 1))"; }

sysreptor() {
  postgres sysreptor
  run --rm --memory 2g --entrypoint sh -e SECRET_KEY=contract -e DATABASE_HOST="$net-sysreptor-db" -e DATABASE_NAME=t \
    -e DATABASE_USER=t -e DATABASE_PASSWORD=t syslifters/sysreptor:2026.123 \
    -c 'python3 manage.py migrate -v0 && python3 manage.py shell -c "$1"' sh "$(script sysreptor)"
}
ghostwriter() {
  postgres ghostwriter
  run --rm --memory 2g -e DATABASE_URL="postgres://t:t@$net-ghostwriter-db:5432/t" -e DJANGO_SETTINGS_MODULE=config.settings.local \
    -e USE_DOCKER=no -e HASURA_ACTION_SECRET=contract -e DJANGO_JWT_SECRET_KEY=contract vulnatrix-contract-ghostwriter:7.3.9 \
    sh -c 'python manage.py migrate -v0 && python manage.py loaddata -v0 ghostwriter/reporting/fixtures/initial.json && python manage.py shell -c "$1"' sh "$(script ghostwriter)"
}
defectdojo() { # parsers only, no database
  run --rm --memory 2g --entrypoint sh -e DD_SECRET_KEY=contract -e DD_CREDENTIAL_AES_256_KEY=contract \
    -e DD_DATABASE_URL=postgresql://t:t@nowhere:5432/t defectdojo/defectdojo-django:3.6.200 \
    -c 'python3 manage.py shell -c "$1"' sh "$(script defectdojo)"
}
pwndoc_image() { # name image, yes if it stores CVSS 4.0
  # PwnDoc-NG has the host name of its database in its configuration.
  run -d --name "$net-$1-db" --network-alias "mongo-$1" --memory 512m --tmpfs /data/db mongo:4.2.15 >/dev/null
  run -d --name "$net-$1" --memory 1g -e DB_SERVER="$net-$1-db" -e DB_NAME=t \
    -e MONGODB_URI="mongodb://$net-$1-db:27017/t" "$2" >/dev/null
  docker exec -e NODE_NO_WARNINGS=1 -e CVSS4="$3" "$net-$1" node /contract/pwndoc.mjs || { docker logs --tail 20 "$net-$1"; return 1; }
}
pwndoc() { pwndoc_image pwndoc vulnatrix-contract-pwndoc:1.7.0 yes; }
pwndoc-ng() { pwndoc_image pwndoc-ng vulnatrix-contract-pwndoc-ng:3e52fa6 no; }

[ $# -gt 0 ] || set -- sysreptor ghostwriter defectdojo pwndoc pwndoc-ng
declare -A pids
for t in "$@"; do
  # A new shell, because "set -e" is off inside a function called with "||".
  (set -e; "$t") >"$logs/$t" 2>&1 &
  pids[$t]=$!
done
failed=0
for t in "$@"; do
  if wait "${pids[$t]}"; then
    echo "ok   $t"
    grep -E '^(import|  [^ ])' "$logs/$t" | grep -v 'sysreptor\.' || true
  else
    echo "FAIL $t"
    tail -40 "$logs/$t"
    failed=1
  fi
done
exit $failed
