#!/usr/bin/env bash
# Starts an image the way docker-compose.yml does and checks that it works.
set -euo pipefail
image=$1
id=
fail() { echo "FAIL $image: $1"; if [ -n "$id" ]; then docker logs "$id"; fi; exit 1; }
trap 'if [ -n "$id" ]; then docker rm -fv "$id" >/dev/null; fi' EXIT

start() {
  id=$(docker run -d --read-only --cap-drop ALL --security-opt no-new-privileges \
    -v /data -v /logs -e SERVER_NAME=srv.test -e LOG_FILE=/logs/nectarine.log \
    -p 127.0.0.1:18080:80 -p 127.0.0.1:18443:443 -p 127.0.0.1:12222:22 "$@" "$image")
}
wait_for() {
  for _ in $(seq 50); do
    if docker logs "$id" 2>&1 | grep -q "$1"; then return; fi
    sleep 0.2
  done
  fail "no $1 in the log"
}

# Nothing enabled: it must wait, not exit.
start
wait_for '"event":"idle"'
[ "$(docker inspect -f '{{.State.Running}}' "$id")" = true ] || fail "stopped while idle"
docker rm -fv "$id" >/dev/null

start -e ENABLE_HTTP=true -e ENABLE_HTTPS=true -e ENABLE_SSH=true
wait_for '"proto":"ssh"'
for url in http://127.0.0.1:18080/ https://127.0.0.1:18443/; do
  code=$(curl -sk -o /dev/null -w '%{http_code}' "$url") || fail "$url does not answer"
  [ "$code" = 403 ] || fail "$url returned $code"
done
out=$(ssh -p 12222 -o BatchMode=yes -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=/dev/null root@127.0.0.1 id 2>&1) && fail "ssh let us in"
grep -q "Permission denied" <<<"$out" || fail "ssh said: $out"

if docker logs "$id" 2>&1 | grep -q not_persisted; then fail "/data is not writable"; fi
files=$(mktemp -d)
docker cp "$id:/logs/nectarine.log" "$files" >/dev/null || fail "no log file"
grep -q '"event":"request"' "$files/nectarine.log" || fail "the visit is not in the log file"
docker cp "$id:/usr/share/licenses/nectarine/THIRD_PARTY_LICENSES" "$files" >/dev/null || fail "no license notice"

docker stop "$id" >/dev/null
[ "$(docker inspect -f '{{.State.ExitCode}}' "$id")" = 0 ] || fail "unclean stop"
echo "ok   $image"
