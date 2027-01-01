#!/usr/bin/env bash
# End-to-end tests against a running homelab-cert (the real container image in CI).
# Needs: curl, jq, openssl, python3, unzip.
#   BASE=http://127.0.0.1:8765 ADMIN_USER=admin ADMIN_PASS=... bash tests/e2e.sh
set -euo pipefail

BASE="${BASE:-http://127.0.0.1:8765}"
ADMIN_USER="${ADMIN_USER:-admin}"
ADMIN_PASS="${ADMIN_PASS:-ci-test-pass}"
HOOK_HOST="${HOOK_HOST:-127.0.0.1}"   # how the app reaches this machine (host.docker.internal from a container)
HOOK_PORT="${HOOK_PORT:-18090}"
TLS_PORT="${TLS_PORT:-18443}"

W="$(mktemp -d)"; JAR="$W/jar"; PIDS=()
cleanup() { for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done; rm -rf "$W"; }
trap cleanup EXIT

ok()  { echo "ok   - $*"; }
die() { echo "FAIL - $*" >&2; exit 1; }
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
api() { curl -fsS -b "$JAR" -c "$JAR" -H 'Content-Type: application/json' "$@"; }
expect_code() { local want="$1"; shift; local got; got="$(code "$@")"; [ "$got" = "$want" ] || die "expected HTTP $want, got $got: $*"; }
state() { api "$BASE/api/state"; }
id_of() { state | jq -r --arg n "$1" '.certs[]|select(.name==$n)|.id'; }

fetch_bundle() { # name dir
  local id; id="$(id_of "$1")"; [ -n "$id" ] || die "certificate $1 not found"
  mkdir -p "$2"; curl -fsS -b "$JAR" "$BASE/api/certs/$id/download/bundle" -o "$2/bundle.zip"
  (cd "$2" && unzip -oq bundle.zip)
}

check_leaf() { # dir name rootfile
  local d="$1" n="$2" ca="$3"
  openssl verify -CAfile "$ca" -purpose sslserver "$d/$n.crt" >/dev/null 2>&1 || die "$n: chain does not verify"
  openssl verify -CAfile "$ca" -verify_hostname "$n" "$d/$n.crt" >/dev/null 2>&1 || die "$n: hostname does not verify"
  if openssl verify -CAfile "$ca" -verify_hostname "not-$n" "$d/$n.crt" >/dev/null 2>&1; then die "$n: wrong hostname verified"; fi
  [ "$(openssl x509 -in "$d/$n.crt" -noout -pubkey)" = "$(openssl pkey -in "$d/$n.key" -pubout)" ] || die "$n: key does not match certificate"
  [ "$(grep -c 'BEGIN CERTIFICATE' "$d/$n-fullchain.crt")" = 2 ] || die "$n: full chain should hold 2 certificates"
}

tls_test() { # dir name rootfile
  openssl s_server -quiet -accept "$TLS_PORT" -cert "$1/$2-fullchain.crt" -key "$1/$2.key" -www >/dev/null 2>&1 &
  local pid=$!; PIDS+=("$pid"); local out="" done=""
  for _ in $(seq 1 20); do
    if out="$(openssl s_client -connect "127.0.0.1:$TLS_PORT" -servername "$2" -CAfile "$3" -verify_return_error -verify_hostname "$2" </dev/null 2>&1)"; then done=1; break; fi
    sleep 0.5
  done
  [ -n "$done" ] || { kill "$pid" 2>/dev/null || true; die "$2: TLS handshake failed: $out"; }
  grep -q 'Verify return code: 0 (ok)' <<<"$out" || { kill "$pid" 2>/dev/null || true; die "$2: TLS verify code not 0"; }
  if openssl s_client -connect "127.0.0.1:$TLS_PORT" -servername "$2" -CAfile "$3" -verify_return_error -verify_hostname "wrong.example" </dev/null >/dev/null 2>&1; then
    kill "$pid" 2>/dev/null || true; die "$2: TLS accepted a wrong hostname"
  fi
  kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true
}

# ---------------------------------------------------------------- startup & auth
for i in $(seq 1 60); do
  curl -fs "$BASE/" >/dev/null 2>&1 && break
  if [ "$i" = 60 ]; then die "server did not start"; fi
  sleep 1
done
curl -fsS "$BASE/" -o "$W/index.html"; grep -q 'homelab-cert' "$W/index.html" || die "index page"
ok "serves the web UI"

expect_code 401 "$BASE/api/state"
expect_code 401 "$BASE/api/certs/1/download/key"
expect_code 401 -X POST -H 'Content-Type: application/json' -d '{"username":"'"$ADMIN_USER"'","password":"wrong"}' "$BASE/api/login"
ok "API is locked and bad logins are rejected"

curl -si -X POST -H 'Content-Type: application/json' -d '{"username":"'"$ADMIN_USER"'","password":"'"$ADMIN_PASS"'"}' "$BASE/api/login" -o "$W/login.txt"
grep -qi 'set-cookie:.*httponly' "$W/login.txt" && grep -qi 'set-cookie:.*samesite=strict' "$W/login.txt" || die "session cookie flags"
api -X POST "$BASE/api/login" -d '{"username":"'"$ADMIN_USER"'","password":"'"$ADMIN_PASS"'"}' >/dev/null || die "login"
expect_code 200 -b "$JAR" "$BASE/api/state"
ok "login works and the cookie is HttpOnly + SameSite=Strict"

# ---------------------------------------------------------------- root CA
expect_code 404 "$BASE/ca.crt"
api -X POST "$BASE/api/root" -d '{"name":"CI Root CA","years":5,"key_type":"ec"}' >/dev/null
curl -fsS "$BASE/ca.crt" -o "$W/root.crt"
openssl x509 -in "$W/root.crt" -noout -subject | grep -q 'CI Root CA' || die "root subject"
openssl x509 -in "$W/root.crt" -noout -text | grep -q 'CA:TRUE' || die "root is not a CA"
curl -sI "$BASE/ca.crt" -o "$W/ca.headers"; grep -qi 'application/x-x509-ca-cert' "$W/ca.headers" || die "ca.crt content type"
expect_code 400 -b "$JAR" -X POST -H 'Content-Type: application/json' -d '{"name":"x"}' "$BASE/api/root"
ok "root CA created, served publicly, and replacing it needs confirmation"

curl -fsS "$BASE/ca.mobileconfig" -o "$W/root.mobileconfig"
openssl x509 -in "$W/root.crt" -outform der -out "$W/root.der"
python3 - "$W/root.mobileconfig" "$W/root.der" <<'PY' || die "iOS profile is not valid"
import plistlib, sys
p = plistlib.load(open(sys.argv[1], 'rb'))
c = p['PayloadContent'][0]
assert p['PayloadType'] == 'Configuration'
assert c['PayloadType'] == 'com.apple.security.root'
assert c['PayloadContent'] == open(sys.argv[2], 'rb').read()
PY
ok "iOS profile parses and contains the root"

# ---------------------------------------------------------------- certificates
api -X POST "$BASE/api/certs" -d '{"name":"nas.lan","sans":"nas 192.168.1.20 *.nas.lan","days":90,"key_type":"ec"}' >/dev/null
api -X POST "$BASE/api/certs" -d '{"name":"rsa.lan","sans":"","days":30,"key_type":"rsa"}' >/dev/null
fetch_bundle nas.lan "$W/nas"; fetch_bundle rsa.lan "$W/rsa"
check_leaf "$W/nas" nas.lan "$W/root.crt"
check_leaf "$W/rsa" rsa.lan "$W/root.crt"
san="$(openssl x509 -in "$W/nas/nas.lan.crt" -noout -ext subjectAltName)"
for want in 'DNS:nas.lan' 'DNS:nas' 'IP Address:192.168.1.20' 'DNS:*.nas.lan'; do grep -qF "$want" <<<"$san" || die "SAN $want missing"; done
openssl verify -CAfile "$W/root.crt" -verify_ip 192.168.1.20 "$W/nas/nas.lan.crt" >/dev/null 2>&1 || die "IP SAN does not verify"
openssl verify -CAfile "$W/root.crt" -verify_hostname sub.nas.lan "$W/nas/nas.lan.crt" >/dev/null 2>&1 || die "wildcard SAN does not verify"
ok "EC and RSA certificates chain to the root, with correct SANs and matching keys"

tls_test "$W/nas" nas.lan "$W/root.crt"
tls_test "$W/rsa" rsa.lan "$W/root.crt"
ok "real TLS handshakes succeed with the root as the only trust anchor"

before_cert="$(sha256sum "$W/nas/nas.lan.crt" | cut -d' ' -f1)"; before_key="$(sha256sum "$W/nas/nas.lan.key" | cut -d' ' -f1)"
api -X POST "$BASE/api/certs/$(id_of nas.lan)/renew" >/dev/null
fetch_bundle nas.lan "$W/nas2"
[ "$(sha256sum "$W/nas2/nas.lan.crt" | cut -d' ' -f1)" != "$before_cert" ] || die "renew did not change the certificate"
[ "$(sha256sum "$W/nas2/nas.lan.key" | cut -d' ' -f1)" != "$before_key" ] || die "renew did not change the key"
check_leaf "$W/nas2" nas.lan "$W/root.crt"
ok "renew issues a new certificate and key that still verify"

# ---------------------------------------------------------------- settings
out="$(api -X PUT "$BASE/api/settings" -d '{"webhook_url":"","chat_id":"","thresholds":["14",30,7],"enabled":true,"check_interval_minutes":15}')"
[ "$(jq -c .thresholds <<<"$out")" = "[30,14,7]" ] || die "thresholds not sorted/normalised"
[ "$(jq .check_interval_minutes <<<"$out")" = 15 ] || die "interval not saved"
for bad in '{"webhook_url":"ftp://x"}' '{"check_interval_minutes":9999}' '{"thresholds":[0]}'; do
  expect_code 400 -b "$JAR" -X PUT -H 'Content-Type: application/json' -d "$bad" "$BASE/api/settings"
done
expect_code 400 -b "$JAR" -X POST "$BASE/api/check"
ok "settings are validated, and Check now refuses to run without a webhook"

# ---------------------------------------------------------------- notifications
python3 - "$W/hook.log" "$HOOK_PORT" <<'PY' &
import http.server, sys
log, port = sys.argv[1], int(sys.argv[2])
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get('content-length', 0))).decode()
        open(log, 'a').write(body + "\n")
        self.send_response(200); self.send_header('content-length', '0'); self.end_headers()
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(('0.0.0.0', port), H).serve_forever()
PY
PIDS+=("$!"); sleep 1; touch "$W/hook.log"
HOOK="http://$HOOK_HOST:$HOOK_PORT/hook"
set_hook() { api -X PUT "$BASE/api/settings" -d '{"webhook_url":"'"$1"'","chat_id":"","thresholds":[7,1],"enabled":true,"check_interval_minutes":60}' >/dev/null; }

api -X POST "$BASE/api/certs" -d '{"name":"soon.lan","sans":"","days":3,"key_type":"ec"}' >/dev/null
set_hook "$HOOK"
n="$(api -X POST "$BASE/api/check" | jq .notified)"; [ "$n" = 1 ] || die "expected 1 certificate notified, got $n"
grep -q 'soon.lan' "$W/hook.log" || die "webhook did not receive the certificate name"
n="$(api -X POST "$BASE/api/check" | jq .notified)"; [ "$n" = 0 ] || die "thresholds fired twice"
[ "$(state | jq '.status.last_notified != null')" = true ] || die "last_notified not recorded"
ok "expiry alert is sent once per threshold and recorded in the status"

api -X POST "$BASE/api/certs" -d '{"name":"fail.lan","sans":"","days":2,"key_type":"ec"}' >/dev/null
set_hook "http://$HOOK_HOST:1/hook"
resp="$(curl -s -b "$JAR" -X POST "$BASE/api/check" -w '\n%{http_code}')"
[ "$(tail -n1 <<<"$resp")" = 400 ] || die "a failing webhook should return HTTP 400"
grep -q 'Webhook failed' <<<"$resp" || die "error message missing"
grep -q 'after 3 attempts' <<<"$resp" || die "transient failure was not retried 3 times"
[ "$(state | jq '.status.consecutive_failures')" = 1 ] || die "failure not counted"
[ "$(state | jq '.status.next_retry_at != null')" = true ] || die "no retry scheduled"
set_hook "$HOOK"
n="$(api -X POST "$BASE/api/check" | jq .notified)"; [ "$n" = 1 ] || die "expected the missed alert to be sent after recovery, got $n"
[ "$(state | jq '.status.consecutive_failures')" = 0 ] || die "failure counter not reset"
grep -q 'fail.lan' "$W/hook.log" || die "recovered alert did not arrive"
ok "failed sends are retried, counted, and delivered after the webhook recovers"

# ---------------------------------------------------------------- regenerate, delete, logout
api -X POST "$BASE/api/root" -d '{"name":"CI Root RSA","years":3,"key_type":"rsa","confirm":true}' >/dev/null
curl -fsS "$BASE/ca.crt" -o "$W/root2.crt"; cmp -s "$W/root.crt" "$W/root2.crt" && die "root did not change"
fetch_bundle nas.lan "$W/nas3"
check_leaf "$W/nas3" nas.lan "$W/root2.crt"
if openssl verify -CAfile "$W/root.crt" "$W/nas3/nas.lan.crt" >/dev/null 2>&1; then die "old root still verifies re-signed certificate"; fi
[ "$(state | jq '.certs|length')" = 4 ] || die "certificates lost during regenerate"
ok "regenerating the root re-signs every certificate under the new root"

id="$(id_of rsa.lan)"; api -X DELETE "$BASE/api/certs/$id" >/dev/null
expect_code 404 -b "$JAR" "$BASE/api/certs/$id/download/cert"
ok "delete removes a certificate"

api -X POST "$BASE/api/logout" >/dev/null
expect_code 401 -b "$JAR" "$BASE/api/state"
ok "logout ends the session"

echo; echo "All end-to-end tests passed"
