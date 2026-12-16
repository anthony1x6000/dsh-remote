#!/bin/bash
# Portable-bridge end-to-end test: dsh web + dsh-tailnet + two PortableTailscale
# roles against a loopback fake control server, no secrets anywhere.
#
# Topology (all on one runner):
#
#   harness (fake control + DERP + peer) --- portable node "dsh-e2e" (spawned
#   by dsh-tailnet) --- [tailnet] --- client portable node (PAC proxy on
#   127.0.0.1:41112) --- curl
#
#   dsh web binds 127.0.0.1:3080; dsh-tailnet's portable mode bridges the
#   dsh-e2e node's tailnet port 3080 onto it. Success is curl, through the
#   client node's proxy, loading the authenticated GUI URL printed by
#   dsh-tailnet.
#
# Environment: PT_DIR (PortableTailscale checkout), DSH (dsh CLI path).

set -eu

PT_DIR=${PT_DIR:?PT_DIR must point at a PortableTailscale checkout}
DSH=${DSH:?DSH must point at the dsh CLI}
WORK=/tmp/portable-e2e
PIDS=""

cleanup() {
  for pid in $PIDS; do kill "$pid" 2>/dev/null || true; done
}
trap cleanup EXIT INT TERM

dump_logs() {
  for f in "$WORK"/dsh.out "$WORK"/dsh.err "$WORK"/harness.out "$WORK"/harness.err "$WORK"/client.out "$WORK"/client.err; do
    if [ -f "$f" ]; then echo "===== $f (tail) ====="; tail -n 25 "$f"; fi
  done
}
trap dump_logs ERR

fail() {
  echo "portable-e2e: $*" >&2
  dump_logs
  exit 1
}

mkdir -p "$WORK"

echo "== build PortableTailscale and the fake-control harness"
( cd "$PT_DIR" && ./scripts/patch-tsnet-peerapi.sh \
  && go build -o "$WORK/PortableTailscale" ./cmd/portabletailscale \
  && go build -o "$WORK/harness" ./test/harness ) || fail "build failed"

echo "== start the fake tailnet world"
"$WORK/harness" > "$WORK/harness.out" 2> "$WORK/harness.err" & PIDS="$PIDS $!"
CONTROL=""
for _ in $(seq 1 60); do
  CONTROL=$(sed -n 's/^control=//p' "$WORK/harness.out" | head -n 1)
  [ -n "$CONTROL" ] && break
  sleep 1
done
[ -n "$CONTROL" ] || fail "harness never became ready"
echo "   control: $CONTROL"

echo "== boot dsh web with the portable bridge"
# The plugin spawns the server-side PortableTailscale itself; the fake key and
# control URL make its login headless. Launching the profile (initialized
# --from-default-profile web, so its bundles include the webserver) boots the
# GUI; this dsh takes no positional subcommand.
export DSH_REMOTE_PORTABLE_BIN="$WORK/PortableTailscale"
export DSH_REMOTE_PORTABLE_HOSTNAME=dsh-e2e
export DSH_REMOTE_PORTABLE_ARGS="--control-url $CONTROL"
export TS_AUTHKEY=e2e-key
"$DSH" --profile portable-e2e > "$WORK/dsh.out" 2> "$WORK/dsh.err" & PIDS="$PIDS $!"

GUI_URL=""
for _ in $(seq 1 120); do
  # The webserver's own loopback URL proves the GUI booted; the dsh-tailnet
  # line then proves the plugin spawned the bridge and the node connected.
  grep -q '127.0.0.1:3080' "$WORK/dsh.out" 2>/dev/null && WEB_UP=1 || WEB_UP=""
  GUI_URL=$(sed -n 's/^dsh-tailnet (portable): //p' "$WORK/dsh.out" | head -n 1)
  [ -n "$GUI_URL" ] && break
  sleep 1
done
[ -n "$GUI_URL" ] || { [ -n "${WEB_UP:-}" ] && fail "the web GUI booted but dsh-tailnet never printed the portable URL" || fail "the web GUI never booted"; }
echo "   gui url: $GUI_URL"

echo "== start the client-side node with the PAC proxy"
"$WORK/PortableTailscale" --install --no-browser --json --control-url "$CONTROL" \
  > "$WORK/client.out" 2> "$WORK/client.err" & PIDS="$PIDS $!"
for _ in $(seq 1 120); do
  grep -q '"event":"connected"' "$WORK/client.out" && break
  sleep 1
done
grep -q '"event":"connected"' "$WORK/client.out" || fail "client node never connected"
echo "   client connected"

echo "== fetch the GUI through the client proxy"
PROXY=http://127.0.0.1:41112
# Control: the same tokenized URL on the webserver's own loopback address must
# admit curl; if it does not, any later failure is about the auth flow, not
# the bridge.
LOOP_URL=$(sed -n 's/^dsh web: //p' "$WORK/dsh.out" | head -n 1)
CONTROL_CODE=$(curl -sS -L --max-time 30 -c "$WORK/control-jar" -b "$WORK/control-jar" -o "$WORK/control.html" -w '%{http_code}' "$LOOP_URL") \
  || fail "control curl against the loopback URL failed"
echo "   control (loopback): $CONTROL_CODE"

CODE=$(curl -sS -v -L --max-time 30 -x "$PROXY" -c "$WORK/jar" -b "$WORK/jar" -o "$WORK/page.html" -D "$WORK/headers.txt" -w '%{http_code}' "$GUI_URL" 2> "$WORK/curl.trace") \
  || { cat "$WORK/curl.trace"; fail "curl through the proxy failed"; }
echo "   through the bridge: $CODE (control was $CONTROL_CODE)"
if [ "$CODE" != "200" ]; then
  echo "===== headers ====="; cat "$WORK/headers.txt" || true
  echo "===== body ====="; head -c 2000 "$WORK/page.html" || true
  echo "===== curl trace ====="; tail -n 40 "$WORK/curl.trace" || true
  fail "expected HTTP 200 through the bridge, got $CODE"
fi
grep -qi '<html' "$WORK/page.html" || fail "the response is not the GUI page"

echo "== the /api fence accepts the tailnet authority"
# The session cookie from the tokenized URL must let /api answer something
# other than the 403 the Host fence gives untrusted authorities.
curl -sS -c "$WORK/jar" -b "$WORK/jar" --max-time 30 -x "$PROXY" -o /dev/null "$GUI_URL"
API_CODE=$(curl -sS -b "$WORK/jar" --max-time 30 -x "$PROXY" -o /dev/null -w '%{http_code}' "${GUI_URL%%\?*}/api") \
  || fail "curl against /api failed"
[ "$API_CODE" != "403" ] || fail "/api answered 403: the tailnet name was not trusted"
echo "   /api answered $API_CODE (fence passed)"

echo "portable-e2e: PASS"
