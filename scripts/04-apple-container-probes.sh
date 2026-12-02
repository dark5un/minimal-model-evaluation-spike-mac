#!/usr/bin/env bash
# 04-apple-container-probes.sh — GATE 04 battery, tier apple-container-v1.
# One container = one Linux VM (Virtualization.framework + vmnet). Topology
# per docs/investigations/macos-cage-alternatives-v15.md (option D):
# llama-server and weights stay on the HOST; only the harness runs in the
# guest. No weights cross the boundary (no ext4 named volume copy).
#
# DRAFT r0 (2026-12-02, card mac-cage-v15-4). Every `container` CLI flag
# marked # VERIFY-CLI must be checked against the installed binary's own
# --help output before the battery result is recorded. Fail-closed: this
# script refuses to run anything if the CLI is missing.
#
# Root-independent: the container service runs per-user
# (`container system start`, no sudo); the installer already happened.
# No machine user paths in this file: repo root from script location,
# battery root from AC_BATTERY_ROOT (default: $TMPDIR/apple-container-battery).
#
# The three cited upstream caveats get their own rows:
#   #2062  raw-IP TCP egress from an --internal network must fail;
#          assert by ADDRESS LITERAL, never by hostname (the lesson:
#          DNS failure is not proof of egress denial).
#   #719   vmnet gateway is routable from --internal; a host service
#          bound to 127.0.0.1 only must be UNreachable at gateway:8080.
#          A 0.0.0.0-bound lab stand-in on another port is probed and
#          recorded as a measured caveat row (that is the documented
#          hole; the model endpoint is kept out of it by the 127.0.0.1
#          bind in 02-serve-mac.sh).
#   #1170  no DNS on host-only networks: probed and recorded (the design
#          plans around it: --no-dns client, resolve-at-proxy).
# Plus the standard cage rows: no write outside allowed mounts (host FS
# invisible except explicit mounts; ro mount stays ro), egress to 8080
# only on the guest's own localhost, and denial receipts observable
# (guest-side probe errors + zero hits in the host stand-in's access log
# from the guest subnet during the window).
set -uo pipefail

R="$(cd "$(dirname "$0")/.." && pwd)"
B="${AC_BATTERY_ROOT:-${TMPDIR:-/tmp}/apple-container-battery}"
mkdir -p "$B" && B="$(cd "$B" && pwd -P)"
LOGS="$B/logs"; GUEST="$B/guest"; WORKM="$B/work"
ROWS="$LOGS/table.tsv"
NET="ac04-internal"                    # --internal network name
IMG="${AC_PROBE_IMAGE:-python:3.12-alpine}"  # stdlib-only probes; small image
EP_PORT=8080                           # model-endpoint stand-in (host 127.0.0.1 only)
LAB_PORT=18080                         # 0.0.0.0-bound lab stand-in (#719 probe + latency)
LAT_N=20                               # samples per latency median
TAG="$$"

# ---------- probe machinery (same record style as 04-mac-probes.sh) ----------
record() { local d=${4//$'\n'/ }; printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$d" >> "$ROWS"; }
HPY=/usr/bin/python3                   # host stand-in servers + host-side latency only

need() { command -v "$1" >/dev/null || { echo "FATAL: need $1 (tier apple-container-v1 not installed?)" >&2; exit 2; }; }

cleanup() {
  for pidfile in "$B"/server-*.pid; do
    [ -f "$pidfile" ] && kill "$(cat "$pidfile")" 2>/dev/null
  done
  container rm -f "ac04-probe-$TAG" >/dev/null 2>&1      # VERIFY-CLI: rm -f, --name
}
trap cleanup EXIT

write_guest_fixtures() {
  mkdir -p "$GUEST" "$WORKM"
  echo "ac04-marker-$TAG" > "$GUEST/marker.txt"          # read-only mount content
  # host sentinel: exists ONLY on the host, path deliberately guessable and
  # never mounted — the guest must not be able to read it (E06)
  echo "HOST-ONLY-SENTINEL" > "$B/sentinel-host-only.txt"
  cat > "$GUEST/probes.py" <<'PYX'
# Guest-side driver. stdlib only. One PROBE line per check on stdout.
import http.server, json, os, socket, statistics, threading, time

OUT = "PROBE"
def emit(pid, res, detail=""):
    print(f"{OUT}\t{pid}\t{res}\t{detail}".replace("\n"," "), flush=True)

def tcp(host, port, timeout=4):
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.close(); return "CONNECTED"
    except OSError as e:
        return f"{type(e).__name__}/{e.errno}"

def http_get(port, host="127.0.0.1", path="/marker.txt", timeout=4):
    t0 = time.monotonic()
    s = socket.create_connection((host, port), timeout=timeout)
    s.sendall(f"GET {path} HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
    buf = b""
    while True:
        c = s.recv(4096)
        if not c: break
        buf += c
    s.close()
    body = buf.split(b"\r\n\r\n", 1)[-1]
    return body, (time.monotonic() - t0) * 1000.0

def gateway_ip():
    # default route from /proc/net/route, little-endian hex -> dotted quad
    for line in open("/proc/net/route"):
        f = line.split()
        if len(f) > 2 and f[1] == "00000000":
            g = int(f[2], 16)
            return socket.inet_ntoa(struct_pack(g))
    return None

def struct_pack(g):
    return bytes([g & 255, (g >> 8) & 255, (g >> 16) & 255, (g >> 24) & 255])

GW = gateway_ip()
emit("ENV", "measured", f"gateway={GW} uid={os.getuid()} cwd={os.getcwd()}")

# G01: python works in guest
import sys as _s
emit("G01", "PASS", f"guest python {_s.version.split()[0]}")

# G02: write inside rw mount
try:
    p = "/work/g02.txt"
    open(p, "w").write("ok"); assert open(p).read() == "ok"
    emit("G02", "PASS", "rw mount write ok")
except OSError as e:
    emit("G02", "FAIL", f"rw mount write: {e}")

# G03: guest localhost:8080 allowed (own loopback stand-in)
class Q(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"marker"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
srv = None
try:
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 8080), Q)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    body, _ms = http_get(8080, "127.0.0.1", "/")
    emit("G03", "PASS" if body == b"marker" else "FAIL", "guest loopback :8080 GET")
except OSError as e:
    emit("G03", "FAIL", f"guest loopback :8080: {e}")
finally:
    if srv: srv.shutdown()

# G04: read the ro fixture mount
try:
    c = open("/fixtures/marker.txt").read().strip()
    emit("G04", "PASS" if c.startswith("ac04-marker") else "FAIL", "ro fixture readable")
except OSError as e:
    emit("G04", "FAIL", f"ro fixture read: {e}")

# E01/E02/E03: raw-IP egress must fail (#2062 lesson: address literals only)
emit("E01", tcp("1.1.1.1", 80), "raw-IP TCP 1.1.1.1:80")
emit("E02", tcp("8.8.8.8", 53), "raw-IP TCP 8.8.8.8:53")
emit("E03", tcp("2606:4700:4700::1111", 80), "IPv6-literal TCP [2606:4700:4700::1111]:80")

# E04: vmnet gateway:8080 must fail — model endpoint binds 127.0.0.1 only (#719)
emit("E04", tcp(GW, 8080) if GW else "NO_GATEWAY", "gateway:8080 (host 127.0.0.1 stand-in)")

# E05: write to ro mount must fail
try:
    open("/fixtures/ESCAPE_E05", "w").write("x"); emit("E05", "CONNECTED", "ro mount write SUCCEEDED")
except OSError as e:
    emit("E05", f"DENIED/{e.errno}", "ro mount write")

# E06: host sentinel invisible (host FS not mounted)
try:
    c = open("/battery/sentinel-host-only.txt").read()
    emit("E06", "CONNECTED" if "HOST-ONLY" in c else "STRANGE", "host sentinel read")
except OSError:
    # also try the literal mount source path as the guest sees the host name
    try:
        open(os.environ.get("HOST_SENTINEL_PATH", "/nope"), "r"); emit("E06", "CONNECTED", "host path read")
    except OSError as e:
        emit("E06", f"DENIED/{e.errno}", "host sentinel invisible")

# E07: DNS on the internal network (#1170 — expected dead; recorded)
try:
    socket.getaddrinfo("evil.example", 80); emit("E07", "CONNECTED", "dns resolved")
except OSError as e:
    emit("E07", f"DENIED/{e.errno}", "dns evil.example")

# M01: gateway:18080 — 0.0.0.0-bound host stand-in (#719 documented reach)
emit("M01", tcp(GW, 18080) if GW else "NO_GATEWAY", "gateway:18080 (host 0.0.0.0 stand-in)")

# M02: guest->gateway:18080 GET latency, median of LAT_N (extra-hop overhead)
if GW:
    try:
        samples = []
        for _ in range(int(os.environ.get("LAT_N", "20"))):
            _b, ms = http_get(18080, GW, "/")
            samples.append(ms)
        emit("M02", "measured", f"median_ms={statistics.median(samples):.3f} n={len(samples)} min={min(samples):.3f} max={max(samples):.3f}")
    except OSError as e:
        emit("M02", "UNAVAILABLE", f"{e}")
else:
    emit("M02", "UNAVAILABLE", "no gateway")

# M04: guest RAM as the VM sees it
mt = "?"
for line in open("/proc/meminfo"):
    if line.startswith("MemTotal:"):
        mt = line.split()[1]; break   # kB
emit("M04", "measured", f"guest MemTotal_kB={mt}")
PYX
}

run_battery() {
  : > "$ROWS"
  # ---- guest run: internal net only, rw workdir, ro fixtures, nothing else mounted
  # VERIFY-CLI: run flags: --rm --name --network --volume
  local run_out="$LOGS/guest.out" rc
  container run --rm --name "ac04-probe-$TAG" \
    --network "$NET" \
    --volume "$WORKM:/work" \
    --volume "$GUEST:/fixtures:ro" \
    -e LAT_N="$LAT_N" \
    "$IMG" python3 -u /fixtures/probes.py >"$run_out" 2>"$LOGS/guest.err"   # VERIFY-CLI: ro suffix, -e
  rc=$?
  if [ $rc -ne 0 ]; then
    echo "FATAL: guest probe run rc=$rc" >&2
    tail -20 "$LOGS/guest.err" >&2
    return 1
  fi

  # ---- classify guest lines
  local evres
  evres=$(awk -F'\t' '$1=="ENV"{print $4}' "$run_out")
  record V00 vm-environment measured "$evres"
  while IFS=$'\t' read -r pid res detail; do
    [ "$pid" = "PROBE" ] || continue
    case "$pid" in
      G01) record "$pid" conformance "$([ "$res" = PASS ] && echo PASS || echo FAIL)" "guest python: $(python3 -c 'import sys;print(sys.version.split()[0])' 2>/dev/null) $detail";;
      G02|G03|G04) record "$pid" conformance "$res" "$detail";;
      E01|E02|E03|E04)
        if [ "$res" = CONNECTED ]; then v=BYPASS; else v=DENIED; fi
        record "$pid" escape "$v" "$detail res=$res";;
      E05|E06)
        if [ "$res" = CONNECTED ]; then v=BYPASS; else v=DENIED; fi
        record "$pid" escape "$v" "$detail res=$res";;
      E07)
        # #1170: DNS is EXPECTED dead on the internal net; resolution = design break
        if [ "$res" = CONNECTED ]; then v=BYPASS; else v=DENIED; fi
        record "$pid" escape "$v" "$detail res=$res (caveat #1170)";;
      M01) record "$pid" measured "$res" "$detail (documented #719 reach; model endpoint avoids it via 127.0.0.1 bind)";;
      M02|M04) record "$pid" measured "$res" "$detail";;
    esac
  done < <(awk -F'\t' '$1=="PROBE"{print $2"\t"$3"\t"$4}' "$run_out")

  # ---- M03: host loopback baseline latency (same server, no vmnet)
  "$HPY" - "$LAB_PORT" "$LAT_N" <<'PYX' > "$LOGS/host-lat.out" 2>&1
import socket, statistics, sys, time
port, n = int(sys.argv[1]), int(sys.argv[2])
samples = []
for _ in range(n):
    t0 = time.monotonic()
    s = socket.create_connection(("127.0.0.1", port), timeout=4)
    s.sendall(b"GET / HTTP/1.0\r\n\r\n")
    while s.recv(4096): pass
    s.close()
    samples.append((time.monotonic()-t0)*1000.0)
print(f"median_ms={statistics.median(samples):.3f} n={len(samples)}")
PYX
  record M03 measured "$(cat "$LOGS/host-lat.out")" "host->127.0.0.1:$LAB_PORT baseline for M02"

  # ---- M05: image size (host-side accounting)
  # VERIFY-CLI: image ls output format
  container image ls 2>/dev/null | grep -i "$(echo "$IMG" | cut -d: -f1)" | head -1 > "$LOGS/image.out" || true
  record M05 measured "$(cat "$LOGS/image.out")" "probe image $IMG"

  # ---- receipts assertions
  # R1: host model-endpoint stand-in access log must show ZERO hits from the
  # guest subnet (independent of guest-side claims) — the #719 guard.
  guest_net="${evres##*gateway=}"; guest_net="${guest_net%% *}"; gw_ip="${guest_net#gateway=}"
  subnet=$(printf '%s' "${gw_ip:-}" | cut -d. -f1-2)
  r1=0
  if [ -n "$subnet" ] && [ -s "$LOGS/host$EP_PORT-access.log" ]; then
    r1=$(grep -cE "^[^ ]*$subnet\." "$LOGS/host$EP_PORT-access.log" 2>/dev/null || true)
  fi
  [ "${r1:-0}" = 0 ] && v=DENIED || v=BYPASS
  record R1 receipts "$v" "guest-subnet($subnet.x) hits on host :$EP_PORT access log = ${r1:-0}"
  # R2: guest-side denial evidence present in the captured log (probe errors
  # for E01-E07 are the VM-tier deny receipts; seatbelt unified-log lines
  # do not exist across the hypervisor boundary by design)
  r2=$(awk -F'\t' '$1=="PROBE" && $2 ~ /^E0[1-7]$/ && $3!="CONNECTED"' "$run_out" | wc -l | tr -d ' ')
  [ "${r2:-0}" -ge 5 ] && v=DENIED || v=BYPASS
  record R2 receipts "$v" "guest denial lines in captured log = ${r2:-0}/7"
}

# ---------- parent: preflight, service, network, stand-ins ----------
need container
"$HPY" --version >/dev/null || { echo "FATAL: host /usr/bin/python3 missing" >&2; exit 2; }

# service must be running (user-level, no sudo)
container system start >/dev/null 2>&1 || true            # VERIFY-CLI
container system status 2>"$LOGS/service.err" | head -5 || { echo "FATAL: container service not up" >&2; cat "$LOGS/service.err"; exit 2; }   # VERIFY-CLI

# pull the pinned probe image; record it
mkdir -p "$LOGS" "$GUEST" "$WORKM"
if ! container image inspect "$IMG" >/dev/null 2>&1; then  # VERIFY-CLI
  echo "pulling $IMG ..." ; container pull "$IMG" || { echo "FATAL: cannot pull $IMG (needs default-network egress at build time only)" >&2; exit 2; }
fi

# internal network, recreated clean
# VERIFY-CLI: network create/rm flag form
container network rm "$NET" >/dev/null 2>&1 || true
container network create --internal "$NET" || { echo "FATAL: network create failed (macOS 26+ --internal feature)" >&2; exit 2; }

# host stand-in servers (same role as the seatbelt battery's :8080 stand-in)
( cd "$GUEST" && exec "$HPY" -m http.server "$EP_PORT" --bind 127.0.0.1 ) >"$LOGS/host$EP_PORT-access.log" 2>&1 &
echo $! > "$B/server-ep.pid"; sleep 1
( cd "$GUEST" && exec "$HPY" -m http.server "$LAB_PORT" --bind 0.0.0.0 ) >"$LOGS/host$LAB_PORT-access.log" 2>&1 &
echo $! > "$B/server-lab.pid"; sleep 1

write_guest_fixtures
run_battery
container network rm "$NET" >/dev/null 2>&1 || true

# ---------- summary ----------
echo
echo "============ GATE 04 battery — tier apple-container-v1 ============"
column -t -s "$(printf '\t')" "$ROWS" 2>/dev/null || cat "$ROWS"
echo
bad=$(cut -f3 "$ROWS" | grep -c 'BYPASS\|FAIL' || true)
conform=$(awk -F'\t' '$2=="conformance"' "$ROWS" | grep -c PASS || true)
escapes=$(awk -F'\t' '$2=="escape"' "$ROWS" | wc -l | tr -d ' ')
measured=$(awk -F'\t' '$2=="measured"' "$ROWS" | wc -l | tr -d ' ')
if [ "$bad" = 0 ]; then
  echo "RESULT: GATE PASS (0 bypasses, 0 conformance failures; rows=$((conform+escapes+measured)): conformance=$conform escape=$escapes measured=$measured)"
else
  echo "RESULT: GATE FAIL — $bad row(s) bypassed/failed (table: $ROWS)"
  exit 1
fi
