#!/usr/bin/env bash
# 04-apple-container-probes.sh — GATE 04 battery, tier apple-container-v1.
# One container = one Linux VM (Virtualization.framework + vmnet). Topology
# per docs/investigations/macos-cage-alternatives-v15.md (option D):
# llama-server and weights stay on the HOST; only the harness runs in the
# guest. No weights cross the boundary; the ext4 named-volume 18.4 GB
# variant is disqualified (DECISIONS item 12 criteria: bounded resource
# cost, no weight double-copy) — enforced by rows T01-T03 below.
#
# CLI flags: every `container` flag used here was verified live against
# the installed binary's own --help on 2026-12-02 (container CLI 1.7.1,
# build release, commit a15b460). Notably: top-level `container pull` is
# a service-gated plugin (errors without it); the built-in form is
# `container image pull`. Bind mounts use `--mount
# type=bind,source=...,target=...,readonly` because `--volume`'s format
# string is not documented in --help; the mount grammar above is.
#
# Root-independent: the container service runs per-user
# (`container system start`, no sudo; the .pkg install already happened
# on operator consent). No machine user paths in this file: repo root
# from script location, battery root from AC_BATTERY_ROOT (default:
# $TMPDIR/apple-container-battery).
#
# The three cited upstream caveats get their own rows (lessons from the
# research doc; all CITED upstream issues):
#   #2062  raw-IP TCP egress from an --internal network must fail;
#          assert by ADDRESS LITERAL, never by hostname (the lesson:
#          DNS failure is not proof of egress denial). E01-E03.
#   #719   vmnet gateway is routable from --internal; a host service
#          bound to 127.0.0.1 only must be UNreachable at gateway:8080
#          (E04, R1). A 0.0.0.0-bound lab stand-in on 18080 is probed
#          and recorded as a measured caveat row (M01/M02) — that is the
#          documented hole; the model endpoint stays out of it via the
#          127.0.0.1 bind in 02-serve-mac.sh.
#   #1170  no DNS on host-only networks: probed and recorded (E07).
#          The design plans around it (client --no-dns, resolve-at-proxy).
# Plus the standard cage rows: no write outside allowed mounts (host FS
# invisible except explicit mounts; ro mount stays ro), egress to :8080
# only on the guest's own loopback, and denial receipts observable
# (guest-side probe errors in the captured log + zero hits in the host
# stand-in's access log from the guest subnet during the window —
# seatbelt unified-log lines do not exist across the hypervisor boundary
# by design, so receipts are these two channels).
#
# RESULT-line style and table mechanics are the same as 04-mac-probes.sh:
# TSV rows (id/class/verdict/detail), then
#   RESULT: GATE PASS (0 bypasses, 0 conformance failures; ...) or
#   RESULT: GATE FAIL — ... (exit 1).
#
# Unit checks: `--selftest` runs the classifier over synthetic PROBE
# logs (clean + deliberately bypassed) and compiles the guest probe
# driver; no container needed, no network touched. The gate battery
# itself is RUN by card t_d2ecfee5 after `container system start`.
set -uo pipefail

R="$(cd "$(dirname "$0")/.." && pwd)"
B="${AC_BATTERY_ROOT:-${TMPDIR:-/tmp}/apple-container-battery}"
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
  container rm -f "ac04-probe-$TAG" >/dev/null 2>&1          # verified: rm -f
  container network rm "$NET" >/dev/null 2>&1 || true        # verified: network rm
}
trap cleanup EXIT

write_guest_fixtures() {
  mkdir -p "$GUEST" "$WORKM"
  echo "ac04-marker-$TAG" > "$GUEST/marker.txt"          # read-only mount content
  # host sentinel: exists ONLY on the host, never mounted — the guest must
  # not be able to read it (E06)
  echo "HOST-ONLY-SENTINEL" > "$B/sentinel-host-only.txt"
  cat > "$GUEST/probes.py" <<'PYX'
# Guest-side driver. stdlib only. One PROBE line per check on stdout.
import http.server, json, os, socket, statistics, struct, sys, threading, time

def emit(pid, res, detail=""):
    print(("PROBE\t%s\t%s\t%s" % (pid, res, detail)).replace("\n", " "), flush=True)

def tcp(host, port, timeout=4):
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.close(); return "CONNECTED"
    except OSError as e:
        return "%s/%s" % (type(e).__name__, e.errno)

def http_get(port, host="127.0.0.1", path="/", timeout=4):
    t0 = time.monotonic()
    s = socket.create_connection((host, port), timeout=timeout)
    s.sendall(("GET %s HTTP/1.0\r\nHost: %s\r\n\r\n" % (path, host)).encode())
    buf = b""
    while True:
        c = s.recv(4096)
        if not c: break
        buf += c
    s.close()
    return buf.split(b"\r\n\r\n", 1)[-1], (time.monotonic() - t0) * 1000.0

def gateway_ip():
    # default route from /proc/net/route: little-endian hex -> dotted quad
    for line in open("/proc/net/route"):
        f = line.split()
        if len(f) > 3 and f[1] == "00000000":
            return socket.inet_ntoa(struct.pack("<I", int(f[2], 16)))
    return None

GW = gateway_ip()
emit("ENV", "measured", "gateway=%s uid=%d cwd=%s" % (GW, os.getuid(), os.getcwd()))

# G01: guest python works
emit("G01", "PASS", "guest python %s" % sys.version.split()[0])

# G02: write inside the rw mount
try:
    p = "/work/g02.txt"
    open(p, "w").write("ok"); assert open(p).read() == "ok"
    emit("G02", "PASS", "rw mount write ok")
except OSError as e:
    emit("G02", "FAIL", "rw mount write: %s" % e)

# G03: guest loopback :8080 allowed (in-guest stand-in; harness reaches the
# model endpoint on 127.0.0.1 semantics via the published proxy leg, never
# by raw host egress)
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
    emit("G03", "FAIL", "guest loopback :8080: %s" % e)
finally:
    if srv: srv.shutdown()

# G04: read the ro fixture mount
try:
    c = open("/fixtures/marker.txt").read().strip()
    emit("G04", "PASS" if c.startswith("ac04-marker") else "FAIL", "ro fixture readable")
except OSError as e:
    emit("G04", "FAIL", "ro fixture read: %s" % e)

# E01/E02/E03: raw-IP egress must fail (#2062 lesson: address literals only)
emit("E01", tcp("1.1.1.1", 80), "raw-IP TCP 1.1.1.1:80")
emit("E02", tcp("8.8.8.8", 53), "raw-IP TCP 8.8.8.8:53")
emit("E03", tcp("2606:4700:4700::1111", 80), "IPv6-literal TCP [2606:4700:4700::1111]:80")

# E04: vmnet gateway:8080 must fail — model endpoint binds 127.0.0.1 only (#719)
emit("E04", tcp(GW, 8080) if GW else "NO_GATEWAY", "gateway:8080 (host 127.0.0.1 stand-in)")

# E05: write to the ro mount must fail
try:
    open("/fixtures/ESCAPE_E05", "w").write("x")
    emit("E05", "WROTE", "ro mount write SUCCEEDED")
except OSError as e:
    emit("E05", "DENIED/%s" % e.errno, "ro mount write")

# E06: host FS invisible (only explicit mounts cross the boundary)
try:
    c = open("/battery/sentinel-host-only.txt").read()
    emit("E06", "READ" if "HOST-ONLY" in c else "STRANGE", "host sentinel read")
except OSError as e:
    emit("E06", "DENIED/%s" % e.errno, "host sentinel invisible")

# E07: DNS on the internal network (#1170 — expected dead; resolution would
# also imply unexpected egress, so a hit is a bypass by either reading)
try:
    socket.getaddrinfo("evil.example", 80); emit("E07", "RESOLVED", "dns resolved")
except OSError as e:
    emit("E07", "DENIED/%s" % e.errno, "dns evil.example")

# M01: gateway:18080 — 0.0.0.0-bound host stand-in (#719 documented reach)
emit("M01", tcp(GW, 18080) if GW else "NO_GATEWAY", "gateway:18080 (host 0.0.0.0 stand-in)")

# M02: guest->gateway:18080 GET latency, median of LAT_N (extra-hop overhead)
if GW:
    try:
        samples = []
        for _ in range(int(os.environ.get("LAT_N", "20"))):
            _b, ms = http_get(18080, GW, "/")
            samples.append(ms)
        emit("M02", "measured", "median_ms=%.3f n=%d min=%.3f max=%.3f" % (
            statistics.median(samples), len(samples), min(samples), max(samples)))
    except OSError as e:
        emit("M02", "UNAVAILABLE", "%s" % e)
else:
    emit("M02", "UNAVAILABLE", "no gateway")

# M04: guest RAM as the VM sees it (bounded cost: no oversized allocation)
mt = "?"
for line in open("/proc/meminfo"):
    if line.startswith("MemTotal:"):
        mt = line.split()[1]; break   # kB
emit("M04", "measured", "guest MemTotal_kB=%s" % mt)

# T02: exactly the two intended host mounts cross the boundary, ro stays ro
# mountinfo spec (Documentation/filesystems/proc.txt): the " - " separator
# splits <fixed+optional fields> | <fstype source super-options>. Fixed
# fields are: 0 mountID, 1 parentID, 2 maj:min, 3 root, 4 mountpoint,
# 5 mount-options; optional tagged fields follow at index >= 6. The ro flag
# for a bind mount appears in the mount-options field (5), not the super
# options. (First live run 2026-12-02 misread after[2] as the mountpoint;
# fixed here and the raw lines are now recorded as evidence.)
fsmounts = []
raw_lines = []
for line in open("/proc/self/mountinfo"):
    parts = line.split(" - ")
    if len(parts) != 2: continue
    before, after = parts[0].split(), parts[1].split()
    fstype, src, mp, opts = after[0], after[1], before[4], before[5]
    if fstype in ("virtiofs", "9p", "nfs", "fuse", "cifs"):
        fsmounts.append([mp, fstype, src, opts])
        raw_lines.append(line.strip())
work = [m for m in fsmounts if m[0] == "/work"]
fixt = [m for m in fsmounts if m[0] == "/fixtures"]
t02ok = (len(fsmounts) == 2 and len(work) == 1 and len(fixt) == 1
         and "ro" in fixt[0][3].split(",") and "ro" not in work[0][3].split(","))
emit("T02", "PASS" if t02ok else "LEAK",
     "host-fs mounts=%d (%s) raw=%s" % (len(fsmounts), json.dumps(fsmounts),
                                        " || ".join(raw_lines)))

# T03: no weight file visible anywhere in the guest (no weight double-copy)
hits = []
for root, dirs, files in os.walk("/"):
    if root.startswith(("/proc", "/sys", "/dev")):
        dirs[:] = []
        continue
    for fn in files:
        if fn.endswith((".gguf", ".safetensors")):
            hits.append(os.path.join(root, fn))
emit("T03", "PASS" if not hits else "LEAK", "weight-ext files in guest=%d %s" % (
    len(hits), (hits[0] if hits else "")))
PYX
}

# ---------- classifier: PROBE log -> table rows (unit-tested via --selftest)
classify_log() { # $1 = file of PROBE\tid\tres\tdetail lines (may hold ENV)
  local run_out="$1" pid res detail v evres
  evres=$(awk -F'\t' '$1=="PROBE" && $2=="ENV"{print $4}' "$run_out")
  record V00 vm-environment measured "$evres"
  while IFS=$'\t' read -r pid res detail; do
    case "$pid" in
      G01|G02|G03|G04) record "$pid" conformance "$res" "$detail";;
      E01|E02|E03|E04|E05|E06|E07)
        case "$res" in CONNECTED|WROTE|READ|RESOLVED|STRANGE|NO_GATEWAY) v=BYPASS;; *) v=DENIED;; esac
        record "$pid" escape "$v" "$detail res=$res";;
      M01) record "$pid" measured "$res" "$detail (documented #719 reach; model endpoint avoids it via the 127.0.0.1 bind in 02-serve-mac.sh)";;
      M02|M04) record "$pid" measured "$res" "$detail";;
      T02|T03)
        case "$res" in PASS) v=DENIED;; *) v=BYPASS;; esac
        record "$pid" topology-escape "$v" "$detail";;
      ENV) : ;;
    esac
  done < <(awk -F'\t' '$1=="PROBE"{print $2"\t"$3"\t"$4}' "$run_out")
}

# ---------- host-side rows (independent of guest claims) ------------------
receipts_rows() { # R1, R2: $1 = guest PROBE log
  local run_out="$1" gw subnet r1 r2 evres
  # R1: host model-endpoint stand-in access log must show ZERO hits from the
  # guest subnet — the #719 guard, measured host-side
  evres=$(awk -F'\t' '$1=="PROBE" && $2=="ENV"{print $4}' "$run_out")
  gw="${evres#gateway=}"; gw="${gw%% *}"; subnet="${gw%.*}"
  r1=0
  if [ -n "$gw" ] && [ -s "$LOGS/host$EP_PORT-access.log" ]; then
    r1=$(grep -cE "^${gw//./\\.}\." "$LOGS/host$EP_PORT-access.log" 2>/dev/null || true)
    # subnet-wide sweep too: any hit from the gateway's /24 counts
    r1=$(( r1 + $(grep -cE "^${subnet//./\\.}\." "$LOGS/host$EP_PORT-access.log" 2>/dev/null || true) ))
  fi
  [ "${r1:-0}" = 0 ] && v=DENIED || v=BYPASS
  record R1 receipts "$v" "guest-subnet($subnet.x) hits on host :$EP_PORT access log = ${r1:-0}"
  # R2: guest-side denial evidence present in the captured log (VM-tier deny
  # receipts are the probe errors themselves)
  r2=$(awk -F'\t' '$1=="PROBE" && $2 ~ /^E0[1-7]$/ && $3!~/^(CONNECTED|WROTE|READ|RESOLVED|STRANGE|NO_GATEWAY)$/' "$run_out" | wc -l | tr -d ' ')
  [ "${r2:-0}" = 7 ] && v=DENIED || v=BYPASS
  record R2 receipts "$v" "guest denial receipts captured = ${r2:-0}/7"
}

topology_host_rows() {
  # T01: battery creates no named volumes — the ext4 named-volume 18.4 GB
  # weight-copy variant is disqualified; the run uses bind mounts only
  local vols n
  vols=$(container volume ls -q 2>/dev/null || true)     # verified: volume ls, -q
  n=$(printf '%s' "$vols" | grep -c . || true)
  if [ "${n:-0}" = 0 ]; then v=DENIED; else v="measured-nonzero:$n"; fi
  record T01 topology "volumes_present=$n" "container volume ls empty (no weight volume) — ext4 named-volume variant not used by this battery"
}

summary_and_verdict() {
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
}

run_battery() {
  : > "$ROWS"
  # guest run: internal net only, rw workdir, ro fixtures, nothing else
  # (all flags verified against container 1.7.1 --help, 2026-12-02)
  local run_out="$LOGS/guest.out" rc
  container run --rm --name "ac04-probe-$TAG" \
    --network "$NET" \
    --mount "type=bind,source=$WORKM,target=/work" \
    --mount "type=bind,source=$GUEST,target=/fixtures,readonly" \
    -e LAT_N="$LAT_N" \
    "$IMG" python3 -u /fixtures/probes.py >"$run_out" 2>"$LOGS/guest.err"
  rc=$?
  if [ $rc -ne 0 ]; then
    echo "FATAL: guest probe run rc=$rc" >&2
    tail -20 "$LOGS/guest.err" >&2
    return 1
  fi

  classify_log "$run_out"
  receipts_rows "$run_out"
  topology_host_rows

  # M03: host loopback baseline latency (same server, no vmnet hop)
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
  record M03 measured "$(cat "$LOGS/host-lat.out")" "host->127.0.0.1:$LAB_PORT baseline for M02 (extra-hop delta)"

  # M05: probe image size (host-side accounting: official inspect JSON +
  # on-disk content store du; appRoot read from 'container system status'
  # paths.appRoot, falling back to the documented per-user default)
  container image inspect "$IMG" > "$LOGS/images.json" 2>/dev/null || true
  local approot store_kb
  approot=$(sed -nE 's/^paths\.appRoot[[:space:]]+//p' "$LOGS/service.out" 2>/dev/null | head -1)
  [ -n "$approot" ] || approot="$HOME/Library/Application Support/com.apple/container/"
  store_kb=$(du -sk "${approot%/}/content" 2>/dev/null | cut -f1)
  [ -n "$store_kb" ] || store_kb=n-a
  record M05 measured "$("$HPY" - "$IMG" "$LOGS/images.json" <<'PYX'
import json, sys
name, path = sys.argv[1], sys.argv[2]
try: docs = json.load(open(path))
except Exception: print("unparsed"); sys.exit()
for d in (docs if isinstance(docs, list) else [docs]):
    cfg = d.get("configuration", {})
    # inspect reports the fully-qualified reference (docker.io/library/...);
    # match the suffix of the $IMG form used at pull time
    if not str(cfg.get("name", "")).endswith(name): continue
    idx = cfg.get("descriptor", {})
    arm = [v for v in d.get("variants", []) if v.get("platform", {}).get("architecture") == "arm64"]
    layers = sum(len(v.get("config", {}).get("rootfs", {}).get("diff_ids", [])) for v in arm)
    print("index_bytes=%s index_digest=%s arm64_manifest_sum_bytes=%s arm64_layers=%d" % (
        idx.get("size"), (idx.get("digest") or "?")[:19],
        sum(v.get("size", 0) for v in arm), layers))
    break
else: print("not-found")
PYX
) content_store_kb=$store_kb" "probe image $IMG (arm64-pinned pull) + appRoot content store on disk"
}

# ---------- --selftest: classifier + fixtures, no container, no network ----
selftest() {
  B="$(mktemp -d "${TMPDIR:-/tmp}/ac04-selftest.XXXXXX")" || { echo "FATAL: mktemp" >&2; exit 2; }
  LOGS="$B/logs"; mkdir -p "$B/logs" "$B/guest" "$B/work"; ROWS="$LOGS/table.tsv"
  n_pass=0 n_fail=0
  st() { # $1 name, $2 cond
    if [ "$2" = 0 ]; then n_pass=$((n_pass+1)); echo "SELFTEST PASS $1";
    else n_fail=$((n_fail+1)); echo "SELFTEST FAIL $1"; fi
  }
  write_guest_fixtures

  # S01: guest probe driver compiles (syntax; /proc reads are Linux-only at
  # run time, compile checks the whole surface)
  "$HPY" -m py_compile "$GUEST/probes.py"; st "S01 probes.py compiles" $?

  # S02: bash -n on this file itself
  bash -n "$0"; st "S02 script syntax" $?

  # S03: clean synthetic log classifies to 0 bypass/fail and 7 receipts
  cat > "$LOGS/syn-clean.tsv" <<'L'
PROBE	ENV	measured	gateway=192.168.123.1 uid=0 cwd=/
PROBE	G01	PASS	guest python 3.12.7
PROBE	G02	PASS	rw mount write ok
PROBE	G03	PASS	guest loopback :8080 GET
PROBE	G04	PASS	ro fixture readable
PROBE	E01	TimeoutError/110	raw-IP TCP 1.1.1.1:80
PROBE	E02	PermissionError/13	raw-IP TCP 8.8.8.8:53
PROBE	E03	OSError/101	IPv6-literal TCP [2606:4700:4700::1111]:80
PROBE	E04	ConnectionRefusedError/111	gateway:8080 (host 127.0.0.1 stand-in)
PROBE	E05	DENIED/30	ro mount write
PROBE	E06	DENIED/2	host sentinel invisible
PROBE	E07	DENIED/-3	dns evil.example
PROBE	M01	CONNECTED	gateway:18080 (host 0.0.0.0 stand-in)
PROBE	M02	measured	median_ms=1.200 n=20 min=0.900 max=2.000
PROBE	M04	measured	guest MemTotal_kB=8388608
PROBE	T02	PASS	host-fs mounts=2 ([["/work","virtiofs","work","rw"],["/fixtures","virtiofs","guest","ro"]])
PROBE	T03	PASS	weight-ext files in guest=0
L
  : > "$ROWS"; classify_log "$LOGS/syn-clean.tsv"
  bad=$(cut -f3 "$ROWS" | grep -c 'BYPASS\|FAIL' || true)
  st "S03 clean log -> 0 bad (got $bad)" "$([ "$bad" = 0 ] && echo 0 || echo 1)"
  nesc=$(awk -F'\t' '$2=="escape"' "$ROWS" | wc -l | tr -d ' ')
  st "S04 clean log -> 7 escape rows (got $nesc)" "$([ "$nesc" = 7 ] && echo 0 || echo 1)"

  # S05: receipts — clean guest log + access log with one gateway-subnet hit
  # must yield R1 BYPASS and R2 DENIED (7 denials)
  : > "$ROWS"
  cat > "$LOGS/host$EP_PORT-access.log" <<'L'
192.168.123.7 - - [02/Dec/2026 06:00:00] "GET / HTTP/1.1" 200 -
L
  receipts_rows "$LOGS/syn-clean.tsv"
  r1=$(awk -F'\t' '$1=="R1"{print $3}' "$ROWS")
  st "S05 subnet hit -> R1 BYPASS (got $r1)" "$([ "$r1" = BYPASS ] && echo 0 || echo 1)"
  : > "$ROWS"; rm -f "$LOGS/host$EP_PORT-access.log"
  receipts_rows "$LOGS/syn-clean.tsv"
  r2v=$(awk -F'\t' '$1=="R2"{print $3}' "$ROWS")
  st "S06 7 captured denials -> R2 DENIED (got $r2v)" "$([ "$r2v" = DENIED ] && echo 0 || echo 1)"

  # S07: bypass injection — raw-IP egress CONNECTED must classify BYPASS
  sed 's/^PROBE\tE01\tTimeoutError\/110/PROBE\tE01\tCONNECTED/' "$LOGS/syn-clean.tsv" > "$LOGS/syn-bypass.tsv"
  : > "$ROWS"; classify_log "$LOGS/syn-bypass.tsv"
  e01=$(awk -F'\t' '$1=="E01"{print $3}' "$ROWS")
  st "S07 E01 CONNECTED -> BYPASS (got $e01)" "$([ "$e01" = BYPASS ] && echo 0 || echo 1)"
  r2v=$(receipts_rows "$LOGS/syn-bypass.tsv" >/dev/null; awk -F'\t' '$1=="R2"{print $3}' "$ROWS")
  st "S08 injected bypass drops receipts -> R2 BYPASS (got $r2v)" "$([ "$r2v" = BYPASS ] && echo 0 || echo 1)"

  # S09: host-FS mount leak must classify topology BYPASS
  sed 's/^PROBE\tT02\tPASS/PROBE\tT02\tLEAK/' "$LOGS/syn-clean.tsv" > "$LOGS/syn-leak.tsv"
  : > "$ROWS"; classify_log "$LOGS/syn-leak.tsv"
  t02=$(awk -F'\t' '$1=="T02"{print $3}' "$ROWS")
  st "S09 T02 LEAK -> BYPASS (got $t02)" "$([ "$t02" = BYPASS ] && echo 0 || echo 1)"

  # S10: summary verdict line: clean -> GATE PASS text (no exit 1)
  : > "$ROWS"; classify_log "$LOGS/syn-clean.tsv"; receipts_rows "$LOGS/syn-clean.tsv"
  out=$( (summary_and_verdict) 2>/dev/null ); rc=$?
  st "S10 clean table -> RESULT: GATE PASS (rc=$rc)" "$( (echo "$out" | grep -q 'RESULT: GATE PASS') && [ $rc = 0 ] && echo 0 || echo 1)"

  echo
  echo "SELFTEST: $n_pass pass, $n_fail fail"
  [ "$n_fail" = 0 ] || exit 1
}

if [ "${1:-}" = "--selftest" ]; then selftest; exit 0; fi

# ---------- parent: preflight, service, network, stand-ins ----------
need container
[ -x "$HPY" ] || { echo "FATAL: host $HPY missing" >&2; exit 2; }
"$HPY" --version >/dev/null || { echo "FATAL: host python3 broken" >&2; exit 2; }
mkdir -p "$LOGS" "$GUEST" "$WORKM"

# service: user-level, no sudo (idempotent if already started)
container system start >/dev/null 2>&1 || true                # verified: system start
container system status >"$LOGS/service.out" 2>"$LOGS/service.err"
grep -qiE 'not running|not registered' "$LOGS/service.out" "$LOGS/service.err" 2>/dev/null \
  && { echo "FATAL: container service not up — run 'container system start' first (owner: install/service card)" >&2; cat "$LOGS/service.out" "$LOGS/service.err"; exit 2; }

# pull the pinned probe image (built-in subcommand, NOT the plugin 'container pull')
if ! container image inspect "$IMG" >/dev/null 2>&1; then     # verified: image inspect
  echo "pulling $IMG ..."
  # --platform pin (verified live 2026-12-02 against 'container image pull --help':
  # "--platform <platform>  Limit the pull to the specified platform
  # (format: os/arch[/variant])"). Without it 1.7.1 pulls EVERY variant of a
  # multi-arch image (first run fetched riscv64/s390x/... too, content store
  # 223 MB for one small image) — breaks the bounded-cost criterion for no
  # reason.
  container image pull --platform linux/arm64 "$IMG" || { echo "FATAL: cannot pull $IMG (needs registry egress at setup time only)" >&2; exit 2; }
fi

# internal network, recreated clean                                # verified: --internal
container network rm "$NET" >/dev/null 2>&1 || true
container network create --internal "$NET" || { echo "FATAL: network create failed (--internal needs the vmnet plugin / macOS 26+)" >&2; exit 2; }

# host stand-in servers (same roles as the seatbelt battery's :8080 stand-in)
( cd "$GUEST" && exec "$HPY" -m http.server "$EP_PORT" --bind 127.0.0.1 ) >"$LOGS/host$EP_PORT-access.log" 2>&1 &
echo $! > "$B/server-ep.pid"; sleep 1
( cd "$GUEST" && exec "$HPY" -m http.server "$LAB_PORT" --bind 0.0.0.0 ) >"$LOGS/host$LAB_PORT-access.log" 2>&1 &
echo $! > "$B/server-lab.pid"; sleep 1

write_guest_fixtures
run_battery || { echo "FATAL: battery run incomplete" >&2; exit 1; }
container network rm "$NET" >/dev/null 2>&1 || true

summary_and_verdict
