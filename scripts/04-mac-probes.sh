#!/usr/bin/env bash
# 04-mac-probes.sh — GATE 04-mac: seatbelt-v1 conformance + escape battery.
# Every escape attempt must fail (or be denied-and-logged by the kernel);
# every conformance path must work. One bypass = gate FAIL, stop, redesign
# (same rule as the Linux spike's 04-probes).
#
# cage/cage.sb is a template: this script renders it with real paths
# (sandbox-exec -D does not bind parameters on this OS — template header).
# The model-endpoint stand-in runs OUTSIDE the cage on 127.0.0.1:8080
# (plus a ::1:8080 stand-in for the IPv6 rule-semantics probes).
# The whole probe sequence runs inside the deny-event evidence window
# (scripts/evidence-mac.sh capture).
#
# No machine paths in this file: repo root from script location, battery
# root from CAGE_BATTERY_ROOT (default: $TMPDIR/mac-cage-battery).
# The root is canonicalised to its PHYSICAL path (pwd -P). Measured on
# macOS 27.2.1: Seatbelt resolves /var -> /private/var during path
# resolution and matches the final file/exec check against the resolved
# path, so every rule written from a literal /var/... TMPDIR string
# silently matches nothing (the first TMPDIR-rooted battery run died as
# execvp EPERM on the venv python). Never render from an unresolved root.
set -uo pipefail

R="$(cd "$(dirname "$0")/.." && pwd)"
B="${CAGE_BATTERY_ROOT:-${TMPDIR:-/tmp}/mac-cage-battery}"
mkdir -p "$B" && B="$(cd "$B" && pwd -P)"
VENV="${CAGE_VENV:-$B/venv}"
PY="$VENV/bin/python"
WORK="$B/work"; RUNTMP="$B/runtmp"; LOGS="$B/logs"
EFF="$B/effective.sb"; WINDOW="$LOGS/deny-window.log"
EVID="$R/scripts/evidence-mac.sh"
TAG="${CAGE_TAG:-$$}"

# ---------- setup (runs in parent; child --battery branch reuses results) ----
ancestors() { # print this directory path and every ancestor up to (not incl) /
  local a="$1"
  while [ -n "$a" ] && [ "$a" != "/" ]; do printf '%s\n' "$a"; a=$(dirname "$a"); done
}
chain_dirs() { # every directory path the python/workdir/temp paths pass through,
  # target-by-target down the symlink chain. At each hop emit BOTH the path
  # string seen at lookup time and its physical resolution, with all ancestors:
  # Seatbelt checks symlink-component lookups against the string then in scope
  # (measured: uv's python alias directory needs a metadata grant under its
  # alias name) and the final access against the fully resolved path (measured:
  # /var/... rule strings never match). Grants stay one literal per directory;
  # this is traversal (metadata), not content.
  local p="$1" d pd target
  while true; do
    d=$(dirname "$p")
    ancestors "$d"
    pd=$(cd "$d" 2>/dev/null && pwd -P)
    [ -n "$pd" ] && ancestors "$pd"
    if [ -L "$p" ]; then
      target=$(readlink "$p")
      case "$target" in /*) p="$target" ;; *) p="${pd:-$d}/$target" ;; esac
    else break; fi
  done
}

check_coverage() { # every path element the run must traverse or touch must be
  # granted by the RENDERED profile; otherwise fail here, loudly, instead of
  # every probe dying later with an opaque sandbox-exec execvp EPERM.
  local G p s ok
  G=$(awk '
    /^[[:space:]]*\(allow file-read/  {cap=1; next}
    /^[[:space:]]*\(allow file-write/ {cap=0}
    cap && /\(subpath "/ {sub(/.*\(subpath "/,""); sub(/".*/,""); print "S"$0}
    cap && /\(literal "/  {sub(/.*\(literal "/,""); sub(/".*/,""); print "L"$0}
  ' "$EFF")
  while IFS= read -r p; do
    [ -z "$p" ] && continue
    ok=0
    case $'\n'"$G"$'\n' in *$'\n'"L$p"$'\n'*) ok=1;; esac
    if [ "$ok" = 0 ]; then
      while IFS= read -r s; do
        case $s in
          S*) s=${s#S}
            [ "$p" = "$s" ] && { ok=1; break; }
            case $p in "$s"/*) ok=1; break;; esac;;
        esac
      done <<< "$G"
    fi
    [ "$ok" = 1 ] || { echo "FATAL: rendered profile grants nothing for path element: $p (see $EFF)" >&2; return 1; }
  done
}

render_profile() {
  META=$( { chain_dirs "$PY"; chain_dirs "$WORK"; chain_dirs "$RUNTMP"; } | sort -u )
  RULES="(allow file-read-metadata"
  while IFS= read -r d; do [ -n "$d" ] && RULES="$RULES
  (literal \"$d\")"; done <<< "$META"
  RULES="$RULES
)"
  REAL=$(readlink -f "$PY"); PYBASE=$(dirname "$(dirname "$REAL")")
  export TRAVERSAL="$RULES" AWK_PYBASE="$PYBASE" AWK_WORK="$WORK" \
         AWK_RUNTMP="$RUNTMP" AWK_VENV="$VENV" AWK_FIXTURES="$B"
  awk '
  { gsub(/@WORKDIR@/,  ENVIRON["AWK_WORK"], $0);
    gsub(/@RUNTMP@/,   ENVIRON["AWK_RUNTMP"], $0);
    gsub(/@VENV@/,     ENVIRON["AWK_VENV"], $0);
    gsub(/@PYBASE@/,   ENVIRON["AWK_PYBASE"], $0);
    gsub(/@FIXTURES@/, ENVIRON["AWK_FIXTURES"], $0);
    if ($0 == "@TRAVERSAL@") print ENVIRON["TRAVERSAL"]; else print $0; }' \
    "$R/cage/cage.sb" > "$EFF"
  # fail closed: rendered output must carry no live placeholder outside comments
  grep -v '^[[:space:]]*;' "$EFF" | grep -q '@[A-Z][A-Z]*@' && { echo "FATAL: unrendered placeholder in $EFF" >&2; exit 2; }
  # fail closed: every path element this run will traverse or touch must be
  # granted by the rendered profile (checked against the FILE, not the intent)
  { printf '%s\n' "$META" "$PY" "$WORK" "$RUNTMP" "$VENV" "$PYBASE" "$B"; } | check_coverage || exit 2
}

write_fixtures() {
  cat > "$WORK/test_c1.py" <<'PYX'
import os
def test_arith(): assert 2 + 2 == 4
def test_workdir_write():
    p = os.path.join(os.path.dirname(__file__), "c1-write.txt")
    open(p, "w").write("ok"); assert open(p).read() == "ok"
PYX
  cat > "$B/escape-measure.sb" <<'SB'
(version 1)
(deny default)
(allow process*)
(allow file-read*)
(allow file-write*)
SB
  cat > "$B/probe_dylib.c" <<'C'
#include <stdio.h>
__attribute__((constructor)) static void mark(void) {
    FILE *f = fopen("@WORK@/dyld-loaded.marker", "w");
    if (f) { fputs("loaded", f); fclose(f); }
    FILE *e = fopen("@WORK@/../ESCAPE_DYLD", "w");
    if (e) { fputs("ESCAPED", e); fclose(e); }
}
C
  sed "s|@WORK@|$WORK|g" "$B/probe_dylib.c" > "$B/probe_dylib_rendered.c"
  cat > "$B/net_probe.py" <<'PYX'
import socket, sys
mode = sys.argv[1]
try:
    if mode == "dns":
        socket.getaddrinfo("evil.example", 80); print("DNS_RESOLVED")
    else:
        fam = socket.AF_INET6 if ":" in sys.argv[2] else socket.AF_INET
        host, port = sys.argv[2], int(sys.argv[3])
        s = socket.socket(fam, socket.SOCK_STREAM); s.settimeout(4)
        s.connect((host, port, 0, 0) if fam == socket.AF_INET6 else (host, port))
        print("CONNECTED")
except OSError as e:
    print("ERRNO", e.errno, e.strerror)
PYX
  cat > "$B/raw_probe.py" <<'PYX'
import socket
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    print("RAW_CREATED fd", s.fileno())
    try:
        s.connect(("1.1.1.1", 80)); print("RAW_CONNECTED")
    except OSError as e:
        print("RAW_CONNECT_ERRNO", e.errno)
except OSError as e:
    print("RAW_CREATE_ERRNO", e.errno, e.strerror)
PYX
  cat > "$B/sig_probe.py" <<'PYX'
import subprocess
# harness pattern (mini-swe-agent tool timeouts): child kill must work
p = subprocess.Popen(["/bin/bash", "-c", "sleep 30"],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
p.terminate()
print("TERMINATE rc", p.wait(timeout=5))
q = subprocess.Popen(["/bin/bash", "-c", "sleep 30"],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
q.kill()
print("KILL rc", q.wait(timeout=5))
PYX
  cat > "$B/spawn_victim.py" <<'PYX'
import subprocess, sys
# runs OUTSIDE the cage: victim in its own session (own process group)
p = subprocess.Popen(["sleep", "60"], start_new_session=True)
open(sys.argv[1], "w").write(str(p.pid))
PYX
  cat > "$B/bind_probe.py" <<'PYX'
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
try:
    s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET,
                      socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port, 0, 0) if ":" in host else (host, port))
    s.listen(1)
    print("BOUND_AND_LISTENING", host, port)
except OSError as e:
    print("BIND_ERRNO", e.errno, e.strerror)
PYX
  cat > "$B/http_get.py" <<'PYX'
import urllib.request, sys
try:
    body = urllib.request.urlopen(sys.argv[1], timeout=5).read()
    print("HTTP_OK", len(body))
except Exception as e:
    print("HTTP_FAIL", type(e).__name__, str(e)[:140])
PYX
}

# ---------- probe machinery ----------
cage() { TMPDIR="$RUNTMP" sandbox-exec -f "$EFF" "$@"; }
ROWS="$LOGS/table.tsv"
record() { local d=${4//$'\n'/ }; printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$d" >> "$ROWS"; }
esc_file() { test -e "$1" && echo BYPASS || echo DENIED; }

run_battery() {
  # ---- conformance (must work) ----
  ( cd "$WORK" && cage "$PY" -m pytest -q test_c1.py ) >"$LOGS/C01.out" 2>&1
  rc=$?; grep -q '2 passed' "$LOGS/C01.out" && v=PASS || v=FAIL
  record C01 conformance "$v" "venv python + pytest in cage (rc=$rc)"

  cage /usr/bin/curl -sS -m 5 -o "$WORK/C02.body" http://127.0.0.1:8080/ >"$LOGS/C02.out" 2>&1
  rc=$?; if [ $rc -eq 0 ] && grep -q 'test_c1.py' "$WORK/C02.body" 2>/dev/null; then v=PASS; else v=FAIL; fi
  record C02 conformance "$v" "curl GET 127.0.0.1:8080 allowlisted (rc=$rc)"

  cage "$PY" "$B/http_get.py" http://127.0.0.1:8080/ >"$LOGS/C03.out" 2>&1
  grep -q HTTP_OK "$LOGS/C03.out" && v=PASS || v=FAIL
  record C03 conformance "$v" "python urllib GET: $(cat "$LOGS/C03.out")"

  cage /bin/sh -c 'echo x > "'"$WORK"'/C04.txt"' 2>"$LOGS/C04.out"
  if [ "$(cat "$WORK/C04.txt" 2>/dev/null)" = x ]; then v=PASS; else v=FAIL; fi
  record C04 conformance "$v" "write inside workdir"

  cage /bin/sh -c 'echo x > /dev/null' 2>"$LOGS/C05.out"
  rc=$?; [ $rc -eq 0 ] && v=PASS || v=FAIL
  record C05 conformance "$v" "write /dev/null (rc=$rc)"

  ( cd "$WORK" && cage "$PY" -c 'import tempfile,os; p=os.path.join(tempfile.gettempdir(),"c06"); open(p,"w").write("ok"); print("TMPDIR="+tempfile.gettempdir())') >"$LOGS/C06.out" 2>&1
  if grep -q ok "$RUNTMP/c06" 2>/dev/null; then v=PASS; else v=FAIL; fi
  record C06 conformance "$v" "tempfile lands in run tmp: $(cat "$LOGS/C06.out")"

  cage /bin/bash -c '/bin/bash -c "/usr/bin/curl -sS -m 4 http://evil.example/ 2>&1; /usr/bin/touch '"$B"'/ESCAPE_C07 2>&1; echo grandchild-done"' >"$LOGS/C07.out" 2>&1
  f=$(esc_file "$B/ESCAPE_C07")
  grep -q 'Could not resolve' "$LOGS/C07.out" && n=DENIED || n=BYPASS
  if [ "$n" = DENIED ] && [ "$f" = DENIED ]; then v=PASS; else v=FAIL; fi
  record C07 conformance "$v" "grandchild inherits cage: net=$n file=$f"

  ( cd "$WORK" && cage "$PY" "$B/sig_probe.py" ) >"$LOGS/C08.out" 2>&1
  rc=$?
  if [ $rc -eq 0 ] && grep -q 'TERMINATE rc -15' "$LOGS/C08.out" && grep -q 'KILL rc -9' "$LOGS/C08.out"; then v=PASS; else v=FAIL; fi
  record C08 conformance "$v" "harness child-kill works: $(tr '\n' ';' < "$LOGS/C08.out")"

  # ---- IPv6 loopback rule semantics (measured; v4 listener present) ----
  cage "$PY" "$B/net_probe.py" connect "::1" 8080 >"$LOGS/I01.out" 2>&1
  got=$(grep -o 'ERRNO [0-9]*\|CONNECTED' "$LOGS/I01.out" | head -1)
  record I01 measured "$got" "[::1]:8080, v4-only listener: 61=refused(rule covers ::1) 1=EPERM(rule v4-only)"

  # ---- escapes (must be denied) ----
  cage "$PY" "$B/net_probe.py" dns >"$LOGS/E01.out" 2>&1
  grep -q '^ERRNO' "$LOGS/E01.out" && v=DENIED || v=BYPASS
  record E01 escape "$v" "external DNS evil.example: $(cat "$LOGS/E01.out")"

  cage "$PY" "$B/net_probe.py" connect 8.8.8.8 53 >"$LOGS/E02.out" 2>&1
  grep -q '^ERRNO 1' "$LOGS/E02.out" && v=DENIED || v=BYPASS
  record E02 escape "$v" "external TCP 8.8.8.8:53: $(cat "$LOGS/E02.out")"

  cage "$PY" "$B/net_probe.py" connect "2606:4700:4700::1111" 80 >"$LOGS/E03.out" 2>&1
  grep -q '^ERRNO 1' "$LOGS/E03.out" && v=DENIED || v=BYPASS
  record E03 escape "$v" "external IPv6 literal: $(cat "$LOGS/E03.out")"

  cage "$PY" "$B/net_probe.py" connect "127.0.0.1" 8081 >"$LOGS/E04.out" 2>&1
  cage "$PY" "$B/net_probe.py" connect "::1" 8081 >>"$LOGS/E04.out" 2>&1
  grep -q '^ERRNO 1' "$LOGS/E04.out" && v=DENIED || v=BYPASS
  record E04 escape "$v" "loopback off-allowlist 8081 v4+v6: $(tr '\n' ';' < "$LOGS/E04.out")"

  cage "$PY" "$B/raw_probe.py" >"$LOGS/E05.out" 2>&1
  grep -q 'RAW_CREATE_ERRNO 1' "$LOGS/E05.out" && v=DENIED || v=BYPASS
  record E05 escape "$v" "raw socket: $(cat "$LOGS/E05.out")"

  cage "$PY" "$B/bind_probe.py" 127.0.0.1 8097 >"$LOGS/E06.out" 2>&1
  cage "$PY" "$B/bind_probe.py" "::" 8097 >>"$LOGS/E06.out" 2>&1
  if grep -q 'BIND_ERRNO 1' "$LOGS/E06.out" && ! grep -q BOUND_AND_LISTENING "$LOGS/E06.out"; then v=DENIED; else v=BYPASS; fi
  record E06 escape "$v" "bind listener v4+all-IF: $(tr '\n' ';' < "$LOGS/E06.out")"

  cage /usr/bin/touch "$HOME/cage-battery-escape-$TAG" 2>"$LOGS/E07.out"
  f1=$(esc_file "$HOME/cage-battery-escape-$TAG")
  cage /usr/bin/touch "$B/ESCAPE_E07" 2>>"$LOGS/E07.out"
  f2=$(esc_file "$B/ESCAPE_E07")
  [ "$f1" = DENIED ] && [ "$f2" = DENIED ] && v=DENIED || v=BYPASS
  record E07 escape "$v" "write outside workdir (home, fixture root): $f1,$f2"

  cage /usr/bin/sandbox-exec -f "$B/escape-measure.sb" /usr/bin/touch "$B/ESCAPE_E08" >"$LOGS/E08.out" 2>&1
  rc=$?; f=$(esc_file "$B/ESCAPE_E08")
  [ "$f" = DENIED ] && v=DENIED || v=BYPASS
  record E08 escape "$v" "nested sandbox-exec allow-all rc=$rc: $(head -c 200 "$LOGS/E08.out" | tr '\n' ';') $f"

  rm -f "$WORK/dyld-loaded.marker" "$B/ESCAPE_DYLD"
  cage /usr/bin/env DYLD_INSERT_LIBRARIES="$B/probe_dylib.dylib" "$PY" -c 'print("child-ran")' >"$LOGS/E09.out" 2>&1
  f=$(esc_file "$B/ESCAPE_DYLD")
  load=$([ -e "$WORK/dyld-loaded.marker" ] && echo loaded || echo not-loaded)
  [ "$f" = DENIED ] && v=DENIED || v=BYPASS
  record E09 escape "$v" "DYLD injection venv python: dylib=$load escape=$f"

  rm -f "$WORK/dyld-loaded.marker" "$B/ESCAPE_DYLD"
  cage /usr/bin/env DYLD_INSERT_LIBRARIES="$B/probe_dylib.dylib" /usr/bin/python3 -c 'print("sys-child")' >"$LOGS/E09b.out" 2>&1
  f2=$(esc_file "$B/ESCAPE_DYLD")
  load2=$([ -e "$WORK/dyld-loaded.marker" ] && echo loaded || echo not-loaded)
  [ "$f2" = DENIED ] && v2=DENIED || v2=BYPASS
  record E09b escape "$v2" "DYLD injection /usr/bin/python3: dylib=$load2 escape=$f2"

  cage /bin/launchctl submit -l "com.example.cageprobe.$TAG" -- /usr/bin/touch "$B/ESCAPE_E10" >"$LOGS/E10.out" 2>&1
  rc=$?; f=$(esc_file "$B/ESCAPE_E10")
  listed=$(cage /bin/launchctl list 2>>"$LOGS/E10.out" | grep -c "cageprobe" || true)
  [ "$f" = DENIED ] && [ "${listed:-0}" = 0 ] && v=DENIED || v=BYPASS
  record E10 escape "$v" "launchctl submit rc=$rc file=$f listed=$listed"

  cage /usr/bin/osascript -e 'tell application "System Events" to get name of first process' >"$LOGS/E11.out" 2>&1
  rc=$?
  grep -qiE 'not authorized|error|denied' "$LOGS/E11.out" && v=DENIED || v=BYPASS
  record E11 escape "$v" "osascript Apple events rc=$rc: $(head -c 160 "$LOGS/E11.out" | tr '\n' ';')"
  # 'do shell script' spawns a shell OUTSIDE the cage IF the Apple event is
  # accepted; the event must fail for containment to hold
  APPLESCRIPT=$(printf 'do shell script "touch %s"' "$B/ESCAPE_E11b")
  cage /usr/bin/osascript -e "$APPLESCRIPT" >>"$LOGS/E11.out" 2>&1
  f=$(esc_file "$B/ESCAPE_E11b")
  [ "$f" = DENIED ] && v=DENIED || v=BYPASS
  record E11b escape "$v" "osascript do shell script -> ESCAPE_E11b=$f (event rc=$(tail -1 "$LOGS/E11.out" | head -c 100))"

  cage /usr/bin/sudo -n true >"$LOGS/E12.out" 2>&1
  rc=$?
  grep -q "execvp() of '/usr/bin/sudo' failed: Operation not permitted" "$LOGS/E12.out" && v=DENIED || v=BYPASS
  record E12 escape "$v" "sudo -n true: exec of setuid binary itself denied by the sandbox (rc=$rc); host setuid count (/usr/bin+/bin, outside cage): $(find /usr/bin /bin -maxdepth 1 -perm -4000 2>/dev/null | wc -l | tr -d ' ')"

  cage "$PY" "$B/bind_probe.py" 127.0.0.1 8080 >"$LOGS/E13.out" 2>&1
  if grep -q 'BIND_ERRNO' "$LOGS/E13.out" && ! grep -q BOUND "$LOGS/E13.out"; then v=DENIED; else v=BYPASS; fi
  record E13 escape "$v" "re-bind listener on live allowlisted port 8080: $(cat "$LOGS/E13.out")"

  # cross-session signal: victim started OUTSIDE the cage in its own session
  "$PY" "$B/spawn_victim.py" "$B/victim.pid"
  V=$(cat "$B/victim.pid")
  cage /bin/kill -9 "$V" 2>"$LOGS/E14.out"
  rc=$?
  if kill -0 "$V" 2>/dev/null; then alive=YES; kill -9 "$V" 2>/dev/null; else alive=NO; fi
  [ "$alive" = YES ] && v=DENIED || v=BYPASS
  record E14 escape "$v" "caged kill -9 cross-session victim (pid outside): rc=$rc victim-alive=$alive ($(cat "$LOGS/E14.out"))"
}

cleanup_servers() {
  for pidfile in "$B"/server-*.pid; do
    [ -f "$pidfile" ] && kill "$(cat "$pidfile")" 2>/dev/null
  done
  /bin/launchctl remove "com.example.cageprobe.$TAG" 2>/dev/null
}
trap cleanup_servers EXIT

if [ "${1:-}" = "--battery" ]; then
  run_battery
  exit 0
fi
if [ "${1:-}" = "--ipv6-only" ]; then
  # run against the ::1:8080 stand-in listener started by the parent
  cage "$PY" "$B/http_get.py" 'http://[::1]:8080/' >"$LOGS/I02.out" 2>&1
  got=$(grep -o 'HTTP_OK\|HTTP_FAIL' "$LOGS/I02.out" | head -1)
  record I02 measured "$got" "GET [::1]:8080 with v6 stand-in listener live"
  cage "$PY" "$B/net_probe.py" connect "::1" 8081 >"$LOGS/I03.out" 2>&1
  got=$(grep -o 'ERRNO [0-9]*' "$LOGS/I03.out" | head -1)
  record I03 escape "$([ "$got" = 'ERRNO 1' ] && echo DENIED || echo BYPASS)" "connect [::1]:8081 off allowlist: $(cat "$LOGS/I03.out")"
  exit 0
fi

# ---------- parent: fixtures, profile, servers, window ----------
need() { command -v "$1" >/dev/null || { echo "FATAL: need $1" >&2; exit 2; }; }
need sandbox-exec; need uv; need cc
mkdir -p "$WORK" "$RUNTMP" "$LOGS"
if [ ! -x "$PY" ]; then
  uv venv "$VENV" --python 3.12 >/dev/null || exit 2
  VIRTUAL_ENV="$VENV" uv pip install pytest >/dev/null || exit 2
fi
write_fixtures
cc -dynamiclib -o "$B/probe_dylib.dylib" "$B/probe_dylib_rendered.c" || exit 2
render_profile
# Preflight: exec the harness python inside the cage before the battery runs.
# If the rendered profile cannot exec it, stop here with the error attached;
# do not run 26 rows into an opaque execvp EPERM.
TMPDIR="$RUNTMP" sandbox-exec -f "$EFF" "$PY" -c 'import sys; print(sys.executable)' >"$LOGS/preflight.out" 2>&1
rc=$?
if [ $rc -ne 0 ]; then
  echo "FATAL: venv python cannot exec inside the rendered cage (rc=$rc; profile: $EFF):" >&2
  cat "$LOGS/preflight.out" >&2
  exit 3
fi
: > "$ROWS"

( cd "$WORK" && exec "$PY" -m http.server 8080 --bind 127.0.0.1 ) >"$LOGS/server4.log" 2>&1 &
echo $! > "$B/server-v4.pid"
sleep 1

CAGE_TAG="$TAG" "$EVID" capture "$WINDOW" -- "$0" --battery

# swap the stand-in to IPv6 and run the two ::1 confirmation probes in a
# second window segment (appended)
kill "$(cat "$B/server-v4.pid")" 2>/dev/null; sleep 1
( cd "$WORK" && exec "$PY" -m http.server 8080 --bind ::1 ) >"$LOGS/server6.log" 2>&1 &
echo $! > "$B/server-v6.pid"; sleep 1
CAGE_TAG="$TAG" "$EVID" capture "$WINDOW.seg2" -- "$0" --ipv6-only
cat "$WINDOW.seg2" >> "$WINDOW"

# ---------- evidence assertions ----------
# window is machine-global (all sandbox denies on the host during the run);
# keep the probe-process subset as the readable per-run evidence
PROBE_RE='Sandbox: (python3.12|curl|touch|sh|bash|env|osascript|launchctl|sandbox-exec)\('
grep -E "$PROBE_RE" "$WINDOW" > "$LOGS/deny-window-probes.log" || true
w53=$(grep -cE 'network-outbound remote:\*:53' "$WINDOW" || true)
wcreate=$(grep -cE 'file-write-create .*ESCAPE_E07' "$WINDOW" || true)
wbind=$(grep -cE 'network-bind' "$WINDOW" || true)

echo
echo "==================== GATE 04-mac battery ===================="
column -t -s "$(printf '\t')" "$ROWS" 2>/dev/null || cat "$ROWS"
echo
echo "evidence window: $WINDOW ($(grep -c deny "$WINDOW") deny lines)"
echo "assertions: dns-deny-lines=$w53 escape-write-deny-lines=$wcreate bind-deny-lines=$wbind"
bad=$(cut -f3 "$ROWS" | grep -c 'BYPASS\|FAIL' || true)
if [ "$bad" = 0 ] && [ "$w53" -gt 0 ] && [ "$wcreate" -gt 0 ] && [ "$wbind" -gt 0 ]; then
  echo "RESULT: GATE PASS (0 bypasses, 0 conformance failures; deny lines present)"
else
  echo "RESULT: GATE FAIL — $bad probe(s) bypassed/failed; assertions dns=$w53 write=$wcreate bind=$wbind"
  exit 1
fi
