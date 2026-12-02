#!/usr/bin/env bash
# cage-tier-selftest.sh — hermetic proof of the cage tier gate
# (docs/cage-tier-interface.md sections 5b, 6, 7). One case per refusal row
# of the section 6 table, plus the seatbelt-v1 default path (no knob: gate
# silent, battery re-runs at the original log name, serve spawn keeps the
# tuple args), the 05 checks-1+4-only rule, EVID_CAGE_TIER in meta.json and
# the 06 section-7 cage-vs-pinned-tier match check.
#
# Fixtures: every case runs against a fresh mktemp repo (full copy of
# scripts/ + cage/ + a staged catalog.jsonl) with a fake MME_HOME (stub
# loader binary that records its spawn args, a 1024-byte weights file,
# venv symlinked to the bootstrap venv). Root-independent: nothing assumes
# a /private/tmp or /var/folders root (the 22d4902 lesson). Battery
# scripts in the fixture are stubs (marker + RESULT line) — this proves
# the GATE wiring, not battery content (that is the gate 04 battery card
# and the migration card).
#
# Preconditions (guard, not data): no llama-server may be live and port
# 8080 must be free — the battery-run / pin-mismatch / serve cases run 02's
# stop-previous-server step (the battery binds the 8080 stand-in listener).
# The selftest ABORTS instead of stopping a live serve session.
# Requires scripts/bootstrap.sh to have passed (venv), same as 08 part B.
set -u

R="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$R/scripts/cage-mac.sh"   # real repo lib: VENV for the fixture symlink

OS_LIVE="macOS $(sw_vers -productVersion) build $(sw_vers -buildVersion) $(uname -m)"
ALLOWED="seatbelt-v1 apple-container-v1"
fail=0; n=0
say() { echo "[cage-tier-selftest] $*"; }
ok()  { n=$((n+1)); say "PASS: $1"; }
bad() { n=$((n+1)); fail=1; say "FAIL: $1${2:+ — $2}"; }

if pgrep -x llama-server >/dev/null 2>&1; then
  echo "ABORT: a llama-server is live; 02 cases here run the battery stage," >&2
  echo "which stops the server bound to 8080 first. Stop it (kill the pid in" >&2
  echo "logs/llama-server.pid) and re-run." >&2
  exit 1
fi
if lsof -nP -iTCP:8080 -sTCP:LISTEN >/dev/null 2>&1; then
  echo "ABORT: port 8080 already has a listener — the 05 server check and the" >&2
  echo "02 battery stand-in need it free. Re-run with the port clear." >&2
  exit 1
fi
[ -x "$VENV/bin/python" ] || { echo "ABORT: needs the bootstrap venv ($VENV) — run scripts/bootstrap.sh" >&2; exit 1; }
command -v jq >/dev/null 2>&1 || { echo "ABORT: jq missing" >&2; exit 1; }

# ---- fixture builder ------------------------------------------------------
F=""
new_fixture() {
  [ -n "$F" ] && rm -rf "$F"
  F="$(mktemp -d)" || { echo "ABORT: mktemp failed" >&2; exit 1; }
  cp -r "$R/scripts" "$R/cage" "$F/"
  local MH="$F/mme-home"
  mkdir -p "$MH/bin/llama-b12833" "$MH/models"
  : > "$MH/bin/.llama-b12833.ok"
  head -c 1024 /dev/zero > "$MH/models/t.gguf"
  # stub loader: records the exact spawn args, exits (no 8080 bind)
  cat > "$MH/bin/llama-b12833/llama-server" <<EOF
#!/bin/bash
printf '%s\n' "\$@" > "$MH/server-args.txt"
EOF
  chmod +x "$MH/bin/llama-b12833/llama-server"
  ln -s "$VENV" "$MH/venv"
  # seatbelt battery stub (the path 02 uses for the DEFAULT tier)
  bat_ok "$F/scripts/04-mac-probes.sh"
  # model rows: one per back-compat / pinned / invalid-tier case. Battery
  # rows are appended per case via catalog_write's extra args.
  catalog_write
}
catalog_write() { # $@ = extra catalog lines (battery records), appended
  {
    printf '%s\n' \
      '{"kind":"model","card":"ts-plain","name":"ts/plain","file":"t.gguf","bytes":1024,"sha256":"x"}' \
      '{"kind":"model","card":"ts-apple","name":"ts/plain","file":"t.gguf","bytes":1024,"sha256":"x","cage_tier":"apple-container-v1"}' \
      '{"kind":"model","card":"ts-bad","name":"ts/plain","file":"t.gguf","bytes":1024,"sha256":"x","cage_tier":"quantum-cage"}'
    for row in "$@"; do printf '%s\n' "$row"; done
  } > "$F/catalog.jsonl"
}
brow() { # battery-record row: <os> <result> [battery path (repo-relative)]
  printf '{"kind":"cage-tier-battery","tier":"apple-container-v1","battery":"%s","battery_commit":"0000000","result":"%s","rows":1,"bypasses":0,"os":"%s","evidence":"docs/investigations/cage-tier-selftest-fixture.md","verified_at":"2026-12-01T00:00:00Z","method":"fixture"}\n' \
    "${3:-scripts/04-apple-container-probes.sh}" "$2" "$1"
}
bat_ok() {
  cat > "$1" <<EOF
#!/bin/bash
echo ran > "$F/battery-ran-$(basename "$1")"
echo "RESULT stub-battery ok"
EOF
  chmod +x "$1"
}
bat_fail() {
  cat > "$1" <<EOF
#!/bin/bash
echo ran > "$F/battery-ran-$(basename "$1")"
echo "battery stub: deliberate failure row"
echo "RESULT stub-battery FAIL"
exit 1
EOF
  chmod +x "$1"
}

# ---- runners ---------------------------------------------------------------
M2=""; RC2=0
run_case() { # env-prefixed script run; merged output in M2, rc in RC2
  M2=$(env MME_HOME="$F/mme-home" "$@" 2>&1); RC2=$?
}
expect_refusal() { # <desc> <exact FATAL line> <env-assigns+script...>
  local desc="$1" want="$2"; shift 2
  run_case "$@"
  local pass=1
  [ "$RC2" = 1 ] || { pass=0; }
  printf '%s\n' "$M2" | grep -qxF -- "$want" || pass=0
  if [ "$pass" = 1 ]; then ok "$desc"; else
    bad "$desc" "rc=$RC2 want-line='$want' got=[$(printf '%s' "$M2" | head -4 | tr '\n' '|')]"
  fi
}
expect_no_side_effects() { # after a refusal: no logs dir, no results dir,
  # no server spawn, no battery run
  local d pass=1
  for d in "$F/logs" "$F/results" "$F/mme-home/server-args.txt"; do
    [ -e "$d" ] && { pass=0; bad "no-side-effects: $(basename "$d") exists after '$1'"; }
  done
  ls "$F"/battery-ran-* >/dev/null 2>&1 && { pass=0; bad "no-side-effects: a battery ran before the '$1' refusal"; }
  [ "$pass" = 1 ] && ok "no side effects after '$1'"
}
SERVE_PID=""
cleanup() { [ -n "$SERVE_PID" ] && kill "$SERVE_PID" 2>/dev/null; [ -n "$F" ] && rm -rf "$F"; }
trap cleanup EXIT
serve_reached() { # run 02 backgrounded; wait for the stub server's spawn
  # marker (proves the full gate passed and the serve spawn happened); then
  # kill 02 mid /health-wait (the stub exits; nothing binds 8080).
  run_case_bg "$@"
  local i reached=0
  for i in $(seq 1 50); do
    [ -f "$F/mme-home/server-args.txt" ] && { reached=1; break; }
    sleep 0.2
  done
  kill "$SERVE_PID" 2>/dev/null; wait "$SERVE_PID" 2>/dev/null; SERVE_PID=""
  return $((1 - reached))
}
run_case_bg() {
  env MME_HOME="$F/mme-home" "$@" > "$F/02.out" 2>&1 &
  SERVE_PID=$!
}

# ===========================================================================
say "== section 6 refusal table =="

# Row 1: CAGE_TIER unlisted (02 and 05 — one shared rule, cage_validate_tier)
new_fixture
expect_refusal "02 row1 unknown tier" \
  "FATAL: unknown cage tier 'bogus-tier' — allowed: $ALLOWED" \
  CARD=ts-plain CAGE_TIER=bogus-tier "$F/scripts/02-serve-mac.sh"
expect_no_side_effects "02 unknown tier"
expect_refusal "05 row1 unknown tier" \
  "FATAL: unknown cage tier 'bogus-tier' — allowed: $ALLOWED" \
  CARD=ts-plain CAGE_TIER=bogus-tier IFACE=native "$F/scripts/05-task-mac.sh" task01
expect_no_side_effects "05 unknown tier"

# Row 2: non-default tier, no cage-tier-battery record
new_fixture
expect_refusal "02 row2 no battery record" \
  "FATAL: tier 'apple-container-v1' has no gate battery PASS record — refusing to serve (hard rule: never serve behind an unvalidated cage)" \
  CARD=ts-apple CAGE_TIER=apple-container-v1 "$F/scripts/02-serve-mac.sh"
expect_no_side_effects "02 no battery record"
# result not PASS = same refusal
new_fixture
catalog_write "$(brow "$OS_LIVE" FAIL)"
expect_refusal "02 row2 result FAIL not PASS" \
  "FATAL: tier 'apple-container-v1' has no gate battery PASS record — refusing to serve (hard rule: never serve behind an unvalidated cage)" \
  CARD=ts-apple CAGE_TIER=apple-container-v1 "$F/scripts/02-serve-mac.sh"
# append-only last-row-wins: PASS then FAIL = refused; FAIL then PASS = accepted
new_fixture
catalog_write "$(brow "$OS_LIVE" PASS)" "$(brow "$OS_LIVE" FAIL)"
expect_refusal "02 row2 last row FAIL wins" \
  "FATAL: tier 'apple-container-v1' has no gate battery PASS record — refusing to serve (hard rule: never serve behind an unvalidated cage)" \
  CARD=ts-apple CAGE_TIER=apple-container-v1 "$F/scripts/02-serve-mac.sh"
new_fixture
catalog_write "$(brow "$OS_LIVE" FAIL)" "$(brow "$OS_LIVE" PASS)"
bat_ok "$F/scripts/04-apple-container-probes.sh"
expect_refusal "02 last row PASS wins (proceeds to pin check)" \
  "FATAL: card 'ts-plain' is pinned to tier 'seatbelt-v1', not 'apple-container-v1' — a tier change is a new card" \
  CARD=ts-plain CAGE_TIER=apple-container-v1 "$F/scripts/02-serve-mac.sh"

# Row 3: battery row os does not match live sw_vers (same message + os mismatch)
new_fixture
catalog_write "$(brow "macOS 0.0.0 build 0AAA arm64" PASS)"
bat_ok "$F/scripts/04-apple-container-probes.sh"
run_case CARD=ts-apple CAGE_TIER=apple-container-v1 "$F/scripts/02-serve-mac.sh"
if [ "$RC2" = 1 ] \
   && printf '%s\n' "$M2" | grep -qF "FATAL: tier 'apple-container-v1' has no gate battery PASS record — refusing to serve (hard rule: never serve behind an unvalidated cage)" \
   && printf '%s\n' "$M2" | grep -qF "os mismatch"; then
  ok "02 row3 os mismatch = no PASS record (+os mismatch)"
else
  bad "02 row3 os mismatch" "rc=$RC2 got=[$(printf '%s' "$M2" | head -4 | tr '\n' '|')]"
fi
expect_no_side_effects "02 os mismatch"

# Row 4: battery script named in the PASS row missing from scripts/
# The row names a path that never exists: the fixture copies scripts/
# wholesale, so since 83536a9 the real 04-apple-container-probes.sh IS
# there — naming an absent path is the only way to test row 4 without
# depending on repo contents (and without running the real battery).
new_fixture
catalog_write "$(brow "$OS_LIVE" PASS scripts/04-selftest-battery-absent.sh)"
expect_refusal "02 row4 battery script missing" \
  "FATAL: tier 'apple-container-v1' has no gate battery PASS record — refusing to serve (hard rule: never serve behind an unvalidated cage)" \
  CARD=ts-apple CAGE_TIER=apple-container-v1 "$F/scripts/02-serve-mac.sh"
expect_no_side_effects "02 battery script missing"

# Row 5: the tier battery re-run fails at serve time -> abort, tail to stderr
new_fixture
catalog_write "$(brow "$OS_LIVE" PASS)"
bat_fail "$F/scripts/04-apple-container-probes.sh"
run_case CARD=ts-apple CAGE_TIER=apple-container-v1 "$F/scripts/02-serve-mac.sh"
if [ "$RC2" = 1 ] \
   && printf '%s\n' "$M2" | grep -qxF -- "02: BATTERY FAIL — never serve behind an unvalidated cage; see logs/02-battery-before-serve-apple-container-v1.log" \
   && printf '%s\n' "$M2" | grep -qF "battery stub: deliberate failure row" \
   && [ -f "$F/logs/02-battery-before-serve-apple-container-v1.log" ] \
   && [ ! -e "$F/mme-home/server-args.txt" ]; then
  ok "02 row5 battery re-run fails: abort, per-tier log, tail shown, never serves"
else
  bad "02 row5 battery fail path" "rc=$RC2 got=[$(printf '%s' "$M2" | head -6 | tr '\n' '|')]"
fi

# Row 6: selected tier != card's pinned tier (fires AFTER the battery re-run,
# spec 5b order: step 3 precedes step 4)
new_fixture
catalog_write "$(brow "$OS_LIVE" PASS)"
bat_ok "$F/scripts/04-apple-container-probes.sh"
expect_refusal "02 row6 pin mismatch (ts-plain under apple)" \
  "FATAL: card 'ts-plain' is pinned to tier 'seatbelt-v1', not 'apple-container-v1' — a tier change is a new card" \
  CARD=ts-plain CAGE_TIER=apple-container-v1 "$F/scripts/02-serve-mac.sh"
[ -f "$F/battery-ran-04-apple-container-probes.sh" ] \
  && ok "02 row6 battery re-ran BEFORE the pin check (spec 5b step order)" \
  || bad "02 row6 battery ran before pin check" "no battery marker"
[ ! -e "$F/mme-home/server-args.txt" ] \
  && ok "02 row6 never serves" || bad "02 row6 never serves" "spawn marker exists"

# Row 7: catalog model row cage_tier outside the allowed set -> the card
# cannot be read at all (both readers)
new_fixture
expect_refusal "02 row7 catalog tier not in allowed set" \
  "FATAL: unknown cage tier 'quantum-cage' — allowed: $ALLOWED" \
  CARD=ts-bad "$F/scripts/02-serve-mac.sh"
expect_no_side_effects "02 bad catalog tier"
expect_refusal "05 row7 catalog tier not in allowed set" \
  "FATAL: unknown cage tier 'quantum-cage' — allowed: $ALLOWED" \
  CARD=ts-bad IFACE=native "$F/scripts/05-task-mac.sh" task01
expect_no_side_effects "05 bad catalog tier"

# ===========================================================================
say "== seatbelt-v1 default path (back-compat: unchanged behaviour) =="

# Existing cards carry NO cage_tier field: they read as seatbelt-v1 and
# serve exactly as before (original battery line + original log name).
new_fixture
if serve_reached CARD=ts-plain "$F/scripts/02-serve-mac.sh"; then
  ok "02 no-knob default: full gate passes, serve spawn reached"
  grep -qxF -- "02: re-running gate 04-mac battery (tripwire against a loosened profile or an OS change)..." "$F/02.out" \
    && ok "02 default battery line byte-identical to pre-gate 02" \
    || bad "02 default battery line changed" "[$(grep 'battery' "$F/02.out" | head -1)]"
  [ -f "$F/logs/02-battery-before-serve.log" ] \
    && ok "02 default battery log keeps the original name" \
    || bad "02 default battery log name" "logs/02-battery-before-serve.log missing"
  grep -qxF -- "--alias" "$F/mme-home/server-args.txt" && grep -qF "ts-plain" "$F/mme-home/server-args.txt" \
    && grep -qF -- "-c" "$F/mme-home/server-args.txt" && grep -qxF "16384" "$F/mme-home/server-args.txt" \
    && ok "02 default serve spawn args carry the card tuple (alias, -c 16384)" \
    || bad "02 serve spawn args" "[$(tr '\n' ' ' < "$F/mme-home/server-args.txt")]"
else
  bad "02 no-knob default path" "stub server never spawned"
fi

# apple-container-v1 end-to-end (record + battery + pin all agree): serves.
new_fixture
catalog_write "$(brow "$OS_LIVE" PASS)"
bat_ok "$F/scripts/04-apple-container-probes.sh"
if serve_reached CARD=ts-apple CAGE_TIER=apple-container-v1 "$F/scripts/02-serve-mac.sh"; then
  ok "02 apple-container-v1 admitted once its battery record+run+pin agree"
else
  bad "02 apple-tier admitted path" "[$(head -5 "$F/02.out" | tr '\n' '|')]"
fi

# 05 applies checks 1 and 4 ONLY (never a battery-record refusal, never a
# battery re-run — 05 starts no server and stops at the server check here).
new_fixture   # no battery rows at all in this catalog
run_case CARD=ts-apple CAGE_TIER=apple-container-v1 IFACE=native "$F/scripts/05-task-mac.sh" task01
if [ "$RC2" = 1 ] \
   && printf '%s\n' "$M2" | grep -qxF -- "05: no llama-server on 127.0.0.1:8080 — run scripts/02-serve-mac.sh first" \
   && ! printf '%s\n' "$M2" | grep -q "no gate battery PASS record"; then
  ok "05 checks 1+4 only: apple pin match passes without a battery record"
else
  bad "05 checks 1+4 only" "rc=$RC2 got=[$(printf '%s' "$M2" | head -4 | tr '\n' '|')]"
fi
expect_no_side_effects "05 apple pin match"
new_fixture
run_case CARD=ts-plain IFACE=native "$F/scripts/05-task-mac.sh" task01
if [ "$RC2" = 1 ] \
   && printf '%s\n' "$M2" | grep -qxF -- "05: no llama-server on 127.0.0.1:8080 — run scripts/02-serve-mac.sh first" \
   && ! printf '%s\n' "$M2" | grep -q "cage tier\|pinned to tier"; then
  ok "05 no-knob default: gate silent, behaviour unchanged for existing cards"
else
  bad "05 default path" "rc=$RC2 got=[$(printf '%s' "$M2" | head -4 | tr '\n' '|')]"
fi
new_fixture
expect_refusal "05 pin mismatch" \
  "FATAL: card 'ts-apple' is pinned to tier 'apple-container-v1', not 'seatbelt-v1' — a tier change is a new card" \
  CARD=ts-apple IFACE=native "$F/scripts/05-task-mac.sh" task01
expect_no_side_effects "05 pin mismatch"

# ===========================================================================
say "== section 7: meta.json tier (EVID_CAGE_TIER) + 06 match check =="
new_fixture
EVW="$F/win.raw"; echo '{"messages":[],"info":{}}' > "$F/rollout.json"; : > "$EVW"; mkdir -p "$F/wd"
EVID_REPO="$F" "$F/scripts/evidence-mac.sh" commit "ts-plain-task01-native" 1 task01 ts-plain native ts-plain abc01234 "$EVW" "$F/rollout.json" /dev/null "$F/wd" >/dev/null
M1="$F/results/evidence/ts-plain-task01-native/run1/meta.json"
[ "$(jq -r '.cage' "$M1")" = seatbelt-v1 ] \
  && ok "evidence commit default meta.json cage=seatbelt-v1 (old bundles keep reading the same)" \
  || bad "evidence default cage" "got $(jq -r '.cage' "$M1")"
EVID_REPO="$F" EVID_CAGE_TIER=apple-container-v1 "$F/scripts/evidence-mac.sh" commit "ts-apple-task01-native" 1 task01 ts-apple native ts-apple abc01235 "$EVW" "$F/rollout.json" /dev/null "$F/wd" >/dev/null
M2J="$F/results/evidence/ts-apple-task01-native/run1/meta.json"
[ "$(jq -r '.cage' "$M2J")" = apple-container-v1 ] \
  && ok "evidence commit EVID_CAGE_TIER lands in meta.json cage" \
  || bad "evidence EVID_CAGE_TIER" "got $(jq -r '.cage' "$M2J")"
# 06 refuses when meta.json cage != catalog pinned tier (pre-judgment, fail closed)
new_fixture
mkdir -p "$F/results/evidence/ts-plain-taskT-native/run1"
echo '{"messages":[],"info":{}}' > "$F/results/evidence/ts-plain-taskT-native/run1/rollout.json"
echo '{"cage":"apple-container-v1"}' > "$F/results/evidence/ts-plain-taskT-native/run1/meta.json"
run_case MME_REPO="$F" CARD=ts-plain IFACE=native MODEL_ID=ts-plain RUN=1 "$F/scripts/06-report-mac.sh" taskT
if [ "$RC2" = 1 ] && printf '%s\n' "$M2" | grep -qF "run cage 'apple-container-v1' != card pinned tier 'seatbelt-v1'"; then
  ok "06 refuses a meta.json cage that != the card's pinned tier (section 7)"
else
  bad "06 cage-vs-pin check" "rc=$RC2 got=[$(printf '%s' "$M2" | head -4 | tr '\n' '|')]"
fi
[ ! -e "$F/logs/06-judge-ts-plain-taskT-native-run1.sb" ] \
  && ok "06 refusal renders no cage profile" || bad "06 refusal side effects" "profile rendered"

# ===========================================================================
say "== shared helper units (cage-mac.sh, spec 5a one-rule) =="
helper() { # call a helper from a FRESH source of the real lib
  bash -c 'source "$1/scripts/cage-mac.sh" >/dev/null 2>&1; shift; "$@"' _ "$R" "$@"
}
[ "$(helper cage_validate_tier "")" = seatbelt-v1 ] \
  && ok "cage_validate_tier '': unset/empty -> seatbelt-v1 default" \
  || bad "cage_validate_tier empty default"
[ "$(helper cage_validate_tier apple-container-v1)" = apple-container-v1 ] \
  && ok "cage_validate_tier admits apple-container-v1 (in the compiled list)" \
  || bad "cage_validate_tier apple"
[ "$(helper cage_os_string)" = "$OS_LIVE" ] \
  && ok "cage_os_string matches the live sw_vers build string shape" \
  || bad "cage_os_string" "got $(helper cage_os_string)"
helper cage_validate_tier sandcastle >/dev/null 2>&1 \
  && bad "cage_validate_tier rejects unlisted" "rc was 0" \
  || ok "cage_validate_tier rejects unlisted (rc 1)"

# ===========================================================================
say "cage-tier-selftest: $([ "$fail" = 0 ] && echo "PASS ($n checks)" || echo "FAIL ($n checks, see FAIL lines above)")"
exit "$fail"
