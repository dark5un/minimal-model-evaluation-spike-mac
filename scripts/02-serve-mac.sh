#!/usr/bin/env bash
# 02-serve-mac.sh — start the pinned llama-server for one card (mac twin of
# the Linux 02-serve; PLAN steps-and-gates 2 + runner rules).
#
# Mac topology (PLAN "Topology"): the model server is a plain HOST process
# in its OWN session, bound to 127.0.0.1:8080, OUTSIDE the cage. Own session
# is a hard requirement: the profile's signal rule is (target pgrp), so a
# server sharing the agent's process group would be killable by the caged
# agent (measured, battery E14). There is no loader container in v1 — the
# named gap is recorded in THREAT-MODEL.md, not hidden.
#
# Gate order (PLAN "Gate 04-mac — re-runs every serve session"): the cage
# battery runs BEFORE the server every time; a failed battery never serves.
# The battery binds the 8080 stand-in listener, so any old server is stopped
# first.
#
# Weights live under ~/.local/share/minimal-model-eval-mac/models and arrive
# ONLY via `hf download` at the pinned commit (00-newcard, owner fetch rule);
# this script refuses to start on a missing or wrong-size file and never
# downloads.
#
# Knobs:
#   CARD     card token (required) — also the default serve alias.
#   MODEL_ID serve alias (llama-server --alias); default = CARD. Regenerating
#            pages later requires it set explicitly (GLOSSARY "serve alias").
#   GGUF     weights file name under models/; default = the catalog model
#            row for CARD.
#   CTX      context tokens; default 16384 (the Linux twin's value — the OS
#            is the single changed variable).
#   SERVE_EXTRA  extra llama-server args, word-split (e.g.
#            "--reasoning-format auto" for the Inkling-family cards per
#            docs/investigations/target-caveling-2-mini-2026-12-01.md; the
#            card tuple records them — empty = the plain Linux-twin args).
#   CAGE_TIER  cage tier selection (docs/cage-tier-interface.md 5a):
#            seatbelt-v1 (default) | apple-container-v1. The full 4-step
#            pre-serve gate below enforces it; first failure aborts.
set -euo pipefail

R="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$R/scripts/cage-mac.sh"
MODEL_ID="${MODEL_ID:-${CARD:?02: CARD (card token) is required — serve logs are keyed by card}}"
CTX="${CTX:-16384}"
SERVER="$MME_HOME/bin/llama-b12833/llama-server"
MODELS="$MME_HOME/models"
PIDF="$R/logs/llama-server.pid"
SLOG="$R/logs/llama-server-${MODEL_ID}.log"

# ---- cage tier gate — spec 5b; FIRST failure aborts, never serves ----
# Checks 1, 2 and the row-7 card read are pure reads: they run before
# anything here touches logs/, the port or a process (spec 6: refusals have
# zero side effects). Check 3 (the selected tier's battery re-run) keeps the
# existing step-2 slot below — the battery binds the 8080 stand-in listener,
# so the old server must already be stopped. Check 4 (pin match) runs after
# check 3, in spec order.
CAGE_TIER=$(cage_validate_tier "${CAGE_TIER:-}") || exit 1          # gate step 1
CARD_TIER=$(cage_card_tier "$R/catalog.jsonl" "${CARD:-}") || exit 1  # spec 6 row 7
BATTERY="$R/scripts/04-mac-probes.sh"
BATT_LOG="$R/logs/02-battery-before-serve.log"
if [ "$CAGE_TIER" != "$CAGE_TIER_DEFAULT" ]; then
  BATT_ROW=$(cage_tier_battery_row "$R/catalog.jsonl" "$CAGE_TIER") || exit 1   # gate step 2
  BATTERY="$R/$(jq -r '.battery' <<<"$BATT_ROW")"
  BATT_LOG="$R/logs/02-battery-before-serve-$CAGE_TIER.log"
fi

[ -x "$SERVER" ] || { echo "02: loader binary missing — run scripts/bootstrap.sh first" >&2; exit 1; }
[ -f "$MME_HOME/bin/.llama-b12833.ok" ] || { echo "02: loader install marker missing — run scripts/bootstrap.sh" >&2; exit 1; }

# weights: name from the catalog row for this card unless GGUF is given
if [ -z "${GGUF:-}" ]; then
  GGUF=$(jq -r --arg c "$CARD" 'select(.kind=="model" and .card==$c) | .file' "$R/catalog.jsonl" 2>/dev/null | tail -1)
fi
[ -n "$GGUF" ] && [ "$GGUF" != null ] || { echo "02: no GGUF name — pass GGUF=<file> or create the card via scripts/00-newcard.sh (catalog row)" >&2; exit 1; }
[ -f "$MODELS/$GGUF" ] || { echo "02: weights missing: $MODELS/$GGUF — fetch only via 00-newcard (hf download at the pinned commit)" >&2; exit 1; }
# size check against the catalog model row when one exists (bytes on disk)
ROWSZ=$(jq -r --arg c "$CARD" 'select(.kind=="model" and .card==$c) | .bytes' "$R/catalog.jsonl" 2>/dev/null | tail -1)
if [ -n "$ROWSZ" ] && [ "$ROWSZ" != null ]; then
  ACT=$(wc -c < "$MODELS/$GGUF" | tr -d ' ')
  [ "$ACT" = "$ROWSZ" ] || { echo "02: weights size $ACT != catalog row $ROWSZ — re-run 00-newcard (re-fetch-verify), refusing to serve" >&2; exit 1; }
fi

mkdir -p "$R/logs"

# 1. stop any previous server (the battery needs port 8080)
if [ -f "$PIDF" ]; then
  kill "$(cat "$PIDF")" 2>/dev/null || true
  rm -f "$PIDF"
  sleep 2
fi
pkill -x llama-server 2>/dev/null || true

# 2. cage battery — before every serve session (PLAN Gate 04-mac; spec 5b
# step 3: the SELECTED tier re-runs its own battery; seatbelt-v1 = the
# byte-frozen 04-mac-probes.sh path, unchanged)
if [ "$CAGE_TIER" = "$CAGE_TIER_DEFAULT" ]; then
  echo "02: re-running gate 04-mac battery (tripwire against a loosened profile or an OS change)..."
else
  echo "02: re-running the '$CAGE_TIER' gate battery (spec 5b step 3; tripwire against a loosened cage or an OS change)..."
fi
if ! bash "$BATTERY" > "$BATT_LOG" 2>&1; then
  tail -25 "$BATT_LOG" >&2
  echo "02: BATTERY FAIL — never serve behind an unvalidated cage; see ${BATT_LOG#"$R"/}" >&2
  exit 1
fi
grep -E '^RESULT' "$BATT_LOG"

# 3. gate step 4 (spec 5b, after the battery, in spec order): the selected
# tier must equal the card's pinned tier — a tier change is a new card.
# (No CARD in the GGUF=/MODEL_ID= escape hatch: the alias IS the identity
# served there, so the pin check is keyed on it.)
cage_check_pin "${CARD:-$MODEL_ID}" "$CAGE_TIER" "$CARD_TIER" || exit 1

# 4. start the server in its own session (runner rule 3)
EXTRA_ARGS=()
if [ -n "${SERVE_EXTRA:-}" ]; then
  # deliberate word-split: SERVE_EXTRA is operator-supplied flag text
  # shellcheck disable=SC2206
  EXTRA_ARGS=(${SERVE_EXTRA})
fi
echo "02: serving $GGUF as '$MODEL_ID' on 127.0.0.1:8080 (-c $CTX${SERVE_EXTRA:+ $SERVE_EXTRA})"
"$PY" "$R/scripts/spawn-session-mac.py" --log "$SLOG" --pidfile "$PIDF" -- \
  "$SERVER" --model "$MODELS/$GGUF" --alias "$MODEL_ID" \
  --host 127.0.0.1 --port 8080 -c "$CTX" --no-webui "${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}"

# 5. wait until the endpoint answers (18.4 GB card: allow up to 10 minutes).
# Readiness = HTTP /health 200. (Do NOT grep "server is listening": the
# macos-arm64 b12833 build logs "srv server_on_listening: listening on
# http://127.0.0.1:8080" — a different string than the Linux build's —
# measured 2026-12-01 on this host.)
ready=0
for _ in $(seq 1 300); do
  if curl -sf -m 3 http://127.0.0.1:8080/health >/dev/null 2>&1; then ready=1; break; fi
  sleep 2
done
[ "$ready" = 1 ] || { echo "02: server never answered /health — serve log:" >&2; tail -20 "$SLOG" >&2; exit 1; }

# serve evidence: the log persists per card (GLOSSARY "serve log")
echo "02: up. pid $(cat "$PIDF") (own session). serve log: logs/llama-server-${MODEL_ID}.log"
tail -4 "$SLOG"
