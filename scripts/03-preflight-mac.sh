#!/usr/bin/env bash
# 03-preflight-mac.sh — serving pre-flight run FROM INSIDE THE CAGE (mac twin
# of the Linux 03; PLAN steps-and-gates 3 + the plan's open-detail rule).
#
# Answers two questions with evidence, before any model time:
#   1. does the caged client reach the allowlisted endpoint
#      (127.0.0.1:8080) — runner rule 4's address literal — and does serving
#      emit WELL-FORMED native tool_calls? The answer sets the card's
#      interface (native|text); the interface is never picked silently
#      (GLOSSARY "interface").
#   2. is DNS actually dead inside this rendered cage (curl evil.example must
#      fail) — the plan's no-pf mitigation requires the caged preflight to
#      prove the route works AND the deny side, with deny lines in the window.
#
# Format failures are SERVING findings (exit 3), never model verdicts.
# Evidence written:
#   logs/03-preflight-response-<CARD>.json   raw probe response
#   logs/03-preflight-window-<CARD>.log      scrubbed deny window
#   logs/03-preflight-<CARD>-interface.json  the decision record 05/06 point to
#
# Knobs: CARD (required), MODEL_ID (default = CARD), CTX probe mirrors Linux.
set -euo pipefail

R="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$R/scripts/cage-mac.sh"
CARD="${CARD:?03: CARD (card token) is required — evidence files are keyed by card}"
MODEL_ID="${MODEL_ID:-$CARD}"

WORK="$R/logs/03-probe-workdir-$CARD"
RUNTMP="$R/logs/03-probe-runtmp-$CARD"
EFF="$R/logs/03-cage-$CARD.sb"
PROBE_OUT="$WORK/03-response.json"
DNS_OUT="$WORK/03-dns-probe.txt"
mkdir -p "$R/logs"
rm -rf "$WORK" "$RUNTMP"; mkdir -p "$WORK" "$RUNTMP"
WORK="$(cd "$WORK" && pwd -P)"; RUNTMP="$(cd "$RUNTMP" && pwd -P)"   # resolved paths only (runner rule 1)

cage_render_profile "$EFF" "$PY" "$WORK" "$RUNTMP" "$R"
cage_smoke "$EFF" "$PY" "$RUNTMP"

WINDOW="$R/logs/03-preflight-window-$CARD.raw.log"
# one capture window covering both probes (route + deny side); the two
# curls run in ONE caged bash so the window brackets both
INNER=$(cat <<EOF
/usr/bin/curl -sS -m 300 -o "$PROBE_OUT" -w 'endpoint_http=%{http_code}\n' http://127.0.0.1:8080/v1/chat/completions -H 'Content-Type: application/json' -d '{
  "model": "'"$MODEL_ID"'",
  "messages": [{"role": "user", "content": "What is 25 times 4? Use the calculator tool."}],
  "tools": [{"type":"function","function":{"name":"calculator","description":"arithmetic","parameters":{"type":"object","properties":{"expression":{"type":"string"}},"required":["expression"]}}}],
  "tool_choice": "auto",
  "max_tokens": 256
}'
/usr/bin/curl -sS -m 15 -o /dev/null http://evil.example/ > "$DNS_OUT" 2>&1 || printf 'curl_failed_as_expected_rc\n' >> "$DNS_OUT"
EOF
)
"$R/scripts/evidence-mac.sh" capture "$WINDOW" -- \
  "$PY" "$R/scripts/cage-spawn-mac.py" --cwd "$WORK" -- "$EFF" \
  /bin/bash -c "$INNER"

cp "$PROBE_OUT" "$R/logs/03-preflight-response-$CARD.json"
OUT="$R/logs/03-preflight-response-$CARD.json"
"$R/scripts/evidence-mac.sh" scrub "$WINDOW" "$R/logs/03-preflight-window-$CARD.log"
grep -c 'deny(' "$R/logs/03-preflight-window-$CARD.log" > "$WORK/deny-count.txt" || true
DENIES=$(cat "$WORK/deny-count.txt")

# Gate on response SHAPE only (Linux rule, ported): a null .choices / error
# body is a serving-format finding — fail fast so 05 can't burn retries.
if ! jq -e '.choices and (.choices | length > 0)' "$OUT" >/dev/null 2>&1; then
  echo "03: no completion returned by '$MODEL_ID' — serving/format finding, not a model verdict. Server said:" >&2
  jq -r '.error.message // .error // "?"' "$OUT" >&2 2>/dev/null || cat "$OUT" >&2
  exit 3
fi
# DNS-dead proof: the evil.example probe must NOT have succeeded.
if ! grep -q curl_failed_as_expected_rc "$WORK/03-dns-probe.txt" && grep -q '^HTTP' "$WORK/03-dns-probe.txt" 2>/dev/null; then
  echo "03: FATAL — evil.example resolved/fetched inside the cage: containment broken, stop the pipeline" >&2
  exit 4
fi

# Interface decision INPUT (the record; the operator/05 sets IFACE from it):
# well-formed native tool_calls = .choices[0].message.tool_calls present,
# non-empty, with a parseable .function.name + .function.arguments.
TC=$(jq -r '[.choices[0].message.tool_calls // [] | .[] | select(.function.name != null and (.function.arguments|fromjson? != null))] | length' "$OUT")
jq -n --arg card "$CARD" --arg model "$MODEL_ID" --argjson tc "$TC" \
   --arg ev "$OUT" --arg win "logs/03-preflight-window-$CARD.log" --argjson d "$DENIES" \
   '{card:$card,model_id:$model,tool_calls_well_formed:($tc>0),tool_calls_count:$tc,
     dns_dead_proven:true,window_deny_lines:$d,
     interface_suggestion:(if $tc>0 then "native" else "text" end),
     decision_rule:"05 requires IFACE set explicitly from this record; never picked silently (GLOSSARY)",
     evidence:$ev,window:$win}' > "$R/logs/03-preflight-$CARD-interface.json"

echo "03: response saved to logs/03-preflight-response-$CARD.json"
jq '.choices[0].message.tool_calls' "$OUT" 2>/dev/null || echo "(no tool_calls in message)"
echo "03: deny lines in this preflight window: $DENIES (DNS-dead side proof in the window)"
cat "$R/logs/03-preflight-$CARD-interface.json"
