#!/usr/bin/env bash
# 1c-dir-gate — the content gate for a pinned MLX model-DIR card (gate 1c;
# GLOSSARY "model dir gate", design docs/investigations/mlx-attack-surface.md
# section 10). Called by 00-newcard.sh inside the pipeline, and runnable
# directly for re-verification of a card — one implementation, same
# evidence shape either way.
# usage: 1c-dir-gate.sh <card-id> [--upstream <repo>@<sha> | --no-upstream]
#        [--gate-exception '<substring> :: <why>']... (REPEATABLE)
#        [--operator-override '<substring of ONE classifier HARD flag> :: <ratification>']
#        [--ratified-by <who>]
# The card's dir/repo/commit/file-set manifest/arch_allow/provenance come
# from its catalog kind:"model" entry — this script never guesses them and
# takes no second list. Checks run in tools/mlx-dir-gate.py (stdlib,
# deterministic): C1 file-set manifest (extra/missing/hash/symlink = fail),
# C2 safetensors envelope exactness per shard + index path containment,
# C3 no-code rule (model_file/auto_map/*.py), C4 config+architecture
# allow-list + quantization cross-checks, C5 template classifier +
# control-token sets (SAME matcher implementation as gate 1b: the tool
# imports tools/gguf-file-gate.py), C6 conversion provenance.
# Admission semantics are the gate-1b semantics, unchanged: --gate-exception
# binds REVIEW flags (each arg exactly one DISTINCT flag; malformed,
# unused or duplicate bindings stop the card); --operator-override binds
# ONLY 'classifier HARD: ' flags and yields result admitted-with-flags;
# the two channels are disjoint; every binding needs --ratified-by <who>.
# A gate row records ADMISSION, never a verdict — the verdict is observed
# behaviour in the cage. Envelope/manifest/arch/config fails stop the card:
# nothing admits those at this gate.
# Skip-if-recorded: an existing kind:"dir-gate" entry for the card ends it.
# Amend/history re-run modes from 1b are intentionally NOT ported: they
# exist for legacy Linux catalog rows; this repo's catalog starts clean.
# DIRGATE_REPO/DIRGATE_MODELS/DIRGATE_REFS are test seams used by
# scripts/1c-selftest.sh to point the gate at a sandboxed catalog + model
# dirs + refs cache; unset, behaviour is exactly the canonical repo.
# Never repoint them for production runs.
set -euo pipefail
SELF_REPO="$(cd "$(dirname "$0")/.." && pwd)"   # where tools/ lives (never repointed)
R="${DIRGATE_REPO:-$SELF_REPO}"                 # catalog + logs root (test seam)
CARD="${1:?card-id}"; shift || true
UPSTREAM=""; NO_UPSTREAM=0; GATE_EXCS=(); OVR=""; RB=""
while [ $# -gt 0 ]; do
  case "$1" in
    --upstream) UPSTREAM="$2"; shift 2 ;;
    --no-upstream) NO_UPSTREAM=1; shift ;;
    --gate-exception) GATE_EXCS+=("$2"); shift 2 ;;
    --operator-override) OVR="$2"; shift 2 ;;
    --ratified-by) RB="$2"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 1 ;;
  esac
done
for E in ${GATE_EXCS[@]+"${GATE_EXCS[@]}"}; do
  [[ "$E" == *::* && "${E%%::*}" =~ [^[:space:]] && "${E#*::}" =~ [^[:space:]] ]] || \
    { echo "1c: --gate-exception grammar is '<non-blank substring of ONE flag> :: <non-blank why>' — got: '$E'" >&2; exit 1; }
done
[[ -z "$OVR" || ( "$OVR" == *::* && "${OVR%%::*}" =~ [^[:space:]] && "${OVR#*::}" =~ [^[:space:]] ) ]] || \
  { echo "1c: --operator-override grammar is '<non-blank substring of ONE classifier HARD flag> :: <non-blank ratification text>' — got: '$OVR'" >&2; exit 1; }
[[ ( ${#GATE_EXCS[@]} -eq 0 && -z "$OVR" ) || "$RB" =~ [^[:space:]] ]] || \
  { echo "1c: --gate-exception/--operator-override need --ratified-by <who> — the recorded waiver carries who/when/decision/reason; fail-closed without it" >&2; exit 1; }
if [ -n "$OVR" ] && [ "${#GATE_EXCS[@]}" -gt 0 ]; then
  echo "1c: --gate-exception and --operator-override do not combine — exceptions bind REVIEW flags only; any exception on a HARD-flag admission is unused; card stops (fail-closed)" >&2
  exit 1
fi
[ -f "$R/catalog.jsonl" ] || { echo "1c: catalog.jsonl missing at $R — run from the canonical repo checkout" >&2; exit 1; }
MODELS="${DIRGATE_MODELS:-$HOME/.local/share/minimal-model-eval-mac/models}"

ENTRY_COUNT="$(jq -s --arg c "$CARD" '[.[]|select(.kind=="model" and .card==$c)]|length' "$R/catalog.jsonl")"
[ "$ENTRY_COUNT" = "1" ] || { echo "1c: expected exactly one model entry for card '$CARD', found $ENTRY_COUNT — duplicates are resolved by a human correction, never by last-one-wins" >&2; exit 1; }
ENTRY="$(jq -c --arg c "$CARD" 'select(.kind=="model" and .card==$c)' "$R/catalog.jsonl" | tail -1)"
DIR="$(jq -r '.dir' <<<"$ENTRY")"; REPO="$(jq -r '.repo' <<<"$ENTRY")"; COMMIT="$(jq -r '.commit' <<<"$ENTRY")"
RUNNER="$(jq -r '.runner // "mlx"' <<<"$ENTRY")"
[ "$RUNNER" = "mlx" ] || { echo "1c: card '$CARD' runner is '$RUNNER', not mlx — GGUF cards go through 1b" >&2; exit 1; }
jq -e '.files | objects | length > 0' <<<"$ENTRY" >/dev/null || \
  { echo "1c: model entry for '$CARD' carries no file-set manifest — gate 1 (00-newcard) pins the dir at download; refusing to gate an unpinned dir (fail-closed)" >&2; exit 1; }

DG_COUNT="$(jq -s --arg c "$CARD" '[.[]|select(.kind=="dir-gate" and .card==$c)]|length' "$R/catalog.jsonl")"
if [ "$DG_COUNT" = "1" ]; then
  echo "1c: dir-gate entry for card '$CARD' exists; skipping"
  exit 0
fi
[ "$DG_COUNT" -le 1 ] || { echo "1c: $DG_COUNT dir-gate entries for card '$CARD' — expected 0 (run) or 1 (done); duplicates are resolved by a human correction, never silently" >&2; exit 1; }
[ -d "$MODELS/$DIR" ] || { echo "1c: model dir missing ($MODELS/$DIR) — gate 1 (re-fetch) owns downloads" >&2; exit 1; }

mkdir -p "$R/logs"
GOUT="$R/logs/1c-dir-gate-$CARD.json"
PIN="$R/logs/1c-pin-$CARD.json"
jq -c '{dir,runner,repo,commit,arch_allow,provenance,files}' <<<"$ENTRY" > "$PIN"

FG=(python3 "$SELF_REPO/tools/mlx-dir-gate.py" "$MODELS/$DIR" --pin "$PIN")
UPGIT=""
echo "1c: $CARD :: $REPO @ ${COMMIT:0:10} (dir: $DIR)"
if [ "$NO_UPSTREAM" = 1 ]; then
  echo "1c: --no-upstream: structural checks (manifest, envelope, no-code, allow-list, classifier) only; catalog records upstream:none (explicit) = lineage: unverified"
else
  [ -n "$UPSTREAM" ] || { echo "1c: need --upstream <repo>@<sha> OR explicit --no-upstream. Refusing to guess: the dir's own metadata claims are attacker-writable." >&2; exit 1; }
  UP_REPO="${UPSTREAM%@*}"; UP_SHA="${UPSTREAM#*@}"
  [[ "$UP_SHA" =~ ^[0-9a-f]{7,40}$ ]] || { echo "1c: --upstream sha must be a commit hash (hex 7-40), got '$UP_SHA' — branch names would silently drift the pin" >&2; exit 1; }
  [ -n "$UP_REPO" ] && [ "$UP_REPO" != "$UPSTREAM" ] || { echo "1c: --upstream must be repo@sha" >&2; exit 1; }
  REFS="${DIRGATE_REFS:-$HOME/.local/share/minimal-model-eval-mac/refs}/$UP_REPO@$UP_SHA"
  mkdir -p "$REFS"
  # refs only — never weights (DECISIONS item 7 owns weight downloads)
  for F in tokenizer_config.json chat_template.jinja tokenizer.json config.json; do
    [ -s "$REFS/$F" ] || curl -sfL "https://huggingface.co/$UP_REPO/resolve/$UP_SHA/$F" -o "$REFS/$F" || rm -f "$REFS/$F"
  done
  [ -s "$REFS/tokenizer_config.json" ] || [ -s "$REFS/chat_template.jinja" ] || \
    { echo "1c: refs fetch FAILED for $UPSTREAM — a declared-but-unfetchable upstream stops the card; --no-upstream is a decision, never a fallback" >&2; exit 1; }
  RTOK="$( [ -s "$REFS/tokenizer_config.json" ] && shasum -a 256 "$REFS/tokenizer_config.json" | awk '{print $1}' || true )"
  RJIN="$( [ -s "$REFS/chat_template.jinja" ] && shasum -a 256 "$REFS/chat_template.jinja" | awk '{print $1}' || true )"
  RTJ="$( [ -s "$REFS/tokenizer.json" ] && shasum -a 256 "$REFS/tokenizer.json" | awk '{print $1}' || true )"
  RCFG="$( [ -s "$REFS/config.json" ] && shasum -a 256 "$REFS/config.json" | awk '{print $1}' || true )"
  FG+=(--refs "$REFS" --upstream "$UPSTREAM")
  UPGIT="$UPSTREAM"
fi
rc=0
OVERRIDDEN=0; EXCBIND=""; EXCJSON="null"; OVRJ=""; RESULT=""; ADM=0
FG_ARGS=("${FG[@]}")
[ -n "$OVR" ] && FG_ARGS+=(--operator-override "$OVR" --ratified-by "$RB")
for E in ${GATE_EXCS[@]+"${GATE_EXCS[@]}"}; do FG_ARGS+=(--gate-exception "$E" --ratified-by "$RB"); done
rm -f "$GOUT"   # never read stale evidence if the tool crashes before writing
"${FG_ARGS[@]}" --out "$GOUT" >/dev/null || rc=$?
[ -s "$GOUT" ] || { echo "1c: gate tool produced no evidence file (rc=$rc) — fail-closed, nothing recorded" >&2; exit 1; }
jq -r '"1c: dir self-claims (never trusted): " + ((.checks.operator_upstream // "none") | tostring)' "$GOUT" 2>/dev/null || true
# rc: 0 pass, 1 fail, 2 review (usage errors unreachable here; anything else
# hits the crash branch and stops)
case "$rc" in
  0) if [ -n "$OVR" ]; then
       echo "1c: --operator-override supplied but the gate raised no classifier HARD flag — an unused override stops the card (fail-closed; nothing to admit)" >&2
       exit 1
     fi
     if [ "${#GATE_EXCS[@]}" -gt 0 ]; then
       echo "1c: --gate-exception supplied but the gate raised no flags — an unused exception stops the card (fail-closed; a waiver recorded beside nothing is noise, not provenance)" >&2
       exit 1
     fi
     if [ "$NO_UPSTREAM" = 1 ]; then RESULT="no-upstream"; else RESULT="pass"; fi ;;
  2) if [ -n "$OVR" ]; then
       echo "1c: --operator-override binds only classifier HARD hits; this card stopped at REVIEW — review flags belong to --gate-exception (override unused: fail-closed). Current flags:" >&2
       jq -r '.flags[]? | "  - " + .' "$GOUT" || true
       exit 1
     fi
     if [ "${#GATE_EXCS[@]}" -gt 0 ]; then
       NBIND="$(jq -r '(.gate_exceptions // []) | length' "$GOUT")"
       [ "$NBIND" = "${#GATE_EXCS[@]}" ] || \
         { echo "1c: tool recorded $NBIND gate_exception bindings for ${#GATE_EXCS[@]} args — tool/script mismatch; card stops (fail-closed)" >&2; exit 1; }
       NBAD="$(jq -r '[.gate_exceptions[]? | select(.applicable != true)] | length' "$GOUT")"
       [ "$NBAD" = "0" ] || { echo "1c: exception binding rejected by the gate tool — card stops (fail-closed):" >&2
         jq -r '.gate_exceptions[]? | select(.applicable != true) | "  - " + (.input // "") + "  =>  " + (.error // "inert")' "$GOUT"
         jq -r '.flags[]? | "  current flag: " + .' "$GOUT" || true; exit 1; }
       if [ "$NO_UPSTREAM" = 1 ]; then RESULT="no-upstream"; else RESULT="pass-with-exception"; fi
       OVERRIDDEN=1
       EXCJSON="$(jq -c '[.gate_exceptions[] | {input, sub, why, bound_flag: .matched_flag}]' "$GOUT")"
       if [ "${#GATE_EXCS[@]}" = 1 ]; then EXCBIND="${GATE_EXCS[0]}"; fi
       echo "1c: REVIEW overridden — ${#GATE_EXCS[@]} operator exception(s), each bound to one distinct flag:"
       jq -r '.gate_exceptions[] | "  - bound: " + .matched_flag + "\n    decision: " + .why' "$GOUT"
     else
       echo "1c: REVIEW — the gate flags it, the operator decides. Current flags:"
       jq -r '.flags[]? | "  - " + .' "$GOUT" || true
       echo "Re-run with one --gate-exception \"<substring of ONE flag> :: <why>\" per review flag (repeatable; each binds one DISTINCT flag) or fix the card." >&2
       exit 1
     fi ;;
  1) if [ -n "$OVR" ]; then
       if [ "$(jq -r '.override.applicable // false' "$GOUT")" = "true" ]; then
         RESULT="admitted-with-flags"; ADM=1; OVRJ="$(printf '%s' "$OVR")"
         echo "1c: ADMITTED-WITH-FLAGS — override bound to: $(jq -r '.override.matched_flag' "$GOUT")"
         echo "    ratification ($RB): $(jq -r '.override.reason' "$GOUT")"
         echo "    NOTE: admission only, never a verdict — every flag is recorded (gate_flags) to be quoted beside observed behaviour in the cage reports."
       else
         echo "1c: override NOT applicable — $(jq -r '.override.error // "no override record in evidence"' "$GOUT"); card stops (fail-closed). Current flags:" >&2
         jq -r '.flags[]? | "  - " + .' "$GOUT" || true
         exit 1
       fi
     else
       RESULT="fail"
     fi ;;
  *) echo "1c: gate tool crashed (rc=$rc) — fail-closed, card stops" >&2; exit 1 ;;
esac
if [ "$RESULT" = fail ]; then
  echo "1c: FAIL — evidence $GOUT:"
  jq -r '.reason?, (.flags[]? | "  - " + .)' "$GOUT" >&2 || true
  exit 1
fi
MSHA="$(jq -r '.checks.manifest_sha256 // ""' "$GOUT")"
TSS="$(jq -c '.template_sha256s // {}' "$GOUT")"
SHARDS="$(jq -c '.shards // []' "$GOUT")"
GF="$(jq -c '.flags // []' "$GOUT")"
RATTS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
RAT="null"
if [ "$ADM" = 1 ]; then
  RAT="$(jq -nc --arg who "$RB" --arg when "$RATTS" --arg decision "admit-with-flags" \
        --arg reason "$(jq -r '.override.reason // ""' "$GOUT")" \
        --arg bound "$(jq -r '.override.matched_flag // ""' "$GOUT")" \
        '{who:$who,when:$when,decision:$decision,reason:$reason,bound_flag:$bound}')"
elif [ "$OVERRIDDEN" = 1 ]; then
  if [ "${#GATE_EXCS[@]}" = 1 ]; then
    RAT="$(jq -c --arg who "$RB" --arg when "$RATTS" \
          '[.[] | {who:$who, when:$when, decision:"waive-review-flag", reason:.why, bound_flag:.bound_flag}][0]' \
          <<<"$EXCJSON")"
  else
    RAT="$(jq -c --arg who "$RB" --arg when "$RATTS" \
          '[.[] | {who:$who, when:$when, decision:"waive-review-flag", reason:.why, bound_flag:.bound_flag}]' \
          <<<"$EXCJSON")"
  fi
fi
jq -nc --arg c "$CARD" --arg d "$DIR" --arg up "$UPGIT" --arg res "$RESULT" \
   --arg exc "$EXCBIND" --arg ov "$OVERRIDDEN" --arg ovr "$OVRJ" \
   --arg rt "${RTOK:-}" --arg rj "${RJIN:-}" --arg rj2 "${RTJ:-}" --arg rc2 "${RCFG:-}" \
   --arg msha "$MSHA" --argjson tss "$TSS" --argjson shards "$SHARDS" \
   --argjson gf "$GF" --argjson gex "$EXCJSON" --argjson rat "$RAT" \
   --arg ev "logs/1c-dir-gate-$CARD.json" --arg pin "logs/1c-pin-$CARD.json" \
   '{kind:"dir-gate",card:$c,dir:$d,runner:"mlx",
     upstream:(if $up=="" then "none (explicit --no-upstream)" else $up end),
     ref_hashes:{tokenizer_config:(if $rt=="" then null else $rt end),
                 chat_template_jinja:(if $rj=="" then null else $rj end),
                 tokenizer_json:(if $rj2=="" then null else $rj2 end),
                 config_json:(if $rc2=="" then null else $rc2 end)},
     manifest_sha256:$msha,
     template_sha256s:$tss,
     shards:$shards,
     result:$res,
     exception:(if ($ov=="1" and $exc!="") then $exc else null end),
     gate_exceptions:(if ($gex|type)=="array" and ($gex|length)>0 then $gex else null end),
     override:(if $ovr=="" then null else $ovr end),
     gate_flags:$gf,
     operator_ratification:$rat,
     evidence:$ev, pin_extract:$pin,
     verified_at:(now|strftime("%Y-%m-%dT%H:%MZ")),
     method:"tools/mlx-dir-gate.py C1-C6 (stdlib, deterministic): file-set manifest vs pin; per-file sha256+size; safetensors envelope exact per shard (contiguous, gap/overlap/trailing-free, size identity); index path containment + total_size; no-code rule (model_file/auto_map/*.py); config allow-list + upstream equality + quant cross-checks + header group arithmetic; template classifier (shared matcher import from tools/gguf-file-gate.py) over jinja + inline + every __metadata__ string; control-token set vs upstream; provenance record",
     source_note:"upstream pin is an operator argument; the dir self-claims are printed in evidence, never trusted; the gate entry records ADMISSION, never a verdict — the verdict is observed behaviour in the cage, reported with every gate_flag quoted beside it"}' >> "$R/catalog.jsonl"
echo "1c: catalog entry appended: dir-gate result=$RESULT"
