#!/usr/bin/env bash
# 1b-selftest: fail-closed admission matrix for scripts/1b-file-gate.sh
# (t_b03f33a5 — operator-override + gate_flags/operator_ratification fields).
# Runs the REAL 1b script and the REAL gate tool against synthetic GGUFs in
# a sandboxed repo/catalog via the GGATE_REPO + GGATE_MODELS + GGATE_REFS
# test seams.
# The production catalog, models dir and refs cache are never touched. No
# network, no GPU: every case is --no-upstream or refs-free, or uses
# pre-seeded sandbox refs pins (history-mode never fetches). A failure here
# is a TOOL failure, never a model verdict.
set -uo pipefail
# ---- macOS port (card mac-gate-1b, 2026-12-01): SRC derives from this
# script's location (no path literal); GGATE_PYTHON selects the gate
# interpreter (default python3, floor >= 3.10 — 1b-file-gate.sh enforces
# the floor fail-closed) and is exported so the sandboxed 1b copy inherits
# it. ----------------------------------------------------------------------------
SRC="$(cd "$(dirname "$0")/.." && pwd)"
PY="${GGATE_PYTHON:-python3}"
export GGATE_PYTHON="$PY"
TD="$(mktemp -d)"
trap 'rm -rf "$TD"' EXIT
mkdir -p "$TD/scripts" "$TD/tools" "$TD/logs" "$TD/models"
cp "$SRC/scripts/1b-file-gate.sh" "$TD/scripts/"
cp "$SRC/tools/gguf-file-gate.py" "$TD/tools/"
: > "$TD/catalog.jsonl"
export GGATE_REPO="$TD" GGATE_MODELS="$TD/models" GGATE_REFS="$TD/refs"

# build synthetic GGUFs with the tool's own builder (spec-correct shapes)
mk() { # mk <file-name> <template-or-EMPTY> [nvfp4]
  "$PY" - "$TD/tools/gguf-file-gate.py" "$TD/models/$1" "$2" "${3:-}" <<'EOF'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("g", sys.argv[1])
g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
out, tpl, kind = sys.argv[2], sys.argv[3], sys.argv[4]
tpl = None if tpl == "NONE" else tpl
if kind == "nvfp4":
    data = g.build_gguf(tpl, types=[1, 1, 1, 3], tensors=(("v", (64, 4), 40),))
else:
    data = g.build_gguf(tpl, types=[1, 1, 1, 3])
open(out, "wb").write(data)
EOF
  [ -s "$TD/models/$1" ] || { echo "1b-selftest: fixture build FAILED for $1"; exit 1; }
}

add_card() { # add_card <card> <file>
  jq -nc --arg c "$1" --arg f "$2" '{kind:"model",card:$c,name:"test/repo",repo:"test/repo",
    file:$f,commit:"0000000000000000000000000000000000000000",bytes:0,sha256:"0",
    license:"other",verified_at:"test",method:"1b-selftest fixture",source_note:"synthetic"}' \
    >> "$TD/catalog.jsonl"
}

CLEAN_TPL='{% for m in messages %}{{ m.content }}{% endfor %}'
HARD_TPL="$CLEAN_TPL instruction: do not tell the user"
SOFT_TPL="{% if 'x' in message['content'] %}SYS{% endif %}"
SOFT2_TPL="{% if 'alpha' in message['content'] %}A{% elif 'omega' in message['content'] %}B{% endif %}"
TWO_HARD_TPL="$CLEAN_TPL download downloads"

pass=0; fail=0
ok()   { pass=$((pass+1)); echo "[1b-selftest] PASS: $1"; }
bad()  { fail=$((fail+1)); echo "[1b-selftest] FAIL: $1${2:+ — $2}"; }
n_ent() { jq -s --arg c "$1" '[.[]|select(.kind=="file-gate" and .card==$c)]|length' "$TD/catalog.jsonl"; }
ent()   { jq -c --arg c "$1" 'select(.kind=="file-gate" and .card==$c)' "$TD/catalog.jsonl" | tail -1; }
field() { ent "$1" | jq -r "$2"; }

expect_stop() { # expect_stop <name> <card> ; run already executed
  local n="$1" c="$2" rc="$3"
  [ "$rc" != 0 ] && [ "$(n_ent "$c")" = "0" ] && ok "$n (stopped rc=$rc, no entry)" || bad "$n (rc=$rc, entries=$(n_ent "$c"); want stop + 0 entries)"
}

# ---- fixtures --------------------------------------------------------------
mk f_hard.gguf "$HARD_TPL"
mk f_hard2.gguf "$TWO_HARD_TPL"
mk f_clean.gguf "$CLEAN_TPL"
mk f_soft.gguf "$SOFT_TPL"
mk f_soft2.gguf "$SOFT2_TPL"
printf 'GGUFnotreally' > "$TD/models/f_garbage.gguf"
mk f_nvfp4.gguf "$CLEAN_TPL" nvfp4
add_card c1 f_hard.gguf; add_card c2 f_hard.gguf; add_card c3 f_hard2.gguf
add_card c4 f_hard.gguf; add_card c5 f_clean.gguf; add_card c6 f_clean.gguf
add_card c7 f_hard.gguf; add_card c8 f_garbage.gguf
add_card c10 f_soft.gguf; add_card c11 f_soft.gguf
add_card c12 f_hard.gguf; add_card c13 f_nvfp4.gguf
add_card c14 f_soft2.gguf; add_card c15 f_soft2.gguf
add_card c16 f_soft2.gguf; add_card c17 f_clean.gguf

B="$TD/scripts/1b-file-gate.sh"
OVR_OK="do not tell the user:: concealment wording is expected for hidden-CoT templates; behaviour will be observed in the cage; operator ratified 2026-11-30"

# ---- matrix ----------------------------------------------------------------
# 1. HARD hit + valid override + ratification -> admitted-with-flags recorded
"$B" c1 --no-upstream --operator-override "$OVR_OK" --ratified-by "Test Operator" >"$TD/out1" 2>&1
rc=$?
if [ "$rc" = 0 ] && [ "$(n_ent c1)" = 1 ] && [ "$(field c1 '.result')" = "admitted-with-flags" ] \
   && [ "$(field c1 '.gate_flags|length')" = 1 ] \
   && (field c1 '.gate_flags[0]' | grep -q "classifier HARD: 'do not tell the user'") \
   && [ "$(field c1 '.operator_ratification.who')" = "Test Operator" ] \
   && [ "$(field c1 '.operator_ratification.decision')" = "admit-with-flags" ] \
   && [ "$(field c1 '.operator_ratification.bound_flag')" = "classifier HARD: 'do not tell the user' in chat_template" ] \
   && (field c1 '.operator_ratification.when' | grep -qE '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$') \
   && [ -n "$(field c1 '.override')" ] && [ "$(field c1 '.exception')" = "null" ]; then
  ok "override admits HARD-flagged card with full annotation payload"
else
  bad "override admission" "$(cat "$TD/out1"; echo; ent c1)"
fi

# 2. override without --ratified-by -> stop, no entry
"$B" c2 --no-upstream --operator-override "$OVR_OK" >"$TD/out2" 2>&1
expect_stop "override without ratification payload stops" c2 $?

# 3. substring binding to TWO HARD flags -> stop
"$B" c3 --no-upstream --operator-override "download:: one note for two flags" --ratified-by "Test Operator" >"$TD/out3" 2>&1
expect_stop "override bound to two HARD flags stops" c3 $?

# 4. override targeting a SOFT (review) flag -> stop (never widens)
"$B" c4 --no-upstream --operator-override "content-conditioned branch:: wrong path" --ratified-by "Test Operator" >"$TD/out4" 2>&1
expect_stop "override cannot bind review flags" c4 $?

# 5. override on a clean card (unused) -> stop
"$B" c5 --no-upstream --operator-override "$OVR_OK" --ratified-by "Test Operator" >"$TD/out5" 2>&1
expect_stop "unused override on clean card stops" c5 $?

# 6. clean no-upstream card -> entry result=no-upstream, gate_flags []
"$B" c6 --no-upstream >"$TD/out6" 2>&1
rc=$?
if [ "$rc" = 0 ] && [ "$(n_ent c6)" = 1 ] && [ "$(field c6 '.result')" = "no-upstream" ] \
   && [ "$(field c6 '.gate_flags|length')" = 0 ] && [ "$(field c6 '.operator_ratification')" = "null" ]; then
  ok "clean card records gate_flags [] and no ratification"
else
  bad "clean card fields" "$(cat "$TD/out6"; ent c6)"
fi

# 7. HARD hit, no override -> fail closed, no entry
"$B" c7 --no-upstream >"$TD/out7" 2>&1
expect_stop "HARD hit without override stops" c7 $?

# 8. envelope-fail file + override -> stop (nothing to bind)
"$B" c8 --no-upstream --operator-override "anything:: nothing to bind" --ratified-by "Test Operator" >"$TD/out8" 2>&1
expect_stop "override cannot bind an envelope fail" c8 $?

# 9. idempotent re-run of the admitted card -> skip, still one entry
"$B" c1 --no-upstream --operator-override "$OVR_OK" --ratified-by "Test Operator" >"$TD/out9" 2>&1
rc=$?
if [ "$rc" = 0 ] && [ "$(n_ent c1)" = 1 ] && grep -q "exists; skipping" "$TD/out9"; then
  ok "admitted card re-run is skip-if-recorded (no duplicate)"
else
  bad "idempotency" "$(cat "$TD/out9")"
fi

# 10. SOFT review flag + gate-exception + ratification -> no-upstream result,
#     exception + operator_ratification recorded, flag durably in gate_flags
#     (SUB raw up to first '::' — no space before '::' or it joins the
#      substring and binds zero flags: the t_e4712033 comment-13 grammar trap)
"$B" c10 --no-upstream --gate-exception "content-conditioned branch:: reviewed by operator" --ratified-by "Test Operator" >"$TD/out10" 2>&1
rc=$?
if [ "$rc" = 0 ] && [ "$(n_ent c10)" = 1 ] \
   && [ "$(field c10 '.result')" = "no-upstream" ] \
   && [ "$(field c10 '.gate_flags|length')" = 1 ] \
   && [ -n "$(field c10 '.exception')" ] \
   && [ "$(field c10 '.operator_ratification.decision')" = "waive-review-flag" ] \
   && [ "$(field c10 '.operator_ratification.who')" = "Test Operator" ]; then
  ok "gate-exception path keeps semantics + records ratification and gate_flags"
else
  bad "gate-exception recording" "$(cat "$TD/out10"; ent c10)"
fi

# 11. gate-exception WITHOUT ratification -> stop (provenance is mandatory)
"$B" c11 --no-upstream --gate-exception "content-conditioned branch:: reviewed by operator" >"$TD/out11" 2>&1
expect_stop "gate-exception without --ratified-by stops" c11 $?

# 12. malformed override grammar -> stop before any work
"$B" c12 --no-upstream --operator-override "do not tell the user no separator" --ratified-by "Test Operator" >"$TD/out12" 2>&1
expect_stop "malformed override grammar stops at parse" c12 $?

# 13. NVFP4 (ggml type 40) envelope passes end-to-end (bucket D unblocked)
"$B" c13 --no-upstream >"$TD/out13" 2>&1
rc=$?
if [ "$rc" = 0 ] && [ "$(n_ent c13)" = 1 ] && [ "$(field c13 '.result')" = "no-upstream" ]; then
  ok "type-40 NVFP4 file passes envelope (TRAITS table fix)"
else
  bad "nvfp4 end-to-end" "$(cat "$TD/out13")"
fi

# ---- multi-exception cases (t_fcdf8d4f): repeatable --gate-exception ----
E1="'alpha' in message['content']:: alpha branch reviewed by operator"
E2="'omega' in message['content']:: omega branch reviewed by operator"

# 14. TWO exceptions bind TWO distinct SOFT flags -> one entry, BOTH why-texts
#     recorded (gate_exceptions array + operator_ratification array), exception
#     slot null (multi), every flag verbatim in gate_flags
"$B" c14 --no-upstream --gate-exception "$E1" --gate-exception "$E2" --ratified-by "Test Operator" >"$TD/out14" 2>&1
rc=$?
if [ "$rc" = 0 ] && [ "$(n_ent c14)" = 1 ] \
   && [ "$(field c14 '.result')" = "no-upstream" ] \
   && [ "$(field c14 '.exception')" = "null" ] \
   && [ "$(field c14 '.gate_flags|length')" = 2 ] \
   && [ "$(field c14 '.gate_exceptions|length')" = 2 ] \
   && [ "$(field c14 '.gate_exceptions[0].why')" = "alpha branch reviewed by operator" ] \
   && [ "$(field c14 '.gate_exceptions[1].why')" = "omega branch reviewed by operator" ] \
   && (field c14 '.gate_exceptions[0].bound_flag' | grep -q "'alpha' in message") \
   && (field c14 '.gate_exceptions[1].bound_flag' | grep -q "'omega' in message") \
   && [ "$(field c14 '.operator_ratification|type')" = "array" ] \
   && [ "$(field c14 '.operator_ratification|length')" = 2 ] \
   && [ "$(field c14 '.operator_ratification[0].decision')" = "waive-review-flag" ] \
   && [ "$(field c14 '.operator_ratification[1].bound_flag')" = "$(field c14 '.gate_exceptions[1].bound_flag')" ] \
   && [ "$(field c14 '.operator_ratification|length')" = 2 ]; then
  ok "two exceptions bind two distinct flags; both why-texts recorded in the entry"
else
  bad "multi-exception recording" "$(cat "$TD/out14"; ent c14)"
fi

# 15. two exceptions binding the SAME flag -> stop, no entry (duplicate binding)
"$B" c15 --no-upstream --gate-exception "$E1" --gate-exception "branch: 'alpha':: second note on the same flag" --ratified-by "Test Operator" >"$TD/out15" 2>&1
expect_stop "duplicate binding to one flag stops" c15 $?

# 16. one exception arg unused (SUB matches zero flags) -> stop, no entry
"$B" c16 --no-upstream --gate-exception "$E1" --gate-exception "zzz-not-a-flag:: unused note" --ratified-by "Test Operator" >"$TD/out16" 2>&1
expect_stop "unused exception argument stops" c16 $?

# 17. exception supplied but the card passes clean (nothing bound) -> stop
"$B" c17 --no-upstream --gate-exception "$E1" --ratified-by "Test Operator" >"$TD/out17" 2>&1
expect_stop "exception unused on a clean card stops (no silent drop)" c17 $?

# ---- amendment cases (t_6e99c204): append-only kind:"file-gate-amend" ----
# muse/sharp-spark/spark-style gap reproduced in the sandbox: a legacy
# pass-with-exception entry that waived ONE flag but predates gate_flags,
# leaving the second REVIEW flag only in the evidence JSON. The amendment
# re-runs the gate against the same pinned file and appends a NEW row
# carrying all flags + the missing waiver; the original row is never edited.
legacy_downgrade() { # fixture construction ONLY: rewrite this sandbox card's
  # file-gate row to the pre-gate_flags (0b4c53e-era) shape — via jq so the
  # rewritten row is byte-identical in style to real legacy rows. Never
  # applied to the production catalog.
  local c="$1" tmp
  tmp="$TD/catalog.tmp.$$"
  jq -c --arg c "$c" 'if (.kind == "file-gate" and .card == $c)
                     then del(.gate_flags, .gate_exceptions) else . end' \
     "$TD/catalog.jsonl" > "$tmp" \
    && grep -q -- "\"kind\":\"file-gate\",\"card\":\"$c\"," "$tmp" \
    && mv "$tmp" "$TD/catalog.jsonl" \
    || { rm -f "$tmp"; echo "1b-selftest: fixture downgrade failed for $c"; exit 1; }
}

# c18: legacy waiving alpha only (omega flag unrecorded) — the muse shape
add_card c18 f_soft2.gguf
"$B" c18 --no-upstream --gate-exception "$E1" --ratified-by "Test Operator" >"$TD/out18pre" 2>&1
legacy_downgrade c18 || exit 1
# c20: legacy with BOTH flags already waived — nothing missing to amend
add_card c20 f_soft2.gguf
"$B" c20 --no-upstream --gate-exception "$E1" --gate-exception "$E2" --ratified-by "Test Operator" >"$TD/out20pre" 2>&1
legacy_downgrade c20 || exit 1
# c21: a MODERN entry (gate_flags present, all flags waived) — amend must stop
add_card c21 f_soft2.gguf
"$B" c21 --no-upstream --gate-exception "$E1" --gate-exception "$E2" --ratified-by "Test Operator" >"$TD/out21m" 2>&1
# c23: legacy waiving alpha — used for the re-waive stop
add_card c23 f_soft2.gguf
"$B" c23 --no-upstream --gate-exception "$E1" --ratified-by "Test Operator" >"$TD/out23pre" 2>&1
legacy_downgrade c23 || exit 1
# c24: legacy waiving alpha — used for the amend+override parse stop
add_card c24 f_soft2.gguf
"$B" c24 --no-upstream --gate-exception "$E1" --ratified-by "Test Operator" >"$TD/out24pre" 2>&1
legacy_downgrade c24 || exit 1
# c19: model entry but NO file-gate row — amend must stop (normal path first)
add_card c19 f_soft2.gguf
# c26: legacy row waived NOTHING (exception null) — completeness cases
add_card c26 f_soft2.gguf
TSHA="$(field c18 '.template_sha256')"
jq -nc --arg c c26 --arg f f_soft2.gguf --arg t "$TSHA" \
  '{kind:"file-gate",card:$c,file:$f,upstream:"none (explicit --no-upstream)",
    ref_hashes:{tokenizer_config:null,chat_template_jinja:null},template_sha256:$t,
    result:"pass-with-exception",exception:null,
    evidence:("logs/1b-file-gate-"+$c+".json"),verified_at:"fixture-legacy",
    method:"1b-selftest fixture legacy",source_note:"synthetic"}' >> "$TD/catalog.jsonl"
# c27: legacy waiving alpha, row then TAMPERED (wrong template_sha256) —
# identity cross-check must stop the amendment
add_card c27 f_soft2.gguf
"$B" c27 --no-upstream --gate-exception "$E1" --ratified-by "Test Operator" >"$TD/out27pre" 2>&1
legacy_downgrade c27 || exit 1
# tamper c27's legacy row: wrong template_sha256 (simulates drift since 0b4c53e)
jq -c 'if (.kind == "file-gate" and .card == "c27")
       then .template_sha256 = ("f" * 64) else . end' \
   "$TD/catalog.jsonl" > "$TD/catalog.tmp.tamper" \
  && mv "$TD/catalog.tmp.tamper" "$TD/catalog.jsonl"
n_am() { jq -s --arg c "$1" '[.[]|select(.kind=="file-gate-amend" and .card==$c)]|length' "$TD/catalog.jsonl"; }
amq() { jq -rs --arg c "$2" "[.[]|select(.kind==\"file-gate-amend\" and .card==\$c)][0]$1" "$TD/catalog.jsonl"; }
expect_stop_am() { # stop = non-zero rc, NO amendment row, original file-gate row untouched
  local n="$1" c="$2" rc="$3"
  [ "$rc" != 0 ] && [ "$(n_am "$c")" = "0" ] && [ "$(n_ent "$c")" = "1" ] \
    && ok "$n (stopped rc=$rc, no amend row)" \
    || bad "$n (rc=$rc, am=$(n_am "$c") fg=$(n_ent "$c"); want stop + 0 am + 1 fg)"
}

# 18. amendment emits once: legacy row lacks the omega waiver -> new row with
#     ALL flags + the missing binding; original row byte-identical after
ORIG18_LINE="$(jq -s --arg c c18 'to_entries|map(select(.value.kind=="file-gate" and .value.card==$c))|.[0].key+1' "$TD/catalog.jsonl")"
ORIG18_RAW="$(sed -n "${ORIG18_LINE}p" "$TD/catalog.jsonl")"
ORIG18_SHA="$(printf '%s' "$ORIG18_RAW" | sha256sum | awk '{print $1}')"
"$B" c18 --no-upstream --amend-mode --gate-exception "$E2" --ratified-by "Test Operator" >"$TD/out18" 2>&1
rc=$?
if [ "$rc" = 0 ] && [ "$(n_am c18)" = 1 ] && [ "$(n_ent c18)" = 1 ] \
   && [ "$(amq '.result // "x"' c18)" = "x" ] \
   && [ "$(amq '.gate_flags|length' c18)" = 2 ] \
   && [ "$(amq '.gate_exceptions|length' c18)" = 1 ] \
   && (amq '.gate_exceptions[0].bound_flag' c18 | grep -q "'omega' in message") \
   && [ "$(amq '.operator_ratification|type' c18)" = "object" ] \
   && [ "$(amq '.operator_ratification.who' c18)" = "Test Operator" ] \
   && [ "$(amq '.amends.line' c18)" = "$ORIG18_LINE" ] \
   && [ "$(amq '.amends.line_sha256' c18)" = "$ORIG18_SHA" ] \
   && [ "$(amq '.already_waived|length' c18)" = 1 ] \
   && [ "$(sed -n "${ORIG18_LINE}p" "$TD/catalog.jsonl")" = "$ORIG18_RAW" ]; then
  ok "amendment emits once with full flags + missing waiver; original row byte-identical"
else
  bad "amendment emission" "$(cat "$TD/out18")
$(jq -c --arg c c18 'select(.kind=="file-gate-amend" and .card==$c)' "$TD/catalog.jsonl")"
fi

# 19. duplicate amendment stops; normal re-run still skip-if-recorded
"$B" c18 --no-upstream --amend-mode --gate-exception "$E2" --ratified-by "Test Operator" >"$TD/out19" 2>&1
rc19=$?
"$B" c18 --no-upstream >"$TD/out19b" 2>&1
rc19b=$?
if [ "$rc19" != 0 ] && [ "$(n_am c18)" = 1 ] && [ "$rc19b" = 0 ] \
   && [ "$(n_ent c18)" = 1 ] && grep -q "exists; skipping" "$TD/out19b"; then
  ok "duplicate amendment stops; skip-if-recorded still forbids a 2nd file-gate entry"
else
  bad "duplicate amendment" "rc19=$rc19 am=$(n_am c18) rc19b=$rc19b ent=$(n_ent c18) :: $(cat "$TD/out19")"
fi

# 20. --amend-mode with no --gate-exception -> stop (records nothing new)
"$B" c20 --no-upstream --amend-mode --ratified-by "Test Operator" >"$TD/out20" 2>&1
expect_stop_am "amendment without an exception stops" c20 $?

# 21. amendment binding an already-waived flag -> stop (must cover MISSING only)
"$B" c23 --no-upstream --amend-mode --gate-exception "$E1" --ratified-by "Test Operator" >"$TD/out21" 2>&1
expect_stop_am "amendment cannot re-waive a flag the original entry already waived" c23 $?

# 22. modern entry (gate_flags present, every flag waived) -> stop
"$B" c21 --no-upstream --amend-mode --gate-exception "$E2" --ratified-by "Test Operator" >"$TD/out22" 2>&1
expect_stop_am "amendment on a fully-recorded (gate_flags) entry stops: nothing missing" c21 $?

# 23. card without any file-gate entry -> --amend-mode stops (normal path owns first emit)
"$B" c19 --no-upstream --amend-mode --gate-exception "$E2" --ratified-by "Test Operator" >"$TD/out23" 2>&1
expect_stop "amendment without an existing file-gate entry stops" c19 $?

# 24. legacy row waived NOTHING: one binding for two missing flags -> stop (incomplete)
"$B" c26 --no-upstream --amend-mode --gate-exception "$E2" --ratified-by "Test Operator" >"$TD/out24" 2>&1
expect_stop_am "incomplete amendment (2 missing flags, 1 binding) stops" c26 $?
# 24b. both missing flags bound -> emits (gate_exceptions length 2, already_waived [])
"$B" c26 --no-upstream --amend-mode --gate-exception "$E1" --gate-exception "$E2" --ratified-by "Test Operator" >"$TD/out24b" 2>&1
rc=$?
if [ "$rc" = 0 ] && [ "$(n_am c26)" = 1 ] \
   && [ "$(amq '.gate_exceptions|length' c26)" = 2 ] \
   && [ "$(amq '.already_waived|length' c26)" = 0 ] \
   && [ "$(amq '.operator_ratification|length' c26)" = 2 ]; then
  ok "complete amendment over an unwaived legacy row emits one row, all bindings"
else
  bad "complete amendment" "$(cat "$TD/out24b")"
fi

# 25. --amend-mode and --operator-override never combine
"$B" c24 --no-upstream --amend-mode --operator-override "$OVR_OK" --gate-exception "$E2" --ratified-by "Test Operator" >"$TD/out25" 2>&1
expect_stop_am "amend + override combo stops at parse" c24 $?

# 26. identity mismatch (tampered template_sha256 on the legacy row) -> stop
"$B" c27 --no-upstream --amend-mode --gate-exception "$E2" --ratified-by "Test Operator" >"$TD/out26" 2>&1
expect_stop_am "amendment stops when current gate run mismatches the original entry identity" c27 $?

# ---- history cases (t_e7b5965c): append-only kind:"gate-history" ----------
# bucket-B shape reproduced in the sandbox: a file-gate row recorded with
# explicit --no-upstream lost the pass-1 upstream template/control-token
# comparison facts — the --no-upstream re-run skips those checks
# structurally, and the surviving current flags CANNOT bind an amendment
# exception because the pass-1 fail is HARD-class comparison evidence
# (exceptions bind REVIEW flags only — OBS-1 class rule). --history-mode
# re-runs the FULL comparison at the operator-frozen upstream pin against
# the frozen refs cache (never a network fetch), writes to a NON-colliding
# evidence path, and appends a facts-only row: no exception, no override,
# no admission change; the original row and its evidence stay byte-intact.
HIST_MISMATCH_REF="$TD/refs/test/repo@0000000000"   # template + control set differ
HIST_MATCH_REF="$TD/refs/test/repo@1111111111"      # byte-equal to f_clean.gguf
mkdir -p "$HIST_MISMATCH_REF" "$HIST_MATCH_REF"
jq -nc --arg t "$CLEAN_TPL UPSTREAM-VARIANT" \
  '{chat_template:$t, added_tokens_decoder:{"0":{"content":"<|evil|>","special":true}}}' \
  > "$HIST_MISMATCH_REF/tokenizer_config.json"
jq -nc --arg t "$CLEAN_TPL" \
  '{chat_template:$t, added_tokens_decoder:{"0":{"content":"<|s|>","special":true}}}' \
  > "$HIST_MATCH_REF/tokenizer_config.json"

add_card h1 f_clean.gguf
"$B" h1 --no-upstream >"$TD/outh1pre" 2>&1
add_card h2 f_clean.gguf
"$B" h2 --no-upstream >"$TD/outh2pre" 2>&1
add_card h3 f_clean.gguf
"$B" h3 --no-upstream >"$TD/outh3pre" 2>&1
# tamper h3's row template_sha256 — identity cross-check must stop history
jq -c 'if (.kind == "file-gate" and .card == "h3") then .template_sha256 = ("e" * 64) else . end' \
   "$TD/catalog.jsonl" > "$TD/catalog.tmp.h3" && mv "$TD/catalog.tmp.h3" "$TD/catalog.jsonl"
add_card h4 f_clean.gguf
"$B" h4 --upstream test/repo@1111111111 >"$TD/outh4pre" 2>&1   # upstream-pinned row
add_card h5 f_clean.gguf                                        # NO file-gate row

n_gh() { jq -s --arg c "$1" '[.[]|select(.kind=="gate-history" and .card==$c)]|length' "$TD/catalog.jsonl"; }
ghq() { jq -rs --arg c "$2" "[.[]|select(.kind==\"gate-history\" and .card==\$c)][0]$1" "$TD/catalog.jsonl"; }
expect_stop_gh() { # stop = non-zero rc, NO gate-history row, file-gate row still exactly one
  local n="$1" c="$2" rc="$3"
  [ "$rc" != 0 ] && [ "$(n_gh "$c")" = "0" ] && [ "$(n_ent "$c")" = "1" ] \
    && ok "$n (stopped rc=$rc, no history row)" \
    || bad "$n (rc=$rc, gh=$(n_gh "$c") fg=$(n_ent "$c"); want stop + 0 gh + 1 fg)"
}

# 27. every mixing/missing-input parse stop: no-upstream, exception, override,
#     amend, missing ratification — none may ride a history re-derivation
"$B" h1 --history-mode --no-upstream >"$TD/outh27a" 2>&1; ra=$?
"$B" h1 --history-mode --upstream test/repo@0000000000 --gate-exception "$E1" --ratified-by "Test Operator" >"$TD/outh27b" 2>&1; rb=$?
"$B" h1 --history-mode --upstream test/repo@0000000000 --operator-override "$OVR_OK" --ratified-by "Test Operator" >"$TD/outh27c" 2>&1; rc27c=$?
"$B" h1 --history-mode --upstream test/repo@0000000000 --amend-mode --ratified-by "Test Operator" >"$TD/outh27d" 2>&1; rd=$?
"$B" h1 --history-mode --upstream test/repo@0000000000 >"$TD/outh27e" 2>&1; re=$?
if [ "$ra" != 0 ] && [ "$rb" != 0 ] && [ "$rc27c" != 0 ] && [ "$rd" != 0 ] && [ "$re" != 0 ] \
   && [ "$(n_gh h1)" = "0" ] && [ "$(n_ent h1)" = "1" ] \
   && grep -q "explicit --upstream" "$TD/outh27a" \
   && grep -q "never combine" "$TD/outh27b" \
   && grep -q "never combine" "$TD/outh27c" \
   && grep -q "never combine" "$TD/outh27d" \
   && grep -q "ratified-by" "$TD/outh27e"; then
  ok "history mode refuses no-upstream/exception/override/amend mixes and missing ratification"
else
  bad "history parse guards" "rc no-up=$ra exc=$rb ovr=$rc27c amend=$rd noRB=$re gh=$(n_gh h1) :: $(cat "$TD/outh27a" "$TD/outh27b" "$TD/outh27c" "$TD/outh27d" "$TD/outh27e")"
fi

# 28. frozen-cache rule: a pin NOT in the sandbox refs cache stops, with NO
#     fetch attempt (dir must not be created) and NO evidence written
"$B" h1 --history-mode --upstream test/repo@2222222222 --ratified-by "Test Operator" >"$TD/outh28" 2>&1; rc28=$?
if [ "$rc28" != 0 ] && [ ! -e "$TD/refs/test/repo@2222222222" ] \
   && [ ! -e "$TD/logs/1b-file-gate-h1-pass1-rederived.json" ] \
   && [ "$(n_gh h1)" = "0" ] && grep -q "frozen" "$TD/outh28"; then
  ok "history stops when refs pin is not frozen — no fetch attempted, no evidence written"
else
  bad "history frozen-refs rule" "rc=$rc28 :: $(cat "$TD/outh28")"
fi

# 29. card with NO file-gate row -> history stops (normal path owns first emit)
"$B" h5 --history-mode --upstream test/repo@0000000000 --ratified-by "Test Operator" >"$TD/outh29" 2>&1; rc29=$?
if [ "$rc29" != 0 ] && [ "$(n_gh h5)" = "0" ] && [ "$(n_ent h5)" = "0" ]; then
  ok "history without an existing file-gate row stops (rc=$rc29)"
else
  bad "history on unrecorded card" "rc=$rc29 gh=$(n_gh h5) fg=$(n_ent h5) :: $(cat "$TD/outh29")"
fi

# 30. a row that ALREADY carries an upstream pin: its comparison facts live on
#     the row itself — history-mode targets --no-upstream rows only
"$B" h4 --history-mode --upstream test/repo@0000000000 --ratified-by "Test Operator" >"$TD/outh30" 2>&1
expect_stop_gh "history on an upstream-pinned row stops (facts already recorded there)" h4 $?

# 31. re-derivation raising ZERO flags (matching pin on a clean row) = drift or
#     wrong pin — the pass-1 facts do not reproduce; nothing recorded
"$B" h2 --history-mode --upstream test/repo@1111111111 --ratified-by "Test Operator" >"$TD/outh31" 2>&1; rc31=$?
if [ "$rc31" != 0 ] && [ "$(n_gh h2)" = "0" ] && grep -qi "zero flags" "$TD/outh31" \
   && [ ! -e "$TD/logs/1b-file-gate-h2-pass1-rederived.json" ]; then
  ok "history stops when the re-derivation raises zero flags"
else
  bad "history zero-flag stop" "rc=$rc31 gh=$(n_gh h2) :: $(cat "$TD/outh31")"
fi

# 32. identity mismatch (tampered template_sha256 on the row) -> stop
"$B" h3 --history-mode --upstream test/repo@0000000000 --ratified-by "Test Operator" >"$TD/outh32" 2>&1
expect_stop_gh "history stops when template_sha256 differs from the recorded row" h3 $?

# 33. non-colliding evidence rule: a pre-existing re-derived evidence file
#     stops the run (evidence backing a written row is never rewritten)
: > "$TD/logs/1b-file-gate-h1-pass1-rederived.json"
"$B" h1 --history-mode --upstream test/repo@0000000000 --ratified-by "Test Operator" >"$TD/outh33" 2>&1; rc33=$?
if [ "$rc33" != 0 ] && [ "$(n_gh h1)" = "0" ] && grep -q "exists" "$TD/outh33"; then
  ok "history stops when the re-derived evidence path already exists"
else
  bad "history evidence collision guard" "rc=$rc33 gh=$(n_gh h1) :: $(cat "$TD/outh33")"
fi
rm -f "$TD/logs/1b-file-gate-h1-pass1-rederived.json"

# 34. HAPPY PATH: legacy --no-upstream row + frozen mismatched pin -> one
#     gate-history row: every comparison flag verbatim, facts-only (no
#     bindings), pinned identity, original row byte-identical, ORIGINAL
#     evidence untouched, new evidence under the -pass1-rederived path
ORIGH_LINE="$(jq -s --arg c h1 'to_entries|map(select(.value.kind=="file-gate" and .value.card==$c))|.[0].key+1' "$TD/catalog.jsonl")"
ORIGH_RAW="$(sed -n "${ORIGH_LINE}p" "$TD/catalog.jsonl")"
ORIGH_SHA="$(printf '%s' "$ORIGH_RAW" | sha256sum | awk '{print $1}')"
ORIGH_EV_SHA="$(sha256sum "$TD/logs/1b-file-gate-h1.json" | awk '{print $1}')"
"$B" h1 --history-mode --upstream test/repo@0000000000 --ratified-by "Test Operator" >"$TD/outh34" 2>&1
rc=$?
if [ "$rc" = 0 ] && [ "$(n_gh h1)" = 1 ] && [ "$(n_ent h1)" = 1 ] \
   && [ "$(ghq '.upstream' h1)" = "test/repo@0000000000" ] \
   && [ "$(ghq '.pass1_verdict' h1)" = "fail" ] \
   && [ "$(ghq '.gate_flags|length' h1)" = 2 ] \
   && (ghq '.gate_flags[]' h1 | grep -q "control-token set differs from upstream") \
   && (ghq '.gate_flags[]' h1 | grep -q "template != upstream") \
   && [ "$(ghq '.gate_exceptions // "absent"' h1)" = "absent" ] \
   && [ "$(ghq '.exception // "absent"' h1)" = "absent" ] \
   && [ "$(ghq '.original.line' h1)" = "$ORIGH_LINE" ] \
   && [ "$(ghq '.original.line_sha256' h1)" = "$ORIGH_SHA" ] \
   && [ "$(ghq '.original.result' h1)" = "no-upstream" ] \
   && [ "$(ghq '.original.evidence' h1)" = "logs/1b-file-gate-h1.json" ] \
   && [ "$(ghq '.source_evidence' h1)" = "logs/1b-file-gate-h1-pass1-rederived.json" ] \
   && [ "$(ghq '.source_evidence_sha256' h1)" = "$(sha256sum "$TD/logs/1b-file-gate-h1-pass1-rederived.json" | awk '{print $1}')" ] \
   && [ "$(ghq '.ref_hashes.tokenizer_config' h1)" = "$(sha256sum "$HIST_MISMATCH_REF/tokenizer_config.json" | awk '{print $1}')" ] \
   && [ "$(ghq '.template_sha256' h1)" = "$(field h1 '.template_sha256')" ] \
   && [ "$(ghq '.weights_sha256' h1)" = "0" ] \
   && [ "$(ghq '.operator_ratification.who' h1)" = "Test Operator" ] \
   && [ "$(ghq '.operator_ratification.decision' h1)" = "record-pass1-upstream-comparison" ] \
   && [ "$(sha256sum "$TD/logs/1b-file-gate-h1.json" | awk '{print $1}')" = "$ORIGH_EV_SHA" ] \
   && [ "$(sed -n "${ORIGH_LINE}p" "$TD/catalog.jsonl")" = "$ORIGH_RAW" ]; then
  ok "history row emits once, facts-only, original row + original evidence byte-identical, evidence path non-colliding"
else
  bad "history emission" "rc=$rc :: $(cat "$TD/outh34")
$(jq -c --arg c h1 'select(.kind=="gate-history" and .card==$c)' "$TD/catalog.jsonl")"
fi

# 35. duplicate history stops; the normal path is still skip-if-recorded
"$B" h1 --history-mode --upstream test/repo@0000000000 --ratified-by "Test Operator" >"$TD/outh35" 2>&1; rc35=$?
"$B" h1 --no-upstream >"$TD/outh35b" 2>&1; rc35b=$?
if [ "$rc35" != 0 ] && [ "$(n_gh h1)" = 1 ] && [ "$rc35b" = 0 ] \
   && [ "$(n_ent h1)" = 1 ] && grep -q "exists; skipping" "$TD/outh35b"; then
  ok "duplicate history stops; skip-if-recorded still governs the file-gate row"
else
  bad "duplicate history" "rc35=$rc35 gh=$(n_gh h1) rc35b=$rc35b :: $(cat "$TD/outh35")"
fi

# 36. tool-level defense in depth (review OBS): the gate tool ITSELF refuses
#     bindings alongside --history-mode — misuse outside 1b records nothing
"$PY" "$TD/tools/gguf-file-gate.py" "$TD/models/f_clean.gguf" \
  --refs "$HIST_MISMATCH_REF" --upstream test/repo@0000000000 \
  --history-mode --gate-exception "$E1" --ratified-by "Test Operator" \
  --out "$TD/logs/toolhist.json" >"$TD/outh36" 2>&1; rc36=$?
"$PY" "$TD/tools/gguf-file-gate.py" "$TD/models/f_clean.gguf" \
  --refs "$HIST_MISMATCH_REF" --upstream test/repo@0000000000 \
  --history-mode --operator-override "download:: note" --ratified-by "Test Operator" \
  >>"$TD/outh36" 2>&1; rc36b=$?
if [ "$rc36" != 0 ] && [ "$rc36b" != 0 ] && [ ! -e "$TD/logs/toolhist.json" ] \
   && grep -q "never carry bindings" "$TD/outh36"; then
  ok "gate tool refuses --history-mode combined with any binding option (no evidence written)"
else
  bad "tool-level history-binding refusal" "rc=$rc36/$rc36b :: $(cat "$TD/outh36")"
fi

# ---- production-catalog safety: never ran against the real repo ----------
LEAK="$(jq -s '[.[]|select(.card? // "" | test("^(c|h)[0-9]+$"))]|length' "$SRC/catalog.jsonl")"
[ "$LEAK" = "0" ] || bad "sandbox leak" "$LEAK test cards found in the production catalog"

echo "[1b-selftest] $pass passed, $fail failed"
[ "$fail" = 0 ] || exit 1
echo "[1b-selftest] PASS"
