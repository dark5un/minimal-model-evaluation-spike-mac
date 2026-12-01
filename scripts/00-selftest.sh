#!/usr/bin/env bash
# 00-selftest: fail-closed checks for scripts/00-newcard.sh (card
# mac-newcard-1). Synthetic fixtures only: a fake repo dir, a fake
# gate-clean GGUF built with the file-gate tool's own builder, and an
# `hf` stub on the HF_BIN seam. NO HF NETWORK for the selftest itself;
# the production 00-newcard never sets HF_BIN. The real scripts run:
# sandboxed repo root via the GGATE_REPO / GGATE_MODELS / GGATE_REFS
# seams shared with 1b-selftest. A failure here is a TOOL failure,
# never a model verdict.
#
# Proves (one PASS line each):
#   1. happy path: weights fetched at the pinned commit, triple-hash
#      recorded, model row lands (append-only), cage_tier defaults to
#      seatbelt-v1, loader identity named from the catalog loader row,
#      and gate 1b runs and records.
#   2. sha mismatch vs the LFS oid at the pinned commit stops (no row).
#   3. a commit with no such file stops BEFORE any download (no row).
#   4. duplicate-card refusal: an existing pin + a different CLI tuple
#      stops; no second row; no silent re-pin.
#   5. re-run with the SAME pin is a no-op (idempotent, one row).
#   6. CAGE_TIER=apple-container-v1 is recorded explicitly on the row.
#   7. unknown CAGE_TIER stops before the download.
#   8. two model rows for one card stop for a human correction.
#   9. no loader row in the catalog stops (bootstrap is a prerequisite).
#  10. a lost file on a pinned card re-fetches at the pinned commit and
#      records the triple match (local == model row == LFS oid) as its
#      own kind:"re-fetch-verify" row — the model row is never rewritten.
set -uo pipefail
SRC="$(cd "$(dirname "$0")/.." && pwd)"
TD="$(mktemp -d)"
trap 'rm -rf "$TD"' EXIT

# gate interpreter: >= 3.10 (1b floor, fail-closed there too)
pick_py() {
  local c
  [ -n "${GGATE_PYTHON:-}" ] && { echo "$GGATE_PYTHON"; return; }
  for c in "$HOME/.local/share/minimal-model-eval-mac/venv/bin/python" python3.14 python3.13 python3.12 python3.11 python3.10 python3; do
    command -v "$c" >/dev/null 2>&1 || continue
    "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null && { echo "$c"; return; }
  done
  echo ""
}
PY="$(pick_py)"
[ -n "$PY" ] || { echo "00-selftest: no Python >= 3.10 found — cannot run the gate tool (fail-closed)"; exit 1; }
export GGATE_PYTHON="$PY"

# ---- sandbox repo ----------------------------------------------------------
mkdir -p "$TD/scripts" "$TD/tools" "$TD/logs" "$TD/models" "$TD/bin" "$TD/src"
cp "$SRC/scripts/00-newcard.sh" "$SRC/scripts/1b-file-gate.sh" "$SRC/scripts/cage-mac.sh" "$TD/scripts/"
cp "$SRC/tools/gguf-file-gate.py" "$TD/tools/"
jq -nc '{kind:"loader",name:"llama.cpp",version:"b12833",asset:"llama-b12833-bin-macos-arm64.tar.gz",
  bytes:16931259,sha256:"0",source:"test fixture",method:"00-selftest fixture",verified_at:"test"}' > "$TD/catalog.jsonl"
export GGATE_REPO="$TD" GGATE_MODELS="$TD/models" GGATE_REFS="$TD/refs"
NEWCARD="$TD/scripts/00-newcard.sh"

# ---- hf stub (HF_BIN seam; production never sets it) ------------------------
cat > "$TD/bin/hf" <<'STUB'
#!/usr/bin/env bash
# hf stub for 00-selftest: answers exactly the three calls 00-newcard makes.
set -u
case "$1" in
  models)
    case "$2" in
      ls)
        if [ "${NC_STUB_NOFILE:-0}" = "1" ]; then printf '[]\n'; exit 0; fi
        printf '%s\n' "$NC_STUB_LIST" ;;
      info)
        printf '%s\n' "$NC_STUB_INFO" ;;
      *) echo "hf-stub: unhandled: models $2" >&2; exit 2 ;;
    esac ;;
  download)
    file="$3"   # hf download <repo> <file> --revision <c> --local-dir <d>
    dest=""
    shift 4
    while [ $# -gt 0 ]; do
      case "$1" in --local-dir) dest="$2"; shift 2 ;; *) shift ;;
    esac; done
    [ -n "$dest" ] || { echo "hf-stub: no --local-dir" >&2; exit 2; }
    cp "$NC_STUB_SRC_DIR/$file" "$dest/$file" ;;
  *) echo "hf-stub: unhandled call: $*" >&2; exit 2 ;;
esac
STUB
chmod +x "$TD/bin/hf"
export HF_BIN="$TD/bin/hf"

# ---- fixtures: one gate-clean synthetic GGUF per pin case -------------------
mk_gguf() { # mk_gguf <src-file-name> <template>
  "$PY" - "$TD/tools/gguf-file-gate.py" "$TD/src/$1" "$2" <<'EOF'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("g", sys.argv[1])
g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
open(sys.argv[2], "wb").write(g.build_gguf(sys.argv[3], types=[1, 1, 1, 3]))
EOF
  [ -s "$TD/src/$1" ] || { echo "00-selftest: fixture build FAILED for $1"; exit 1; }
}
CLEAN_TPL='{% for m in messages %}{{ m.content }}{% endfor %}'
OTHER_TPL='{% for m in messages %}{{ m.role }}: {{ m.content }}
{% endfor %}'
mk_gguf good.gguf "$CLEAN_TPL"
mk_gguf swapped.gguf "$OTHER_TPL"
GOOD_SHA="$(sha256sum "$TD/src/good.gguf" | awk '{print $1}')"
BAD_SHA="$(sha256sum "$TD/src/swapped.gguf" | awk '{print $1}')"
[ "$GOOD_SHA" != "$BAD_SHA" ] || { echo "00-selftest: fixtures collide — swap case proves nothing"; exit 1; }
GOOD_SIZE="$(wc -c < "$TD/src/good.gguf" | tr -d ' ')"
export NC_STUB_SRC_DIR="$TD/src"
stub_for() { # stub_for <file> <declared-oid> <declared-size> <license>
  NC_STUB_LIST="$(jq -nc --arg f "$1" --arg o "$2" --argjson s "$3" '[{path:$f,lfs:{sha256:$o,size:$s}}]')"
  NC_STUB_INFO="$(jq -nc --arg l "$4" '{tags:[("license:"+$l)]}')"
  export NC_STUB_LIST NC_STUB_INFO
}

pass=0; fail=0
ok()  { pass=$((pass+1)); echo "[00-selftest] PASS: $1"; }
bad() { fail=$((fail+1)); echo "[00-selftest] FAIL: $1${2:+ — $2}"; }
rows() { jq -s --arg c "$1" '[.[]|select(.kind=="model" and .card==$c)]|length' "$TD/catalog.jsonl"; }
row()  { jq -c --arg c "$1" 'select(.kind=="model" and .card==$c)' "$TD/catalog.jsonl" | tail -1; }

# ---- 1. happy path ----------------------------------------------------------
echo "== case 1: new card, pin honored, row + tier + loader + 1b recorded"
stub_for good.gguf "$GOOD_SHA" "$GOOD_SIZE" apache-2.0
out="$("$NEWCARD" tc-good test-org/repo good.gguf aaaa1111 --no-upstream 2>&1)"; rc=$?
echo "$out" | sed 's/^/   | /'
if [ $rc -eq 0 ] && [ "$(rows tc-good)" = "1" ] \
   && [ "$(jq -r .sha256 <<<"$(row tc-good)")" = "$GOOD_SHA" ] \
   && [ "$(jq -r .bytes  <<<"$(row tc-good)")" = "$GOOD_SIZE" ] \
   && [ "$(jq -r .cage_tier <<<"$(row tc-good)")" = "seatbelt-v1" ] \
   && [ "$(jq -r .loader <<<"$(row tc-good)")" = "llama.cpp b12833" ] \
   && [ "$(jq -r .license <<<"$(row tc-good)")" = "apache-2.0" ] \
   && [ -n "$(jq -c 'select(.kind=="file-gate" and .card=="tc-good")' "$TD/catalog.jsonl")" ]; then
  ok "happy path: model row (hash+bytes+tier+loader) and file-gate row landed"
else bad "happy path" "rc=$rc rows=$(rows tc-good)"; fi

# ---- 2. sha mismatch stops --------------------------------------------------
echo "== case 2: bytes not matching the LFS oid at the pinned commit"
stub_for swapped.gguf "$GOOD_SHA" "$GOOD_SIZE" apache-2.0   # declared oid = good.gguf, served bytes = swapped.gguf
out="$("$NEWCARD" tc-mismatch test-org/repo swapped.gguf bbbb2222 --no-upstream 2>&1)"; rc=$?
echo "$out" | sed 's/^/   | /'
if [ $rc -ne 0 ] && grep -q "SHA256 MISMATCH" <<<"$out" && [ "$(rows tc-mismatch)" = "0" ]; then
  ok "hash mismatch stops and records NO model row"
else bad "hash mismatch" "rc=$rc rows=$(rows tc-mismatch)"; fi

# ---- 3. bad commit stops before download ------------------------------------
echo "== case 3: commit with no such file"
stub_for tc3.gguf "$GOOD_SHA" "$GOOD_SIZE" apache-2.0
out="$(NC_STUB_NOFILE=1 "$NEWCARD" tc-badpin test-org/repo good.gguf cccc3333 --no-upstream 2>&1)"; rc=$?
echo "$out" | sed 's/^/   | /'
if [ $rc -ne 0 ] && grep -q "stopping before download" <<<"$out" && [ "$(rows tc-badpin)" = "0" ]; then
  ok "bad pin stops BEFORE any download; no row"
else bad "bad pin" "rc=$rc"; fi

# ---- 4. duplicate-card refusal ----------------------------------------------
echo "== case 4: existing card, different CLI pin"
stub_for good.gguf "$GOOD_SHA" "$GOOD_SIZE" apache-2.0
out="$("$NEWCARD" tc-good test-org/other good.gguf aaaa1111 --no-upstream 2>&1)"; rc=$?
echo "$out" | sed 's/^/   | /'
if [ $rc -ne 0 ] && grep -q "already pinned" <<<"$out" && grep -q "refusing CLI pin" <<<"$out" && [ "$(rows tc-good)" = "1" ]; then
  ok "duplicate card with a moved tuple refused; still one row"
else bad "duplicate refusal" "rc=$rc rows=$(rows tc-good)"; fi

# ---- 5. same-pin re-run is a no-op ------------------------------------------
echo "== case 5: same pin re-run"
out="$("$NEWCARD" tc-good test-org/repo good.gguf aaaa1111 --no-upstream 2>&1)"; rc=$?
echo "$out" | sed 's/^/   | /'
if [ $rc -eq 0 ] && grep -q "hash-match on disk" <<<"$out" && [ "$(rows tc-good)" = "1" ]; then
  ok "re-run idempotent: verified on disk, no second row"
else bad "idempotent re-run" "rc=$rc rows=$(rows tc-good)"; fi

# ---- 6. explicit non-default tier recorded -----------------------------------
echo "== case 6: CAGE_TIER=apple-container-v1"
stub_for good.gguf "$GOOD_SHA" "$GOOD_SIZE" apache-2.0
out="$(CAGE_TIER=apple-container-v1 "$NEWCARD" tc-tier test-org/repo good.gguf dddd4444 --no-upstream 2>&1)"; rc=$?
echo "$out" | sed 's/^/   | /'
if [ $rc -eq 0 ] && [ "$(jq -r .cage_tier <<<"$(row tc-tier)")" = "apple-container-v1" ]; then
  ok "CAGE_TIER honored and recorded explicitly on the model row"
else bad "explicit tier" "rc=$rc got=$(jq -r .cage_tier <<<"$(row tc-tier)")"; fi

# ---- 7. unknown tier stops before download -----------------------------------
echo "== case 7: unknown CAGE_TIER"
out="$(CAGE_TIER=jetsons-v9 "$NEWCARD" tc-jetson test-org/repo good.gguf eeee5555 --no-upstream 2>&1)"; rc=$?
echo "$out" | sed 's/^/   | /'
if [ $rc -ne 0 ] && grep -q "unknown cage tier" <<<"$out" && [ "$(rows tc-jetson)" = "0" ]; then
  ok "unknown tier stops fail-closed; no row, no download"
else bad "unknown tier" "rc=$rc"; fi

# ---- 8. two hand-made model rows for one card --------------------------------
echo "== case 8: duplicated model rows (human-correction rule)"
jq -nc --arg s "$GOOD_SHA" '{kind:"model",card:"tc-dupe",name:"test-org/repo",repo:"test-org/repo",file:"good.gguf",commit:"ffff6666",bytes:1,sha256:$s,license:"other",cage_tier:"seatbelt-v1",loader:"llama.cpp b12833",verified_at:"test",method:"fixture",source_note:"fixture"}' >> "$TD/catalog.jsonl"
jq -nc --arg s "$GOOD_SHA" '{kind:"model",card:"tc-dupe",name:"test-org/repo",repo:"test-org/repo",file:"good.gguf",commit:"ffff6666",bytes:2,sha256:$s,license:"other",cage_tier:"seatbelt-v1",loader:"llama.cpp b12833",verified_at:"test",method:"fixture",source_note:"fixture"}' >> "$TD/catalog.jsonl"
out="$("$NEWCARD" tc-dupe test-org/repo good.gguf ffff6666 --no-upstream 2>&1)"; rc=$?
echo "$out" | sed 's/^/   | /'
if [ $rc -ne 0 ] && grep -q "human correction" <<<"$out"; then
  ok "2 model rows for one card stop; never last-one-wins"
else bad "duplicate rows" "rc=$rc"; fi

# ---- 9. no loader row ---------------------------------------------------------
echo "== case 9: catalog without a loader row"
TD2="$(mktemp -d "$TD.noloader.XXXX")"
cp -R "$TD/scripts" "$TD/tools" "$TD/logs" "$TD2/"
mkdir -p "$TD2/models"
: > "$TD2/catalog.jsonl"
out="$(GGATE_REPO="$TD2" GGATE_MODELS="$TD2/models" "$TD2/scripts/00-newcard.sh" tc-noload test-org/repo good.gguf aaaa1111 --no-upstream 2>&1)"; rc=$?
echo "$out" | sed 's/^/   | /'
if [ $rc -ne 0 ] && grep -q "no loader row" <<<"$out"; then
  ok "missing loader row stops before any fetch (run bootstrap first)"
else bad "no loader row" "rc=$rc"; fi
rm -rf "$TD2"

# ---- 10. re-fetch at the pinned commit proves the triple match -------------
echo "== case 10: pinned card, file lost -> re-fetch + triple match"
rm -f "$TD/models/good.gguf"
out="$("$NEWCARD" tc-good test-org/repo good.gguf aaaa1111 --no-upstream 2>&1)"; rc=$?
echo "$out" | sed 's/^/   | /'
rf="$(jq -c 'select(.kind=="re-fetch-verify" and .card=="tc-good")' "$TD/catalog.jsonl" | tail -1)"
if [ $rc -eq 0 ] && grep -q "re-fetching at the pinned commit" <<<"$out" \
   && [ -n "$rf" ] && [ "$(jq -r .sha256 <<<"$rf")" = "$GOOD_SHA" ] \
   && [ "$(rows tc-good)" = "1" ]; then
  ok "re-fetch recorded as its own row; model row not rewritten; one model row"
else bad "re-fetch" "rc=$rc rf=${rf:-none} rows=$(rows tc-good)"; fi

echo "[00-selftest] pass=$pass fail=$fail"
[ "$fail" = "0" ] || exit 1
echo "[00-selftest] GREEN"
