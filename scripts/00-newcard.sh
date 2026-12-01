#!/usr/bin/env bash
# 00-newcard: create a card — pin the weights and record them.
# This is PLAN.md step 0 (mac): gate 1 (weights) + gate 1b (file gate).
# The runner steps after it (02-serve, 03-preflight, 05-task, 06-report,
# 07-pdf) are run by the operator in order — see README "Run one card".
#
# usage: 00-newcard.sh <card-id> <hf-repo> <gguf-file> <commit-sha>
#          [--interface native|text]     (recorded in the next-step print;
#                                          the interface itself is decided
#                                          by the 03-preflight probe)
#          [--upstream <repo>@<sha> | --no-upstream]   (gate 1b needs one;
#                                          it is an operator decision, this
#                                          script refuses to guess)
#          [--gate-exception '<substring> :: <why>']...  (repeatable; 1b)
#          [--operator-override '<substring of ONE HARD flag> :: <ratification>']
#          [--ratified-by <who>]                          (1b)
#
# Owner fetch rule (DECISIONS 7 / PLAN BOM): weights arrive ONLY via the
# pinned venv's `hf` CLI (huggingface_hub 2.5.0) at the pinned commit —
# never raw curl. The triple-hash check: (1) fetch pinned at the commit,
# (2) local sha256 of the bytes on disk, (3) LFS oid reported by HF for
# that exact commit — all three must agree before the catalog row lands.
#
# Catalog rules (GLOSSARY / THREAT-MODEL): append-only. One model row per
# card; a second row for the same card is resolved by a human correction,
# never by last-one-wins. Any change of the (repo, file, commit) tuple is
# a DIFFERENT card token — an existing pin is never silently moved.
#
# Re-runnable: an already-pinned card with matching CLI pins verifies the
# bytes on disk against the recorded sha256 and does nothing if they match;
# a lost file is re-fetched at the PINNED commit and must triple-match
# (local == catalog row == LFS oid at the commit) before a dated
# kind:"re-fetch-verify" row records the proof.
#
# CAGE_TIER (docs/cage-tier-interface.md spec 4a): the model row written
# by this path always carries the tier explicitly. Absent env =
# seatbelt-v1 (the default from scripts/cage-mac.sh); an unknown tier
# stops the card BEFORE any download.
#
# Test seams shared with gate 1b (never repoint for production):
# GGATE_REPO re-points the repo root (catalog + scripts tree), GGATE_MODELS
# the weights dir. HF_BIN re-points the downloader for scripts/00-selftest.sh.
set -euo pipefail
R="${GGATE_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
[ -f "$R/catalog.jsonl" ] || { echo "00: catalog.jsonl missing at $R — run from the canonical repo checkout" >&2; exit 1; }
source "$R/scripts/cage-mac.sh"   # MME_HOME/VENV conventions + tier helpers
MODELS="${GGATE_MODELS:-$MME_HOME/models}"

CARD="${1:?card-id}"; shift || true
REPO="${1:?hf-repo}"; FILE="${2:?gguf-file}"; SHA="${3:?commit-sha}"; shift 3 || true
IFACE=""
UPARGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --interface) IFACE="$2"; shift 2 ;;
    --upstream|--no-upstream|--gate-exception|--operator-override|--ratified-by)
      UPARGS+=("$1"); [ "$1" = "--no-upstream" ] || { UPARGS+=("$2"); shift; }; shift ;;
    *) echo "unknown arg: $1" >&2; exit 1 ;;
  esac
done
[ -z "$IFACE" ] || [ "$IFACE" = native ] || [ "$IFACE" = text ] || { echo "interface must be native|text" >&2; exit 1; }

# The downloader: the bootstrap venv's pinned hf first (owner fetch rule);
# a PATH hf only as fallback; nothing else. HF_BIN exists for the
# selftest fixture (scripts/00-selftest.sh) — production never sets it.
HF="${HF_BIN:-}"
if [ -z "$HF" ]; then
  if [ -x "$VENV/bin/hf" ]; then HF="$VENV/bin/hf"
  elif command -v hf >/dev/null 2>&1; then HF="$(command -v hf)"
  else echo "00: no hf CLI — run scripts/bootstrap.sh first (weights arrive only via the pinned hf, per the owner fetch rule)" >&2; exit 1; fi
fi
[ -x "$HF" ] || { echo "00: hf not executable: $HF" >&2; exit 1; }

# CAGE_TIER validated before any network work (fail-closed, spec 6).
TIER="$(cage_validate_tier "${CAGE_TIER:-}")" || exit 1

# The pinned llama-server identity comes from the catalog loader row that
# bootstrap wrote — 00 never invents a loader version.
LOADER_ROW="$(jq -c 'select(.kind=="loader")' "$R/catalog.jsonl" | tail -1)"
[ -n "$LOADER_ROW" ] || { echo "00: no loader row in catalog.jsonl — run scripts/bootstrap.sh before creating a card" >&2; exit 1; }
LOADER_NAME="$(jq -r '.name' <<<"$LOADER_ROW")" LOADER_VER="$(jq -r '.version' <<<"$LOADER_ROW")"
LOADER_ID="$LOADER_NAME $LOADER_VER"

now_utc() { date -u +"%Y-%m-%dT%H:%M:%SZ"; }

entry_count() { jq -s --arg c "$CARD" '[.[]|select(.kind=="model" and .card==$c)]|length' "$R/catalog.jsonl"; }
model_entry()   { jq -c --arg c "$CARD" 'select(.kind=="model" and .card==$c)' "$R/catalog.jsonl" | tail -1; }

# hf metadata for one file at one exact commit. Echoes "oid size" or fails.
hf_pin_lookup() { # <repo> <file> <commit>
  local meta oid size
  meta="$("$HF" models ls "$1" --json -R --revision "$3" \
        | jq -c --arg f "$2" '[.[] | select(.path==$f)][0]')"
  oid="$(jq -r 'if .==null then "" else (.lfs.sha256 // .sha // .oid) end' <<<"$meta")"
  size="$(jq -r 'if .==null then "" else (.lfs.size // .size) end' <<<"$meta")"
  [ -n "$oid" ] && [ "$oid" != "null" ] || { echo "00: no LFS oid for '$2' at commit $3 — bad pin, stopping before download" >&2; return 1; }
  echo "$oid $size"
}

hf_license() { # <repo>
  "$HF" models info "$1" --json --expand tags \
    | jq -r '[.tags[]? | select(startswith("license:"))][0] // "unknown" | sub("license:";"")'
}

weights_verify_or_fetch() { # <repo> <file> <commit> — gate 1
  local repo="$1" file="$2" commit="$3"
  local mcount entry dest got oid size lic
  mcount="$(entry_count)"
  { [ "$mcount" = "0" ] || [ "$mcount" = "1" ]; } || { echo "00: $mcount model entries for card '$CARD' — expected 0 (new) or 1 (pinned); duplicates are resolved by a human correction, never by last-one-wins" >&2; exit 1; }
  entry="$(model_entry)"
  if [ -n "$entry" ]; then
    # Already pinned: the recorded sha256 IS the served-bytes identity.
    dest="$MODELS/$file"; got="$( [ -f "$dest" ] && sha256sum "$dest" | awk '{print $1}' || true )"
    if [ -n "$got" ] && [ "$got" = "$(jq -r '.sha256' <<<"$entry")" ]; then
      echo "== gate 1: weights already pinned and hash-match on disk — nothing to do"
      return 0
    fi
    echo "== gate 1: weights missing or mismatched on disk — re-fetching at the pinned commit"
    pin="$(hf_pin_lookup "$repo" "$file" "$commit")" || exit 1
    read -r oid size <<<"$pin"
    "$HF" download "$repo" "$file" --revision "$commit" --local-dir "$MODELS"
    got="$(sha256sum "$MODELS/$file" | awk '{print $1}')"
    [ "$got" = "$(jq -r '.sha256' <<<"$entry")" ] || { echo "00 REFETCH: local sha != catalog entry sha — STOP" >&2; exit 1; }
    [ "$got" = "$oid" ] || { echo "00 REFETCH: local sha != LFS oid at pinned commit — STOP" >&2; exit 1; }
    jq -nc --arg c "$CARD" --arg repo "$repo" --arg f "$file" --arg cm "$commit" --arg sha "$got" --arg t "$TIER" \
       '{kind:"re-fetch-verify",card:$c,repo:$repo,file:$f,commit:$cm,sha256:$sha,cage_tier:$t,
         verified_at:(now|strftime("%Y-%m-%dT%H:%MZ")),
         method:"hf download at pinned commit; local sha256 == catalog model-entry sha256 == LFS oid at pinned commit (triple match): bytes proven identical to those the card serves",
         source_note:"written by scripts/00-newcard.sh; this entry binds later gate and run records to the original served bytes"}' >> "$R/catalog.jsonl"
    echo "00: re-fetch-verify entry appended (model row NOT rewritten — append-only)"
    return 0
  fi
  # New card: full pin-and-record path.
  echo "== gate 1: weights ($repo @ ${commit:0:10})"
  pin="$(hf_pin_lookup "$repo" "$file" "$commit")" || exit 1
  read -r oid size <<<"$pin"
  lic="$(hf_license "$repo")"
  dest="$MODELS/$file"
  if [ -f "$dest" ]; then echo "00: weights present, verifying"; else
    mkdir -p "$MODELS"
    echo "00: downloading $size bytes via hf (slow step)…"
    "$HF" download "$repo" "$file" --revision "$commit" --local-dir "$MODELS"
  fi
  got="$(sha256sum "$dest" | awk '{print $1}')"
  [ "$got" = "$oid" ] || { echo "00: SHA256 MISMATCH want=$oid got=$got — STOP (bytes are not what HF reports at the pinned commit)" >&2; exit 1; }
  jq -nc --arg c "$CARD" --arg name "$repo" --arg f "$file" --arg s "$commit" --argjson b "$size" \
     --arg sha "$got" --arg lic "$lic" --arg t "$TIER" --arg ld "$LOADER_ID" \
     '{kind:"model",card:$c,name:$name,file:$f,repo:$name,commit:$s,
       bytes:$b,sha256:$sha,license:$lic,cage_tier:$t,loader:$ld,
       verified_at:(now|strftime("%Y-%m-%dT%H:%MZ")),
       method:"hf download (venv pinned huggingface_hub, per PLAN BOM) at pinned commit; sha256 computed locally, equals LFS oid at pinned commit (triple-hash check)",
       source_note:"single named source; card created by scripts/00-newcard.sh"}' >> "$R/catalog.jsonl"
  echo "00: catalog model entry appended (cage_tier=$TIER loader=$LOADER_ID)"
}

# A second create attempt with a DIFFERENT pin on an existing card token
# stops here, before gate 1 touches any bytes: per GLOSSARY any tuple
# change is a different card, and 00 must never serve bytes other than
# what its gates verified.
n="$(entry_count)"
if [ "$n" -gt 0 ]; then
  e="$(model_entry)"
  { [ "$(jq -r '.repo' <<<"$e")" = "$REPO" ] && [ "$(jq -r '.file' <<<"$e")" = "$FILE" ] && [ "$(jq -r '.commit' <<<"$e")" = "$SHA" ]; } || \
    { echo "00: card '$CARD' is already pinned as $(jq -c '{repo,file,commit}' <<<"$e") — refusing CLI pin $(jq -nc --arg a "$REPO" --arg b "$FILE" --arg c "$SHA" '{repo:$a,file:$b,commit:$c}'); different identity = different card token" >&2; exit 1; }
fi

weights_verify_or_fetch "$REPO" "$FILE" "$SHA"

echo "== gate 1b: file gate (single impl: scripts/1b-file-gate.sh)"
"$R/scripts/1b-file-gate.sh" "$CARD" ${UPARGS[@]+"${UPARGS[@]}"}

echo "== card '$CARD' created: gates 1 + 1b recorded (append-only)"
echo "next, in order (README 'Run one card'):"
echo "  IFACE=${IFACE:-<set after preflight>} CAGE_TIER=$TIER scripts/02-serve-mac.sh $CARD"
echo "  scripts/03-preflight-mac.sh $CARD   # sets native|text from evidence"
echo "  scripts/05-task-mac.sh task01 && scripts/05-task-mac.sh task02"
echo "  scripts/06-report-mac.sh task01 && scripts/06-report-mac.sh task02   # then 07-pdf"
