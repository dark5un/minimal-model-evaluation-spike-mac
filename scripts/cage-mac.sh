#!/usr/bin/env bash
# cage-mac.sh — shared seatbelt-v1 render/spawn library (SOURCE IT, do not exec).
#
# The rendering machinery below is the SAME code path that the gate 04-mac
# battery validated on branch cage/seatbelt-battery (22d4902, re-passed under
# both TMPDIR roots); 04-mac-probes.sh keeps its own self-contained copy so
# the battery artifact stays byte-frozen against its PASS record. Runner rules
# (PLAN "Runner rules"):
#   1. render cage/cage.sb from RESOLVED paths (pwd -P); never pass the
#      template unrendered; refuse a rendered profile that still carries a
#      placeholder; fail-closed coverage preflight before any probe sequence.
#   2. TMPDIR inside the write allowlist; cwd inside the readable tree.
#   3. model server in its OWN session (scripts/spawn-session-mac.py).
#   4. endpoint always the address literal 127.0.0.1:8080 (no DNS in the cage).
#   5. every harness run inside scripts/evidence-mac.sh capture.
#
# No machine paths in this file: repo root from the lib location; everything
# else arrives as arguments.

CAGE_LIB_R="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# MME_HOME: weights, loader binaries and the pinned venv live OUT of git,
# under the per-OS data dir (PLAN decision log: minimal-model-eval-mac).
MME_HOME="${MME_HOME:-$HOME/.local/share/minimal-model-eval-mac}"
VENV="$MME_HOME/venv"
PY="$VENV/bin/python"

# ---------------- cage tier interface (docs/cage-tier-interface.md) ----------
# Allowed tiers (spec section 2). COMPILED list, not a user-editable config:
# adding a tier is a code + gate-battery + operator decision, never a runtime
# flag value. seatbelt-v1 is the default when CAGE_TIER is unset or empty.
CAGE_TIERS_ALLOWED=(seatbelt-v1 apple-container-v1)
CAGE_TIER_DEFAULT=seatbelt-v1

cage_validate_tier() { # spec 5a: one rule for 02, 05 and the battery callers.
  # Echoes the tier; unknown value = the section 6 row-1 FATAL + rc 1.
  local t="${1:-}" x
  [ -n "$t" ] || t="$CAGE_TIER_DEFAULT"
  for x in "${CAGE_TIERS_ALLOWED[@]}"; do
    [ "$t" = "$x" ] && { printf '%s\n' "$t"; return 0; }
  done
  echo "FATAL: unknown cage tier '$t' — allowed: ${CAGE_TIERS_ALLOWED[*]}" >&2
  return 1
}

cage_os_string() { # live OS build string, same shape as the catalog host row
  # and the spec 4b "os" field: "macOS <version> build <build> <arch>"
  printf 'macOS %s build %s %s\n' "$(sw_vers -productVersion)" "$(sw_vers -buildVersion)" "$(uname -m)"
}

cage_card_tier() { # <catalog-file> <card> — the card's pinned tier from its
  # model row (spec 4a). Back-compat: no cage_tier field means seatbelt-v1;
  # old rows are never rewritten. Last model row wins (append-only catalog,
  # same read rule 02 already uses for .file/.bytes). A value outside the
  # allowed set refuses the card read entirely — same unknown-tier FATAL
  # (spec 6 row 7).
  local cf="$1" card="$2" t
  t=$(jq -r --arg c "$card" 'select(.kind=="model" and .card==$c) | .cage_tier // empty' "$cf" 2>/dev/null | tail -1)
  cage_validate_tier "$t"
}

cage_check_pin() { # <card> <selected-tier> <card-tier> — spec 5b step 4 /
  # section 6 row 6: a card pinned to one tier cannot be served under
  # another; that is a different card and needs its own card creation.
  [ "$2" = "$3" ] && return 0
  echo "FATAL: card '$1' is pinned to tier '$3', not '$2' — a tier change is a new card" >&2
  return 1
}

cage_tier_battery_row() { # <catalog-file> <tier> — the latest
  # cage-tier-battery row for the tier on stdout, rc 1 with the spec 6
  # row-2/3/4 refusal otherwise (spec 5b step 2, applies to NON-DEFAULT
  # tiers only; seatbelt-v1 is exempt per spec 4b).
  local cf="$1" tier="$2" row
  row=$(jq -c --arg t "$tier" 'select(.kind=="cage-tier-battery" and .tier==$t)' "$cf" 2>/dev/null | tail -1)
  if [ -z "$row" ] || [ "$(jq -r '.result // ""' <<<"$row")" != "PASS" ]; then
    echo "FATAL: tier '$tier' has no gate battery PASS record — refusing to serve (hard rule: never serve behind an unvalidated cage)" >&2
    return 1
  fi
  if [ "$(jq -r '.os // ""' <<<"$row")" != "$(cage_os_string)" ]; then
    # OS update invalidates the record (spec 4b tripwire): treated as no
    # PASS record — section 6 row 3: same message + os mismatch.
    echo "FATAL: tier '$tier' has no gate battery PASS record — refusing to serve (hard rule: never serve behind an unvalidated cage) (os mismatch: record '$(jq -r '.os // ""' <<<"$row")' vs live '$(cage_os_string)')" >&2
    return 1
  fi
  if [ ! -f "$CAGE_LIB_R/$(jq -r '.battery // ""' <<<"$row")" ]; then
    # battery script named in the PASS row missing from the repo = treated
    # as no PASS record (section 6 row 4, exact row-2 message).
    echo "FATAL: tier '$tier' has no gate battery PASS record — refusing to serve (hard rule: never serve behind an unvalidated cage)" >&2
    return 1
  fi
  printf '%s\n' "$row"
}

cage_ancestors() { # this directory path and every ancestor up to (not incl) /
  local a="$1"
  while [ -n "$a" ] && [ "$a" != "/" ]; do printf '%s\n' "$a"; a=$(dirname "$a"); done
}

cage_chain_dirs() { # every directory path the python/workdir/temp paths pass
  # through, target-by-target down the symlink chain: at each hop emit BOTH
  # the path string seen at lookup time and its physical resolution with all
  # ancestors (measured, mac-cage-2: the alias component is checked as a
  # string, the final access against the fully resolved path).
  local p="$1" d pd target
  while true; do
    d=$(dirname "$p")
    cage_ancestors "$d"
    pd=$(cd "$d" 2>/dev/null && pwd -P)
    [ -n "$pd" ] && cage_ancestors "$pd"
    if [ -L "$p" ]; then
      target=$(readlink "$p")
      case "$target" in /*) p="$target" ;; *) p="${pd:-$d}/$target" ;; esac
    else break; fi
  done
}

cage_check_coverage() { # stdin: path elements; every one must be granted by
  # the rendered profile ($1) — abort loudly instead of dying later with an
  # opaque execvp EPERM mid-run.
  local EFF="$1" G p s ok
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

# cage_render_profile <eff-out> <py> <workdir> <runtmp> <fixtures>
# Every directory root is canonicalised HERE (pwd -P), not by the caller:
# Seatbelt resolves /var -> /private/var during lookup, so an unresolved
# /var/... (mktemp, $TMPDIR) root silently matches nothing (measured,
# mac-cage-2 + mac-run). Callers may pass whatever string they hold.
cage_render_profile() {
  local EFF="$1" PY="$2" WORK="$3" RUNTMP="$4" FIXTURES="$5"
  local META RULES REAL PYBASE VENVROOT d
  WORK=$(cd "$WORK" 2>/dev/null && pwd -P) || { echo "FATAL: workdir missing: $3" >&2; return 2; }
  RUNTMP=$(cd "$RUNTMP" 2>/dev/null && pwd -P) || { echo "FATAL: runtmp missing: $4" >&2; return 2; }
  FIXTURES=$(cd "$FIXTURES" 2>/dev/null && pwd -P) || { echo "FATAL: fixtures root missing: $5" >&2; return 2; }
  [ -x "$PY" ] || { echo "FATAL: venv python missing/not executable: $PY" >&2; return 2; }
  cage_chain_dirs "$PY" >/dev/null 2>&1 || { echo "FATAL: python chain unreadable: $PY" >&2; return 2; }
  META=$( { cage_chain_dirs "$PY"; cage_chain_dirs "$WORK"; cage_chain_dirs "$RUNTMP"; } | sort -u)
  RULES="(allow file-read-metadata"
  while IFS= read -r d; do [ -n "$d" ] && RULES="$RULES
  (literal \"$d\")"; done <<< "$META"
  RULES="$RULES
)"
  REAL=$(readlink -f "$PY"); PYBASE=$(dirname "$(dirname "$REAL")")
  VENVROOT=$(dirname "$(dirname "$PY")")
  export CAGE_TRAVERSAL="$RULES" CAGE_PYBASE="$PYBASE" CAGE_WORK="$WORK" \
         CAGE_RUNTMP="$RUNTMP" CAGE_VENV="$VENVROOT" \
         CAGE_FIXTURES="$FIXTURES"
  awk '
  { gsub(/@WORKDIR@/,  ENVIRON["CAGE_WORK"], $0);
    gsub(/@RUNTMP@/,   ENVIRON["CAGE_RUNTMP"], $0);
    gsub(/@VENV@/,     ENVIRON["CAGE_VENV"], $0);
    gsub(/@PYBASE@/,   ENVIRON["CAGE_PYBASE"], $0);
    gsub(/@FIXTURES@/, ENVIRON["CAGE_FIXTURES"], $0);
    if ($0 == "@TRAVERSAL@") print ENVIRON["CAGE_TRAVERSAL"]; else print $0; }' \
    "$CAGE_LIB_R/cage/cage.sb" > "$EFF"
  # fail closed: no live placeholder outside comments
  grep -v '^[[:space:]]*;' "$EFF" | grep -q '@[A-Z][A-Z]*@' && { echo "FATAL: unrendered placeholder in $EFF" >&2; return 2; }
  # fail closed: coverage of every element this run traverses or touches
  { printf '%s\n' "$META" "$PY" "$WORK" "$RUNTMP" "$(dirname "$(dirname "$PY")")" "$PYBASE" "$FIXTURES"; } | cage_check_coverage "$EFF"
}

# cage_smoke <eff> <py> <runtmp>: exec the venv python inside the rendered
# cage BEFORE any run (runner rule 1: a miss aborts with FATAL, never a
# silent EPERM mid-run).
cage_smoke() {
  local EFF="$1" PY="$2" RUNTMP="$3" out rc
  out=$(TMPDIR="$RUNTMP" HOME="$RUNTMP" /usr/bin/sandbox-exec -f "$EFF" "$PY" -c 'import sys; print(sys.executable)' 2>&1)
  rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "FATAL: venv python cannot exec inside the rendered cage (rc=$rc; profile: $EFF):" >&2
    printf '%s\n' "$out" >&2
    return 3
  fi
}

# sha256 <file> — portable digest (sha256sum where present, else shasum).
sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}
