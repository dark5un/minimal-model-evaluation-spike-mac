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
