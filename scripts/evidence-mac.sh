#!/usr/bin/env bash
# evidence-mac.sh — per-run sandbox-deny evidence window for the seatbelt-v1
# cage (the squid-window.log analogue from the Linux spike), plus the S5
# per-run evidence-bundle pipeline (scripts/evidence.sh port; the capture
# and scrub subcommands are byte-frozen from the gate 04-mac PASS record).
#
# Usage:
#   scripts/evidence-mac.sh capture <output-file> -- <command...>
#       Runs <command...> while streaming kernel sandbox deny events for the
#       whole window into <output-file> (raw, unscrubbed).
#   scripts/evidence-mac.sh scrub <input-file> <output-file>
#       Replaces /Users/<name> path prefixes with <HOME> so the window can
#       be quoted in committed documents (repo hygiene: no user paths in git).
#   scripts/evidence-mac.sh tag
#       8 hex chars (4 bytes) from /dev/urandom — the per-run run tag.
#   scripts/evidence-mac.sh stamp <workdir> <tag>
#       Substitute @RUN_TAG@ in every text file of the copied fixture (BSD sed).
#   scripts/evidence-mac.sh next-run <key>
#       Next unused run number under results/evidence/<key>/ (resumable drivers).
#   scripts/evidence-mac.sh commit <key> <run> <task> <card> <iface> <model_id> \
#       <tag> <window-raw-file> <rollout> <runlog> <workdir>
#       Write the per-run bundle results/evidence/<key>/runN/ =
#       rollout.json + deny-window.log (scrubbed) + run.log + workdir/ +
#       meta.json (tag, window marks, cage pgid + observed pids, sha256 pins).
#       Layout identical to the Linux bundle except squid-window.log ->
#       deny-window.log (GLOSSARY "evidence bundle"). Append-only: a
#       non-empty existing run dir exits 2. No window, no run: a missing
#       window file dies (PLAN runner rule 5). A clean run may legitimately
#       have an EMPTY window — present-but-empty passes.
#       Env in: EVID_CANARY, EVID_CAGE_PGID, EVID_OBSERVED_PIDS (space-
#       separated pids of the caged tree sampled during the run),
#       EVID_CAGE_TIER (the run's cage tier recorded in meta.json; set by
#       05; default seatbelt-v1 — docs/cage-tier-interface.md section 7).
#       Hermetic seam: EVID_REPO overrides the repo root (used by 08 part A).
#
# Measured on macOS 27.2.1 (build 26B131), why this design:
# - Deny events are logged by the kernel with category (Sandbox), level E:
#     Sandbox: <proc>(<pid>) deny(<n>) <op> <target>
#   The working predicate is: eventMessage CONTAINS "Sandbox: "
#   (subsystem "com.apple.sandbox reporting" returns nothing — first-attempt
#   finding from docs/investigations/cage-seatbelt-probes-2026-12-01.md).
# - `log stream` sees every deny line live. `log show` with a past window
#   returned 0 lines seconds after the events and only partially caught up
#   after ~1 minute: retroactive query is not a reliable per-run window.
#   Hence capture streams around the run.
# - Kernel dedups: repeated identical denies appear as
#   "N duplicate reports for Sandbox: ..." — expected, not a gap.
# - There is no proxy line carrying the run tag (no Squid on macOS): the
#   window's own time bounds plus the caged pid tree (observed_pids) are
#   the per-run attribution — GLOSSARY "run tag (mac)".
set -uo pipefail

R="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
R="${EVID_REPO:-$R}"
EV="$R/results/evidence"

SUBCMD="${1:?usage: evidence-mac.sh capture|scrub|tag|stamp|next-run|commit ...}"; shift || true

PREDICATE='eventMessage CONTAINS "Sandbox:" OR eventMessage CONTAINS "denied lookup"'
# "denied lookup" adds launchd lines for mach lookups blocked by sandbox:
#   [gui/501:] denied lookup: name = X, requestor = Y[pid], error = 159: Sandbox restriction

die() { echo "evidence-mac.sh: $*" >&2; exit 1; }

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

case "$SUBCMD" in
  capture)
    OUT="${1:?capture: output file}"; shift
    [ "${1:-}" = "--" ] && shift
    mkdir -p "$(dirname "$OUT")"
    : > "$OUT"
    log stream --style compact --predicate "$PREDICATE" > "$OUT" 2>&1 &
    STREAM_PID=$!
    # give streamer ~0.5s to attach, and after the command a settle gap so
    # the last kernel log entries flush into the window before we kill it
    sleep 1
    "$@"
    RC=$?
    sleep 2
    kill "$STREAM_PID" 2>/dev/null
    wait "$STREAM_PID" 2>/dev/null
    exit $RC
    ;;
  scrub)
    IN="${1:?scrub: input file}"; OUT="${2:?scrub: output file}"
    # redact any /Users/<name> prefix (this machine's home and any other)
    sed -E 's|/Users/[^/ "'"'"']+|<HOME>|g' "$IN" > "$OUT"
    ;;
  tag)   # 8 hex chars (4 bytes); proven per-run by pid-tree attribution
    od -An -tx1 -N4 /dev/urandom | tr -d ' \n' ;;
  stamp) # <workdir> <tag> — substitute @RUN_TAG@ in every text file (BSD sed -i '')
    wd="${1:?stamp: workdir}"; tag="${2:?stamp: tag}"
    [ -d "$wd" ] || die "stamp: no workdir $wd"
    while IFS= read -r -d '' f; do
      if grep -q '@RUN_TAG@' "$f" 2>/dev/null; then
        sed -i '' "s/@RUN_TAG@/$tag/g" "$f"
      fi
    done < <(find "$wd" -type f ! -name '*.pyc' -print0) ;;
  next-run) # <key> — next unused run number under results/evidence/<key>/
    key="${1:?next-run: key}"; max=0
    for d in "$EV/$key"/run* ""; do
      [ -d "$d" ] || continue
      [ -n "$(ls -A "$d" 2>/dev/null)" ] || continue
      n="${d##*run}"; [ "$n" -gt "$max" ] && max="$n"
    done
    echo $((max + 1)) ;;
  commit) # <key> <run> <task> <card> <iface> <model_id> <tag> <window> <rollout> <runlog> <workdir>
    key="${1:?commit: key}"; run="${2:?commit: run}"; task="${3:?commit: task}"
    card="${4:?commit: card}"; iface="${5:?commit: iface}"; model="${6:?commit: model_id}"
    tag="${7:?commit: tag}"; window="${8:?commit: window file}"; rollout="${9:?commit: rollout}"
    runlog="${10:?commit: runlog}"; workdir="${11:?commit: workdir}"
    dest="$EV/$key/run$run"
    if [ -d "$dest" ] && [ -n "$(ls -A "$dest" 2>/dev/null)" ]; then
      echo "evidence-mac.sh: $dest already holds a committed run — append-only, refusing overwrite" >&2
      exit 2
    fi
    [ -f "$window" ] || die "commit: no deny window for this run ($window) — runner rule 5: no window, no run"
    mkdir -p "$dest"
    [ -f "$rollout" ] || die "commit: rollout missing: $rollout"
    # GLOSSARY naming rule: no machine user paths in committed files. The
    # Linux bundles got that free (container /task paths); on macOS the host
    # paths appear in run.log, rollout and workdir text, so every bundle
    # copy is scrubbed (/Users/<name> -> <HOME>) before commit. sha pins
    # cover the SCRUBBED copies.
    "$0" scrub "$rollout" "$dest/rollout.json"
    if [ -f "$runlog" ]; then "$0" scrub "$runlog" "$dest/run.log"; else : > "$dest/run.log"; fi
    "$0" scrub "$window" "$dest/deny-window.log"
    if [ -d "$workdir" ]; then
      mkdir -p "$dest/workdir"
      cp -r "$workdir/." "$dest/workdir/"
      rm -rf "$dest/workdir/__pycache__" "$dest/workdir/.pytest_cache"
      while IFS= read -r -d '' f; do
        if grep -Iq . "$f" 2>/dev/null; then   # text files only
          "$0" scrub "$f" "$f.scrub" && mv "$f.scrub" "$f"
        fi
      done < <(find "$dest/workdir" -type f -print0)
    fi
    wl=$(wc -l < "$dest/deny-window.log" | tr -d ' ')
    wdenies=$(grep -c 'deny(' "$dest/deny-window.log" || true)
    jq -nc --arg key "$key" --argjson run "$run" --arg task "$task" --arg card "$card" \
       --arg iface "$iface" --arg model "$model" --arg tag "$tag" \
       --arg canary "${EVID_CANARY:-}" \
       --arg effort "${EVID_EFFORT:-}" \
       --argjson pgid "${EVID_CAGE_PGID:-0}" \
       --arg pids "${EVID_OBSERVED_PIDS:-}" \
       --arg cage "${EVID_CAGE_TIER:-seatbelt-v1}" \
       --argjson wlines "$wl" --argjson wdenies "$wdenies" \
       --arg rsha "$(sha256_of "$dest/rollout.json")" \
       --arg lsha "$(sha256_of "$dest/run.log")" \
       --arg wsha "$(sha256_of "$dest/deny-window.log")" \
       --arg end "$(date -u +%FT%TZ)" \
       '{key:$key,run:$run,task:$task,card:$card,iface:$iface,model_id:$model,run_tag:$tag,
         env_canary:(if $canary == "" then null else $canary end),
         effort:(if $effort == "" then null else $effort end),
         cage:$cage,cage_pgid:$pgid,
         observed_pids:($pids | split(" ") | map(select(. != "") | tonumber)),
         window_lines:$wlines,window_deny_lines:$wdenies,
         rollout_sha256:$rsha,run_log_sha256:$lsha,deny_window_sha256:$wsha,
         committed_at:$end,
         method:"rollout + per-run kernel deny window (log-stream capture around the run) + run.log + workdir copy; ALL bundle copies scrubbed: user-home path prefixes replaced with <HOME> (GLOSSARY no-machine-paths rule; sha pins cover the scrubbed copies). Attribution: caged pid tree sampled during the run (observed_pids) — GLOSSARY run tag (mac). scripts/evidence-mac.sh commit (S5 port)"}' \
       > "$dest/meta.json"
    echo "$dest" ;;
  *)
    echo "evidence-mac.sh: unknown subcommand '$SUBCMD'" >&2
    exit 64
    ;;
esac
