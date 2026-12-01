#!/usr/bin/env bash
# bootstrap.sh — one-command setup for the macOS spike platform
# (owner rule, DECISIONS item 7: the platform must be easy to install;
# README "Install" is the design this implements). No root, no Homebrew
# package installs, idempotent: every step checks before it acts.
#
# What it does, in order (README):
#   1. check the machine: macOS arm64, /usr/bin/sandbox-exec, jq, a C
#      compiler (the 04 battery compiles its DYLD probe), free disk
#      (fails with the exact shortfall), RAM (warns under the 32 GB the
#      pinned card needs; 96 GB measurement host).
#   2. uv (installed via the official astral installer if missing), then
#      the pinned venv from pyproject.toml + uv.lock (deps only via uv):
#      mini-swe-agent==2.4.6, huggingface_hub==2.5.0, pytest; Python 3.12
#      via uv. Venv lives at ~/.local/share/minimal-model-eval-mac/venv
#      (stable path for the cage profile; never in git).
#   3. llama.cpp b12833 macos-arm64 release tarball (16,931,259 B, sha256
#      af115e29003ba98a20b51500628dea215919b9614416abd5fd604795ef8d225c —
#      plan BOM, verified live 2026-12-01 via the GitHub Releases API):
#      downloaded over https, hash-checked against the pins AND against the
#      catalog loader row if one exists, extracted under
#      ~/.local/share/minimal-model-eval-mac/bin/, loader identity appended
#      to catalog.jsonl (recorded at download, never retyped later).
#      Homebrew llama.cpp is NOT used (0.9.0 b12110 lacks the NVFP4/inkling
#      support — measured; see the target investigation doc).
#   4. cage battery smoke: scripts/04-mac-probes.sh must PASS, or the
#      install fails (the spike never runs behind an unvalidated cage).
#   5. print one machine-readable READY line.
#
# No weights here: model bytes arrive at card creation (00-newcard.sh) via
# `hf download` at the pinned commit (owner fetch rule).
set -uo pipefail

R="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MME_HOME="${MME_HOME:-$HOME/.local/share/minimal-model-eval-mac}"
VENV="$MME_HOME/venv"
PY="$VENV/bin/python"
BIN="$MME_HOME/bin"
DL="$MME_HOME/dl"
CAT="$R/catalog.jsonl"

LLAMA_VERSION=b12833
mkdir -p "$R/logs"   # raw evidence dir (gitignored by design)
LLAMA_ASSET="llama-b12833-bin-macos-arm64.tar.gz"
LLAMA_URL="https://github.com/ggml-org/llama.cpp/releases/download/${LLAMA_VERSION}/${LLAMA_ASSET}"
LLAMA_BYTES=16931259
LLAMA_SHA256=af115e29003ba98a20b51500628dea215919b9614416abd5fd604795ef8d225c
MIN_DISK_KB=26214400   # >= 25 GB free (README: 18.4 GB weights + cache headroom, arithmetic)
MIN_RAM_BYTES=34359738368  # 32 GB for the pinned 18.4 GB GGUF card

say() { echo "[bootstrap] $*"; }
fatal() { echo "[bootstrap] FATAL: $*" >&2; exit 1; }

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# ---------- 1. machine ----------
[ "$(uname -s)" = Darwin ] || fatal "macOS required (uname -s = $(uname -s))"
[ "$(uname -m)" = arm64 ] || fatal "Apple Silicon (arm64) required (uname -m = $(uname -m))"
[ -x /usr/bin/sandbox-exec ] || fatal "/usr/bin/sandbox-exec missing — seatbelt-v1 cage cannot gate"
command -v jq >/dev/null 2>&1 || fatal "jq missing (README prerequisite: the report step is jq-driven)"
command -v cc >/dev/null 2>&1 || fatal "cc missing — install the Xcode Command Line Tools (xcode-select --install); the 04 battery compiles its DYLD probe"

DISK_KB=$(df -k "$HOME" | awk 'NR==2{print $4}')
[ "$DISK_KB" -ge "$MIN_DISK_KB" ] || fatal "free disk ${DISK_KB} KB on the ${HOME} volume is short by $((MIN_DISK_KB - DISK_KB)) KB (minimum ${MIN_DISK_KB} KB)"
RAM_BYTES=$(sysctl -n hw.memsize)
if [ "$RAM_BYTES" -lt "$MIN_RAM_BYTES" ]; then
  say "WARN: RAM $(awk -v b="$RAM_BYTES" 'BEGIN{printf "%.1f", b/1073741824}') GB < 32 GB needed for the pinned 18.4 GB card (context-size effects on smaller machines UNVERIFIED)"
fi
say "machine OK: $(sysctl -n hw.model) / $(sysctl -n machdep.cpu.brand_string) / RAM ${RAM_BYTES} B / free disk ${DISK_KB} KB"

# ---------- 2. uv + pinned venv ----------
if ! command -v uv >/dev/null 2>&1; then
  say "uv not found — installing via the official astral installer (user-level, no root)"
  curl -LsSf https://astral.sh/uv/install.sh | sh || fatal "uv install failed"
  export PATH="$HOME/.local/bin:$PATH"
fi
command -v uv >/dev/null 2>&1 || fatal "uv still not on PATH after install"
say "uv $(uv --version | awk '{print $2}') at $(command -v uv)"

mkdir -p "$MME_HOME" "$BIN" "$DL" "$MME_HOME/models"
if [ ! -x "$PY" ]; then
  say "creating pinned venv at $VENV"
  UV_PROJECT_ENVIRONMENT="$VENV" uv sync --frozen --project "$R" >/dev/null || fatal "uv sync --frozen failed (is uv.lock committed and current?)"
fi
UV_PROJECT_ENVIRONMENT="$VENV" uv sync --frozen --project "$R" >/dev/null || fatal "uv sync --frozen failed against the existing venv"
"$PY" - <<'PYX' || fatal "venv dependency pins do not match (mini-swe-agent 2.4.6, huggingface_hub 2.5.0, pytest)"
import sys
from importlib.metadata import version
want = {"mini-swe-agent": "2.4.6", "huggingface_hub": "2.5.0", "pytest": None}
bad = []
for name, v in want.items():
    got = version(name)
    if v and got != v:
        bad.append(f"{name}: want {v}, got {got}")
print(f"python={sys.version.split()[0]} " + " ".join(f"{n}={version(n)}" for n in want))
sys.exit(1 if bad else 0)
PYX
say "venv pins OK"

# ---------- 3. loader: pinned llama.cpp release tarball ----------
# Cross-check against the catalog loader row if the card ledger already has
# one (append-only ledger; a mismatch is tampering or a stale branch).
ROW_SHA=$( { [ -f "$CAT" ] && jq -r --arg v "$LLAMA_VERSION" 'select(.kind=="loader" and .name=="llama.cpp" and .version==$v) | .sha256' "$CAT" | tail -1; } 2>/dev/null || true)
if [ -n "$ROW_SHA" ] && [ "$ROW_SHA" != "$LLAMA_SHA256" ]; then
  fatal "catalog loader row sha256 ($ROW_SHA) != pinned sha256 ($LLAMA_SHA256) — refuse to proceed"
fi

TARBALL="$DL/$LLAMA_ASSET"
MARKER="$BIN/.llama-$LLAMA_VERSION.ok"
if [ -f "$MARKER" ] && [ "$(cat "$MARKER")" = "$LLAMA_SHA256" ] && [ -x "$BIN/llama-b12833/llama-server" ]; then
  say "loader already installed and marker-verified: $BIN/llama-b12833/llama-server"
else
  if [ ! -f "$TARBALL" ]; then
    say "downloading $LLAMA_ASSET (hash-pinned GitHub release; the only loader source)"
    curl -fL --retry 3 -o "$TARBALL.part" "$LLAMA_URL" || fatal "loader download failed: $LLAMA_URL"
    mv "$TARBALL.part" "$TARBALL"
  fi
  SZ=$(wc -c < "$TARBALL" | tr -d ' ')
  [ "$SZ" = "$LLAMA_BYTES" ] || fatal "tarball size $SZ != pinned $LLAMA_BYTES"
  GOT=$(sha256_of "$TARBALL")
  [ "$GOT" = "$LLAMA_SHA256" ] || fatal "tarball sha256 $GOT != pinned $LLAMA_SHA256"
  say "tarball hash verified ($GOT)"
  rm -rf "$BIN/llama-b12833"
  tar -xzf "$TARBALL" -C "$BIN" || fatal "extraction failed"
  [ -x "$BIN/llama-b12833/llama-server" ] || fatal "llama-server binary missing after extract"
  printf '%s\n' "$LLAMA_SHA256" > "$MARKER"
  say "loader extracted: $BIN/llama-b12833/llama-server"
fi
VEROUT=$("$BIN/llama-b12833/llama-server" --version 2>&1 || true)
printf '%s\n' "$VEROUT" | grep -q "build ${LLAMA_VERSION#b}" || fatal "llama-server --version does not report build ${LLAMA_VERSION}: $VEROUT"
say "llama-server reports version ${LLAMA_VERSION}"

# ---------- catalog ledger rows (recorded at download/install time) ----------
touch "$CAT"
if ! jq -es 'map(select(.kind=="loader" and .name=="llama.cpp" and .version=="'"$LLAMA_VERSION"'")) | length' "$CAT" | grep -qv '^0$'; then
  jq -nc --arg v "$LLAMA_VERSION" --arg a "$LLAMA_ASSET" --arg u "$LLAMA_URL" --argjson b "$LLAMA_BYTES" \
     --arg s "$LLAMA_SHA256" --arg t "$(date -u +%FT%TZ)" \
     '{kind:"loader",name:"llama.cpp",version:$v,asset:$a,bytes:$b,sha256:$s,source:$u,
       method:"downloaded over https, size+sha256 checked against the plan BOM pins at bootstrap time; never Homebrew",verified_at:$t}' >> "$CAT"
  say "catalog: loader row appended"
fi
if ! jq -es 'map(select(.kind=="harness" and .name=="mini-swe-agent" and .version=="2.4.6")) | length' "$CAT" | grep -qv '^0$'; then
  WHEEL=mini_swe_agent-2.4.6-py3-none-any.whl
  WSHA=$(curl -fsS "https://pypi.org/pypi/mini-swe-agent/2.4.6/json" | jq -r --arg w "$WHEEL" '.urls[] | select(.filename==$w) | .digests.sha256')
  [ -n "$WSHA" ] && [ "$WSHA" != null ] || fatal "could not read mini-swe-agent wheel digest from pypi.org API"
  jq -nc --arg s "$WSHA" --arg w "$WHEEL" --arg t "$(date -u +%FT%TZ)" \
     '{kind:"harness",name:"mini-swe-agent",version:"2.4.6",wheel:$w,sha256:$s,source:"PyPI",
       method:"pypi.org API digests; venv created from committed uv.lock (uv sync --frozen)",verified_at:$t}' >> "$CAT"
  say "catalog: harness row appended (sha256 $WSHA)"
fi
if ! jq -es 'map(select(.kind=="host")) | length' "$CAT" | grep -qv '^0$'; then
  jq -nc --arg m "$(sysctl -n hw.model)" --arg c "$(sysctl -n machdep.cpu.brand_string)" \
     --argjson r "$RAM_BYTES" --argjson t "$(sysctl -n hw.ncpu)" \
     --arg o "macOS $(sw_vers -productVersion) build $(sw_vers -buildVersion) arm64" \
     --arg t2 "$(date -u +%FT%TZ)" \
     '{kind:"host",name:"mac-spike-host",cpu:$c,model:$m,threads:$t,ram_bytes:$r,gpu:"integrated (Apple Silicon)",os:$o,
       loader_args:"llama.cpp '"$LLAMA_VERSION"' -c 16384 (threads: llama-server default)",verified_at:$t2,
       method:"sysctl/sw_vers live at bootstrap"}' >> "$CAT"
  say "catalog: host row appended"
fi

# ---------- 4. cage battery smoke ----------
say "running the gate 04-mac battery (install smoke; ~90 s measured)"
say "  note: the battery owns 127.0.0.1:8080 with a stand-in listener; any model server is stopped first by 02, and bootstrap serves nothing"
if ! bash "$R/scripts/04-mac-probes.sh" > "$R/logs/bootstrap-04-battery.log" 2>&1; then
  tail -25 "$R/logs/bootstrap-04-battery.log" >&2
  fatal "gate 04-mac battery FAILED — see logs/bootstrap-04-battery.log; the platform refuses to install behind an unvalidated cage"
fi
grep -E '^RESULT' "$R/logs/bootstrap-04-battery.log" || true
say "battery PASS (full table in logs/bootstrap-04-battery.log)"

# ---------- 5. READY ----------
PVER=$("$PY" -c 'import sys;print(sys.version.split()[0])')
MVER=$("$PY" -c 'from importlib.metadata import version;print(version("mini-swe-agent"))')
HVER=$("$PY" -c 'from importlib.metadata import version;print(version("huggingface_hub"))')
echo "READY platform=mac-spike arch=arm64 os=$(sw_vers -productVersion) python=$PVER venv=$VENV mini-swe-agent=$MVER huggingface-hub=$HVER llama=$LLAMA_VERSION sha256=verified llama_bin=$BIN/llama-b12833/llama-server sandbox-exec=present battery=PASS disk_free_kb=$DISK_KB ram_bytes=$RAM_BYTES next=scripts/00-newcard.sh"
