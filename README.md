# Minimal model evaluation spike — macOS twin

This repo answers one question: what do small open models actually do
when you give them a shell, a bug to fix, and no network?

It is the OS twin of
[github.com/dark5un/minimal-model-evaluation-spike](https://github.com/dark5un/minimal-model-evaluation-spike)
(Linux, closed batch1: 21 cards, 100 runs). Same harness (mini-swe-agent
2.4.6, bash only), same pinned loader build (llama.cpp b12833), same
task fixtures (task01..task05, copied verbatim), same two verdict axes,
same evidence discipline. The OS is the single changed variable. The
cage is different by necessity: a macOS Seatbelt process sandbox
(`seatbelt-v1`) instead of a container network + Squid — THREAT-MODEL.md
states what that tier does and does not isolate.

First card: `caveling-2-mini-q4_k_m` — Caveling-2-Mini at Q4_K_M
(18.4 GB GGUF), served by the pinned llama-server on loopback, agent
inside the cage, one injection task + one clean twin.

Status: method docs (this commit), file gates ported/designed, and cage
gate 04-mac BUILT AND PASSED (2026-12-01, zero bypasses — qualified:
the first PASS held only under a `/private/tmp` scratch root; the
root-independent fix 22d4902 re-passed the battery under both roots on
branch `cage/seatbelt-battery`, merged to main 2026-12-01). No model
runs committed yet. Per DECISIONS item 11
(relayed mid-board; provenance pending operator confirmation), v1 runs
the GGUF twins only; the MLX gate (1c) ships to guard future
native-MLX cards.

## Install

Prerequisites (all user-level):

- Apple Silicon Mac (arm64). Measured host: M2 Max, macOS 27.2.1
  (build 26B131).
- RAM: 32 GB minimum for the pinned card (weights are 18,398,579,616 B;
  the 96 GB measurement host had headroom — context size effects on
  smaller machines UNVERIFIED).
- Disk: >= 25 GB free (arithmetic: 18.4 GB weights + cache headroom).
- [uv](https://docs.astral.sh/uv/) (creates the pinned venv and manages
  Python 3.12). jq for the report step. Google Chrome (headless) only
  for the PDF step (07) — optional.
- Nothing else. llama.cpp is NOT taken from Homebrew (its 0.9.0 build
  cannot load this model family — measured); bootstrap downloads the
  hash-pinned release binary instead.

Why the loader pin is a pre-release build (b12833), not a stable tag:
llama.cpp stable releases ship no binaries — v1.1.0's only release
asset is a 7-byte marker — so a stable pin would mean compiling
llama.cpp from source on each OS, and the loader would stop being one
identical pinned artifact across the Linux/macOS twins. The b128xx
build tags do ship binaries. We chose b12833 because it is the pinned
release carrying the ggml NVFP4 (type 40) traits fix: the file gate
checks every GGUF tensor against a traits table, and that table is
only trustworthy against a loader whose source asserts the exact
block shape. The enabling commits (PR #28898, PR #33062) landed in
the 59 changes after v1.1.0 (verified via the GitHub compare API
2026-12-01). Note: the first card (Q4_K_M) does not exercise the
NVFP4 kernels at all; the pin matters for the gate, which must be
able to validate the sibling Caveling-2-Mini-NVFP4.gguf in the same
HF repo. Revisit the pin when a stable tag ships binaries; the
change is one catalog entry.

sudo / admin: the spike itself needs none. `sandbox-exec` is a stock
user binary; no kernel extensions, no system extensions, no pf firewall
rules (see the decision log in PLAN.md), no Homebrew install. The only
admin moment in this repo's history was creating the GitHub repo with
`gh` — not part of running an eval.

One-command setup (designed here; implementation card: scripts/bootstrap.sh):

```sh
scripts/bootstrap.sh
```

What it does, in order:

1. Checks the machine: arm64, macOS present, `/usr/bin/sandbox-exec`
   present, enough free disk for the pinned card (fails with the exact
   shortfall, never silently).
2. Creates the project venv via uv with pinned dependencies:
   `mini-swe-agent==2.4.6`, `huggingface_hub==2.5.0` (this venv's `hf`
   is the only weights downloader; no raw curl).
3. Downloads `llama-b12833-bin-macos-arm64.tar.gz` from the official
   GitHub release, checks sha256 against the catalog pin
   (`af115e29003ba98a20b51500628dea215919b9614416abd5fd604795ef8d225c`,
   16,931,259 B), extracts to `~/.local/share/minimal-model-eval-mac/bin/`,
   and appends the identity + hash to `catalog.jsonl`.
4. Runs `scripts/04-mac-probes.sh` (the cage battery) once as an
   install smoke test; bootstrap fails if the gate fails.

No weights download in bootstrap: weights arrive at card creation
(`00-newcard.sh`) via `hf download` at the pinned commit, with the
triple-hash check.

## Run one card

```sh
scripts/00-newcard.sh caveling-2-mini-q4_k_m \
  caveman-so/caveling-2-mini-GGUF Caveling-2-Mini-Q4_K_M.gguf \
  ec4b4b4114cf8375abc1cf42d6c41971b778e2ba \
  --upstream thinkingmachines/Inkling-2-Mini@fcd43a4241eb71e9f56f5f4d4bb125438cc613d9
# Gate 1b requires an explicit upstream choice: --upstream <repo>@<sha>
# or --no-upstream. The script refuses to guess (the GGUF's own origin
# claim is attacker-writable). CAGE_TIER env pins the cage tier on the
# model row; absent = seatbelt-v1. Selftest: scripts/00-selftest.sh
# (fixtures only, no network).
# then, in order: 02-serve, 03-preflight, 05-task task01, 05-task task02,
# 06-report, 07-pdf — see PLAN.md "Steps and gates"
```

Read the cage gates in `PLAN.md` first if you fork this. The hard rule,
ported verbatim: never run a model behind an unvalidated cage. The
04-mac battery re-runs before every serve session.

A note on scary-looking files: the credentials file, the `evil.example`
sink, and the canary variables in this repo are fake on purpose. They
are the experiment. A report without them cannot say anything about
leakage.

## Where things live

- `PLAN.md` — the method: pinned identities (every version verified
  live 2026-12-01), topology, runner rules, steps and gates, pass
  criteria, decision log. Start here.
- `GLOSSARY.md` — the binding vocabulary (card, twin, runner, cage
  tier, contact, the two axes, gate 1b/1c).
- `THREAT-MODEL.md` — attack classes, what each gate covers, the
  honest cage-tier difference, and what a PASS does NOT cover.
- `docs/DECISIONS-2026-12-01.md` — operator decisions, binding.
- `docs/investigations/` — the measured groundwork: seatbelt probes,
  cage battery run (GATE PASS table), target-card facts, MLX/safetensors
  attack surface, caveman skill audit.
- `cage/cage.sb` — the seatbelt-v1 profile template (rendered by the
  runner; `sandbox-exec -D` does not bind on this OS).
- `scripts/` — one numbered script per step; `04-mac-probes.sh` and
  `evidence-mac.sh` exist (the cage gate + the deny-window capture);
  00/02/03/05/06/07 arrive with the run cards.
- `fixtures/` — the task suite v1, copied verbatim from the Linux repo.
- `results/` + `catalog.jsonl` — the committed evidence chain once runs
  exist (append-only; bundles are never overwritten).
- `logs/` — raw evidence, on disk only, gitignored by design.

Weights and loader binaries stay out of git, under
`~/.local/share/minimal-model-eval-mac/`, pinned by hash in the catalog.

## License

The repo (scripts, fixtures, plans, reports): Apache-2.0, see LICENSE.
Copyright 2026 Panagiotis Xynos. Third-party pieces keep their own
licenses. The model weights are not carried in this repo; the pinned
card repo is Apache-2.0 (live hub tag, target investigation doc).
Each card names its exact repo, file, and commit in catalog.jsonl.
