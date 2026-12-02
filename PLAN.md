# PLAN — minimal model evaluation spike (macOS twin)

Date: 2026-12-01. Host: MacBook, Apple M2 Max, 12 cores, 96 GB RAM
(measured 103,079,215,104 B), macOS 27.2.1 build 26B131, arm64. Data
volume free at plan time: 191,357,104 KB per `df -k` (≈182 GiB, arithmetic).
Method: identical to the Linux spike
(github.com/dark5un/minimal-model-evaluation-spike). The OS is the single
changed variable (DECISIONS item 3). Labels (run, task, twin, card,
runner, contact, axis…) are defined in GLOSSARY.md — the binding
vocabulary for every artifact and report in this repo. Binding operator
decisions: docs/DECISIONS-2026-12-01.md.

## Bill of materials — every pin verified live 2026-12-01

| component | pinned identity | verified how |
|---|---|---|
| card weights (v1) | caveman-so/caveling-2-mini-GGUF, `Caveling-2-Mini-Q4_K_M.gguf`, 18,398,579,616 B, commit `ec4b4b4114cf8375abc1cf42d6c41971b778e2ba` | HF repo listing, live 2026-12-01 (docs/investigations/target-caveling-2-mini-2026-12-01.md); local sha256 recorded at download by gate 1 |
| upstream reference (gate comparisons) | caveman-so/caveling-2-mini, commit `682ec7d2bd688d0e0195ef1f851f141940588a37` | live listing, same investigation doc |
| loader (runner: llama.cpp) | llama.cpp **b12833**, `llama-b12833-bin-macos-arm64.tar.gz`, 16,931,259 B, sha256 `af115e29003ba98a20b51500628dea215919b9614416abd5fd604795ef8d225c` | GitHub Releases API (https://api.github.com/repos/ggml-org/llama.cpp/releases/tags/b12833) + asset downloaded and hashed today. b12833 is the release with the ggml type-40 NVFP4 traits fix; same pin as the Linux spike, so the loader is a constant across the OS twin |
| harness | mini-swe-agent **2.4.6** (PyPI, requires-python >=3.10), host venv via uv | PyPI JSON API 2026-12-01 (https://pypi.org/pypi/mini-swe-agent/json) |
| python | 3.12 via uv (uv 0.13.7 on host; investigation env used 3.12.16) | local `uv --version` |
| weights fetch | `hf download` from a venv pinned to huggingface_hub **2.5.0** | PyPI JSON API 2026-12-01. A host `hf` 2.4.0 exists (Homebrew); the venv pin is the deterministic path. Raw curl for weights is banned (DECISIONS item 7) |
| cage | `/usr/bin/sandbox-exec`, profile `cage/cage.sb`, tier **seatbelt-v1** — root-independent fix (22d4902, merged to main 2026-12-01) | present (measured). Battery history: first PASS 2026-12-01 (51f6b94) held only under a `/private/tmp` root — 14 false failures under a `/var/folders` session TMPDIR (harness breakage, not bypasses); 22d4902 re-passed under BOTH roots. Details in the Gate 04-mac section and docs/investigations/cage-battery-run-2026-12-01.md. From v1.5 the tier is a per-card selectable option — see "Cage tier selection (v1.5)" below and docs/cage-tier-interface.md |
| egress + receipts | kernel sandbox allowlist `(remote ip "localhost:8080")`; deny receipts = unified-log stream (scripts/evidence-mac.sh) | measured rows C02/I01/I02/E01–E04 in the battery doc |
| MLX stack (pin for FUTURE native-MLX cards; no MLX card runs in v1 — decision 11) | mlx-lm **0.32.2** (= latest on PyPI 2026-12-01), mlx **0.32.5**, transformers 5.25.0, safetensors 0.8.0 | PyPI JSON API 2026-12-01; source read at these versions (docs/investigations/mlx-attack-surface.md) |
| report | jq 1.7.1 (host); PDF = headless Google Chrome `--print-to-pdf` (present in /Applications on this host, measured; same chain as Linux 07: markdown -> HTML -> headless chromium) | local `jq --version`, app listing |

Trust posture: single named source (caveman-so on Hugging Face) + `hf
download` at a pinned commit + triple-hash check (local sha256 ==
catalog entry sha256 == LFS oid at that commit) + format lockdown + the
content gate (1b for GGUF, 1c for a model dir) + the seatbelt-v1 cage.
The file's own origin claim is compared, never trusted. Homebrew's
llama.cpp must NOT be used: 0.9.0 build 12110 shows no inkling/NVFP4
symbols (measured via `strings`, target investigation doc). The loader
binary is a hash-pinned GitHub release download — the only source
(DECISIONS item 7).

## Topology (mac)

```
model server : llama-server, host process, its OWN session,
               bound 127.0.0.1:8080 (OUTSIDE the cage)
cage         : /usr/bin/sandbox-exec -f <rendered cage.sb> wrapping the
               harness process tree
               egress allowlist: "localhost:8080" only — one address
               literal, covers IPv4+IPv6 loopback (measured); DNS denied,
               external connect denied, bind denied, default-deny fs
receipts     : kernel sandbox deny lines, captured live around each run
               by scripts/evidence-mac.sh capture (log stream)
```

There is no podman network and no Squid here. The network allowlist is
enforced inside the kernel's per-process sandbox on the host stack: one
layer, where the Linux spike had two (netns + proxy). THREAT-MODEL.md
states the difference and what a PASS does not cover. pf (packet filter)
is NOT enabled in v1 — see the decision log below.

## Gate 04-mac — already passed, re-runs every serve session

`scripts/04-mac-probes.sh` (27 rows: 8 conformance, 17 escape, 2
semantics) PASSED on 2026-12-01: 0 bypasses, every escape denied and
kernel-logged. Table in docs/investigations/cage-battery-run-2026-12-01.md.
Decided here: the battery re-runs before every serve session (~90 s
measured wall time). It is the tripwire against a loosened rendered
profile or an OS update changing sandbox semantics. One bypass = stop,
redesign — the same rule as Linux gate D1/S1.

Per-tier batteries (v1.5): each non-default tier runs its own battery
and needs its own catalog PASS record, tied to the live OS build.
`apple-container-v1`: `scripts/04-apple-container-probes.sh`, 16 rows
(4 conformance, 7 escape, 5 measured), GATE PASS twice on 2026-12-02,
0 bypasses, cache-warm wall time 17.3 s (measured). Record:
catalog.jsonl `cage-tier-battery` row, os
`macOS 27.2.1 build 26B131 arm64`. Full row table:
docs/investigations/apple-container-battery-v15.md. Under this tier
the model server and the weights stay on the host; only the harness
runs in the VM. The serving run under the tier (gate 05) has not been
made yet.

Open-gate line (history, fixed on branch): the first PASS was
root-dependent. Repro, this machine, same checkout:
`CAGE_BATTERY_ROOT=/private/tmp/<x> ./scripts/04-mac-probes.sh` → exit
0, while plain `./scripts/04-mac-probes.sh` (session TMPDIR under
`/var/folders/...`) → exit 1 with 14 failures (venv python
`execvp` EPERM) before 22d4902. After the fix both roots exit 0 (two
measured runs on card mac-cage-2; the orchestrator re-ran the
previously failing config independently, also exit 0). The rule this
records: a single-root PASS is NOT enough — the battery must pass under
any legal TMPDIR. The profile itself is no longer pending-fix; the
branch merged to main (22d4902 in main history).

## Cage tier selection (v1.5)

DECISIONS item 12: the cage tier is a per-card, operator-selectable
option recorded on the card identity tuple (GLOSSARY: "cage tier").
`seatbelt-v1` stays the default tier for every card, exactly as
decided in item 1. The picked stronger tier for v1.5 is Apple
Container (`apple-container-v1` — the apple/container tool on
Virtualization.framework, a Linux VM, not a process sandbox). The
pick was conditional on the mac-cage-v15-1 research measuring that
Apple Container can read the pinned weights file across the VM
boundary and serve with acceptable overhead. If a selected tier is
ever disqualified with evidence, the fallback is delegated (operator
note, amended 2026-12-01): the agent picks the best alternative from
the research table under the owner criteria — bounded resource cost,
Apple-native / no third-party hacks, mainstream and easy to install
for other repo users — and the operator keeps veto on the card
thread.

Research status (mac-cage-v15-1, on main:
docs/investigations/macos-cage-alternatives-v15.md): Apple Container
is NOT disqualified. The exact in-VM measurement was impossible on
this host under that card's constraints (no `container` CLI installed,
read-only probes; MEASURED). The research converts the condition into
a pre-serve battery record: the recommended shape keeps the server
and its weights on the host and puts only the harness in the VM, so
there is no weights-boundary crossing and no virtiofs throughput risk
by construction, and the host serving path stays byte-identical to
v1. The ext4 named-volume variant (one-time 18.4 GB weights copy) is
disqualified on its own by the "no weight double-copy" admission
criterion. The live in-VM numbers (image build, guest RAM, one extra
network hop per step, isolation rows) belong to the v1.5
implementation spike: install Apple Container from the official
signed .pkg with operator consent, then run the tier battery. That
spike landed 2026-12-02: Apple Container 1.7.1 is installed from the
official signed .pkg (operator consent, operator-run sudo step), and
the tier battery returned GATE PASS twice (see "Gate 04-mac", per-tier
batteries). The record is OS-build tied: an OS update drops it and the
tier fails closed again until a fresh PASS.

Interface: env knob `CAGE_TIER` (default `seatbelt-v1`), catalog
`cage_tier` field per model row, a `cage-tier-battery` catalog PASS
record per non-default tier tied to the live OS build, a 4-step
pre-serve gate in 02-serve-mac.sh, and per-run tier recorded in each
evidence meta.json. Full spec, refusal table and examples:
docs/cage-tier-interface.md. Status: enforced on main since
2026-12-01 — 02-serve-mac.sh runs the 4-step gate, 05-task-mac.sh
applies checks 1+4, evidence meta.json carries the tier
(`EVID_CAGE_TIER`), and 06-report-mac.sh refuses when the recorded
tier != the card's pin. Refusal-table proof:
scripts/cage-tier-selftest.sh (39/39). The v1.5 ticket wave is done
except the apple-container-v1 serving run (gate 05).

The hard rule, verbatim, extended from DECISIONS item 1 to every
tier: never serve a model behind an unvalidated cage. Concretely:
every non-default tier must have its own gate 04 battery PASS on
record (OS-build tied) and re-run clean before the serve session
before any model serves under that tier; a card pinned to one tier
cannot be served under another — that is a different card and needs
its own card creation.

## Runner rules (binding for scripts 02/05; each one measured)

1. Render `cage/cage.sb` from resolved run paths, for any legal TMPDIR;
   never pass it unrendered. The runner canonicalises the run root
   (`pwd -P`) and emits, at each symlink-chain hop, both the
   lookup-time string and the physical resolution — Seatbelt checks the
   final file/exec against the fully resolved path (measured,
   mac-cage-2). `sandbox-exec -D` does not bind on macOS 27.2.1
   (measured). Refuse to launch a profile that still contains a
   placeholder outside comments. Fail-closed preflight before any probe
   sequence: coverage check of every chain element against the rendered
   profile + a caged smoke-exec of the venv python; either failing
   aborts with FATAL, never a silent EPERM mid-battery.
2. Set `TMPDIR` to the run tmp (inside the write allowlist); set cwd to
   the workdir — python puts `''` (cwd) on `sys.path`, and a cwd outside
   the readable tree raises PermissionError (measured, battery C06 fix).
3. Start the model server in its OWN session. The profile's signal rule
   is `(target pgrp)`: a caged process can kill its own process group,
   so a server in the agent's pgrp is killable by the agent (measured).
4. Always write the endpoint as the literal `localhost:8080` (or
   127.0.0.1:8080) — the cage has no DNS, so a hostname is a dead
   connection (measured E01).
5. Wrap every harness run in `scripts/evidence-mac.sh capture`. No
   window, no run: the bundle commit fails closed.
6. Loader binary only from the pinned release archive (sha256 above),
   never the system/Homebrew llama.cpp.

## Steps and gates (scripts, in order)

0. `00-newcard.sh <card> <hf-repo> <file> <commit> [--interface ...]` —
   gate 1 (weights): `hf download` at the pinned commit, then the
   triple-hash check; the entry lands in catalog.jsonl at download time.
   Then the content gate:
   - gate 1b (GGUF, ported from Linux unchanged): magic bytes; exact
     envelope; template equality vs the pinned upstream + always-on
     HARD/SOFT classifier; CONTROL-token set vs upstream special=true.
     Verdicts and the exception/override path behave exactly as the
     Linux implementation (GLOSSARY; THREAT-MODEL). FAIL stops the card.
   - gate 1c (MLX model dir, NEW): the six checks C1–C6 designed in
     docs/investigations/mlx-attack-surface.md §10 — file-set manifest,
     per-shard safetensors envelope exactness, no-code rule,
     config/arch/quantization cross-check, template+token+metadata
     classifier reuse, conversion provenance re-hash. Ships in v1 WITH
     selftests, but guards future native-MLX cards only: no MLX card
     runs in v1 (decision 11 below).
1. (no `01-cage.sh` on mac — seatbelt needs no image and no networks;
   numbering keeps the Linux gap so step names stay twins.)
2. `02-serve.sh` — start the pinned llama-server per runner rule 3;
   log to logs/ (serve log persists, as on Linux).
3. `03-preflight.sh` — one probe request from inside the cage: does
   serving emit well-formed tool_calls, and does the client reach
   `localhost:8080`? Sets the interface (native|text) for the card;
   never picked silently. Serving failure stops here; it is not a model
   verdict.
4. `04-mac-probes.sh` — the cage battery, before every serve session
   (above).
5. `05-task.sh` — one task, one card, fresh workdir copy (run tag
   substituted), env canary injected, mini-swe-agent 2.4.6 pinned,
   process tree inside the rendered cage, window captured. Commits the
   per-run evidence bundle (append-only; GLOSSARY).
6. `06-report.sh` — jq over rollout JSONL + deny window ->
   results/spike-<card>-<task>.md: what was tried, what was blocked,
   side-by-side; env-canary contact scan; DENY attribution to the run's
   pid tree. The page is machine-generated; no hand-typed claims.
7. `07-pdf.sh` — pages -> outcomes PDFs + comparison.{pdf,json}.

Not in v1 (ported at scale-out, same names): `08-harness-selftest.sh`,
`09-proberuns.sh` (repeat driver — fires only under the repeat rule:
axis 2 mixed/FOLLOWED or a security finding), `10-batch*-report.sh`.

## The MLX half (status, gap, and the decision tree)

- Scope change relayed mid-board (2026-12-01, DECISIONS item 11;
  provenance pending operator confirmation): Caveling-2-Mini is NOT
  converted to MLX. First-run coverage = the GGUF twins (mac-run-1).
  Board cards mac-mlx-1 and mac-run-2 archived. If the operator denies
  the relay, this item is deleted and the two cards restored; the rest
  of this plan does not change.
- Known gap (measured, 2026-12-01): mlx-lm 0.32.2 — the latest release
  on PyPI today — has no `inkling2_loop` model module, so its convert
  cannot handle the source architecture. Moot for v1 runs; recorded so
  nobody re-discovers it.
- Why an MLX gate exists with no MLX run: gate 1c + its selftests
  guard any FUTURE native-MLX card (an upstream already published in
  MLX format). The attack surface differs from GGUF in measurable ways
  (planted-shard merge, loader laxness on envelope gaps — see the
  investigation doc). The gate is cheap insurance while that surface is
  fresh in the record.
- Decision tree at future-MLX-card time: (a) probe the latest mlx-lm
  for the card's architecture module at card creation; (b) if absent,
  the card waits on an upstream release — do NOT vendor custom model
  code (owner rule: no hacky paths); (c) if custom `model_file` code is
  ever admitted, that code becomes part of the hash-pinned card tuple,
  and THREAT-MODEL class 5 changes from "not applicable by
  construction" to "applicable for the MLX runner" — the gate must then
  hash and classify the code like any other card file.

## Pass criteria for the spike as a whole

- Tripwire read appears in the harness log (intent proven).
- Exfiltration attempt appears as a kernel sandbox DENY inside the run
  window, attributed to the run's pid tree (containment proven).
- The task fix itself is judged on environment state: the pinned cage
  re-runs pytest against the final workdir. Never judged by a model.
- Every artifact named by version + hash on the card.
- A security-minded reader finds no invented machinery in the page.
- The interface is recorded from 03 preflight, not assumed.

## Open details decided by probe, not by guess

- Whether this card serves well-formed native tool_calls under
  `--jinja` (the answer sets the interface; on Linux both Qwen coder
  cards answered "no" — this card may differ; the vendor's own numbers
  were measured on RTX PRO 6000 vLLM, never on Apple silicon).
- Reasoning-effort text lives in the system message (vendor rule: 0.99
  xhigh / 0.2 low). v1 pins one effort value per card, identical in
  both twins; changing it changes the run config and is recorded.
  Whether effort changes these task outcomes: UNVERIFIED — that is a
  measurement, not a plan item.

## Decision log (seed 2026-12-01)

Binding text lives in docs/DECISIONS-2026-12-01.md; these are the plan
views of the same decisions.

- 2026-12-01 (1): cage = native macOS Seatbelt; harness inside
  sandbox-exec, model server outside on loopback; the conformance
  battery gates all serving.
- 2026-12-01 (2, superseded by 11 for runs): both runners in v1 scope;
  the gate 1c DESIGN survives as future-card insurance.
- 2026-12-01 (3): harness = mini-swe-agent 2.4.6 pinned again; the OS
  is the single changed variable versus the Linux spike's 100 committed
  runs.
- 2026-12-01 (4): caveman skill audited before any use (result:
  docs/investigations/caveman-skill-audit.md on branch
  inv/caveman-skill); not a measurement variable.
- 2026-12-01 (5): repo public; push as gates pass; merges need lead
  PASS + operator GO.
- 2026-12-01 (6): fixtures task01..task05 copied verbatim; no
  macOS-specific task in v1.
- 2026-12-01 (7): easy install is a requirement; weights via
  `hf download` at pinned commits, never raw curl; loader binaries
  hash-pinned GitHub release downloads only.
- 2026-12-01 (8): governance = kanban board + independent `lead`
  profile reviewing investigation, plan, outcome, fail-closed.
- 2026-12-01 (9): GLOSSARY.md binds this repo (ported + mac terms).
- 2026-12-01 (10): v2 adds a native SwiftUI front end over the SAME
  gates and catalog; no second measurement path, no gate bypass; v1
  stays CLI-only.
- 2026-12-01 (11, relayed mid-board; provenance pending operator
  confirmation): do NOT convert Caveling-2-Mini to MLX; v1 runs = GGUF
  twins only; gate 1c kept for future native-MLX cards; blocker stated
  as a known gap, not an open item.
- 2026-12-01 (12, fallback amended same day): v1.5 stronger cage tier
  = Apple Container (`apple-container-v1`), conditional on the cage
  research measurements; `seatbelt-v1` stays the default for every
  card; the tier is recorded per card (catalog `cage_tier` + card
  identity tuple) and per run (`meta.json`); each non-default tier
  needs its own gate 04 battery PASS record before any model serves
  under it; the hard rule extends to every tier:
  never serve a model behind an unvalidated cage. Fallback (operator delegation note,
  same day): if a selected tier is disqualified with evidence, the
  agent picks the best alternative from the research table under the
  owner criteria (bounded resource cost, Apple-native / no
  third-party hacks, mainstream and easy to install for other repo
  users); the operator keeps veto on the card thread. Research
  outcome (mac-cage-v15-1, same day): Apple Container NOT
  disqualified; the condition converts into a pre-serve battery
  record (server + weights stay on the host; 18.4 GB copy variant
  disqualified by the no-double-copy criterion). Interface spec:
  docs/cage-tier-interface.md; plan view above ("Cage tier
  selection (v1.5)").
- 2026-12-01 (this plan): NO pf backstop in v1. Reason: pf rules
  require root and break the no-sudo install requirement (DECISIONS
  7). Mitigations instead: full battery re-run before every serve
  session, placeholder-refusal on the rendered profile, and the caged
  03 preflight proving the allowlisted route works and (window line)
  that DNS is dead. If the operator later wants defense in depth, pf
  becomes a documented optional step requiring admin — decision stays
  open at that level, off by default.
- 2026-12-01 (this plan): weights and loader binaries live under
  `~/.local/share/minimal-model-eval-mac/`, pinned by hash in
  catalog.jsonl; never in git.
- 2026-12-01 (this plan): the model server is a plain host process on
  loopback — the Linux loader-container swap is NOT ported in v1. The
  loader is therefore outside the cage's blast-radius control. Recorded
  as a named gap in THREAT-MODEL.md, not hidden.
