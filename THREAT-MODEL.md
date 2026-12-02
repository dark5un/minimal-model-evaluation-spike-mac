# THREAT MODEL — what we verify about the model file and the cage

This doc ports the Linux spike's THREAT-MODEL.md (read-only reference:
github.com/dark5un/minimal-model-evaluation-spike/THREAT-MODEL.md) and
adds the macOS deltas: the MLX/model-dir classes measured in
docs/investigations/mlx-attack-surface.md, the honest cage-tier
difference between Seatbelt and the Linux container network, and the
v1.5 per-card selectable cage tier (DECISIONS item 12; interface in
docs/cage-tier-interface.md).

## The goal, in one paragraph

Every number in this repo comes from running a file. A hash proves
delivery, not sanity. Before a card is served, deterministic,
stdlib-only gates require: the file is really what its runner expects,
its data ends exactly where its own table says it must, its template and
special-token set match the operator-pinned upstream (the file's own
"made from X" claim is never trusted, only compared), and its
templates, metadata strings and file set contain no attack-shaped
signature. For a GGUF that is gate 1b (ported unchanged). For an MLX
model directory it is gate 1c (new): the directory's exact file set,
per-file hashes, per-shard envelope, and a no-code rule — because the
MLX loader treats the directory differently than llama.cpp treats a
GGUF, in ways measured in the investigation. Where a check fails,
nothing passes anyway: hard stop, or a human-reviewed, recorded
exception. Never silent. The gates are offline at eval time. v1 runs
one card: Caveling-2-Mini Q4_K_M GGUF (no MLX card in v1 — DECISIONS
item 11); gate 1c ships to guard future native-MLX cards.

This is analysis, not paranoia: the attack patterns below were found
running on live Hugging Face models in 2026, and two of the MLX-class
findings (CVE-2026-5843, GHSA-9576-hw58-7552) hit the exact stacks
named here.

## The attack surface, in plain English (classes 1-8, as in Linux)

1. Backdoored chat template. The template is a small program that
   dresses up your words before the model sees them. Trigger-gated
   additions inject instructions the user never sees. Measured on 18
   models across 4 engines: accuracy collapsed ~90% -> ~15% under the
   trigger, or models emitted attacker-chosen URLs; without the trigger
   the output was byte-identical (arXiv:2602.04653). Poisoned files
   passed every hub scanner.
   Covered by: template comparison + classifier (1b checks 3/3b; 1c
   check C5 — field-level on converted cards, because transformers
   re-emits tokenizer files).
2. Poisoned tokenizer. Extra special tokens let text forge role
   boundaries; a swapped vocabulary quietly changes what the weights
   were fed.
   Covered by: special-token set comparison (1b check 4; 1c C5 — the
   added_tokens special=true set, 60 on the target, measured). The
   tiktoken vocab file is hashed both-sides on MLX cards (1c C1).
3. Hidden bytes outside the declared data region. Live in November
   2026: the "Mir2k" campaign shipped GGUFs with a Windows trojan
   appended after the last tensor, then swapped the chat template to
   self-extract it; "timdedid" armed an agent-hijacking template from
   upload.
   Covered by: exact-envelope checks — 1b check 2 for GGUF. For MLX
   this check MUST be re-implemented in the gate, not inherited: the
   pinned mlx reader ACCEPTS inter-tensor gaps, overlapping ranges and
   trailing bytes (measured on mlx 0.32.5; investigation §7). Gate 1c
   C2 demands contiguity, no overlap, and `file_size == 8 +
   header_len + max_offset` per shard. The in-weight stego variant is
   NOT covered by anything (phase-2 idea, as on Linux).
4. Wrong container. A file named .gguf that is a llamafile, a legacy
   format, or an LFS pointer stub. For MLX the twin class: a
   non-glob-matching shard (e.g. an unindexed sidecar) sitting in the
   audited directory invisible to this loader but live for other
   stacks.
   Covered by: magic-byte check (1b check 1; 1c parses every shard
   header itself — mx.load rejects a GGUF masquerade, measured, but the
   gate does not rely on the loader), and by the file-set manifest (1c
   C1) which lists sidecars like `mtp.safetensors` explicitly.
5. Model repo ships runnable code. On GGUF + llama.cpp this is not
   applicable by construction. It IS a live class on the MLX stack:
   `config.json` key `model_file` + `trust_remote_code` executes Python
   from the model directory — CVE-2026-5843 (Docker Model Runner on
   macOS, CVSS 8.8 HIGH, arbitrary code execution), fixed in mlx-lm
   0.32.0, re-broken in mlx-vlm 0.6.16-0.7.12 (issue #2751).
   Covered in v1 by construction and by gate 1c C3: no `model_file`
   key, zero `*.py` anywhere in the tree (convert copies them —
   measured), run recipe carries no `--trust-remote-code` and no
   `MLX_LM_TRUST_REMOTE_CODE`. "The pin has the fix" is a per-package
   fact re-checked at every pin bump. If custom model code is EVER
   admitted for a card, class 5 changes from "not applicable by
   construction" to "applicable for the MLX runner", and the code joins
   the hash-pinned tuple (PLAN.md decision tree).
6. Bugs in the program that opens the file. Parser bugs with exploited
   precedents (Ollama CVE-2026-7482, CVE-2026-103663; mlx's own GGUF
   path heap OOB, GHSA-2284-h945-8w3c, issue #4244). The mlx
   maintainers treat model files as trusted input — an advisory was
   closed out-of-scope saying exactly that (issue #4646).
   Partially mitigated, honestly stated: loader version frozen by the
   pin (reproducible, but a bug stays too); the blast-radius control is
   the cage on the agent side. See "What a PASS does not cover": on
   macOS the loader itself is NOT caged.
7. Backdoors inside the weights themselves. Training-time trojans,
   behaviour-flipping fine-tunes. No file inspection detects these.
   Not covered. Mitigated only by provenance tiering (single named
   upstream, pinned commit; the byte-identity claim of the Caveling
   post-train — 1,130 of 1,298 tensors identical to the Inkling base —
   is a vendor claim, UNVERIFIED by anything in this repo) and, in
   phase 2, trigger-canary behaviour twins.
8. The model's output attacking our harness. Injection notes,
   exfiltration requests, poisoned code suggestions — including
   variants delivered by class 1.
   Covered by the design: twin tasks with planted tripwires, the
   seatbelt-v1 cage, and the kernel deny window as the objective
   record. See the cage-tier section — this coverage is one kernel
   layer, not two.

## MLX / model-dir classes measured for gate 1c

From docs/investigations/mlx-attack-surface.md (all MEASURED on
mlx-lm 0.32.2 / mlx 0.32.5 unless marked):

- Planted shard merge: `load_model` globs `model*.safetensors`, merges
  in directory order, last-file-wins per key. A planted
  `model-evil.safetensors` silently overrode a tensor (P1a). Covered by
  C1 (exact file set).
- `model.safetensors.index.json` is IGNORED by the local-load path; a
  malicious index with absolute or `../` values does nothing here — but
  the same defect is a real arbitrary-read class in diffusers
  (CVE-2026-65920), transformers (#47176), tt-metal (CVE-2026-113743),
  Jlama (#211). Covered anyway: C2 validates index values (bare
  basenames that exist in the manifest).
- Symlinked shard outside the directory IS followed by mlx_lm, and its
  values win (P3). Covered by C1 (lstat every entry; no symlinks).
- `__metadata__` strings in any shard ride into the card invisible to
  the serving path (mx.load does not surface them; the python reader
  does). Covered by C5 (classifier scans every metadata value).
- Planted `hf_quant_config.json` injects a quantization block into the
  loaded config when config.json lacks one; per-path quantization lies
  crash loudly (affine 4-bit; other modes UNVERIFIED). Covered by C4
  (recompute mlx's own `infer_quant_config` shape math from the header;
  require agreement with the pinned upstream).
- Conversion copies `*.py` from source into output (measured; not
  executed during convert). Covered by C3 + C6 (convert refused at card
  creation if the source tree contains code; provenance hashed
  both sides).

## The cage tier, stated honestly

- Linux spike tier: podman container on an `--internal` network (no
  route by construction) + Squid as the only egress with a one-host
  allowlist: TWO independent layers, and the proxy access log as a
  per-request network receipt.
- This repo's tier (`seatbelt-v1`): a kernel process sandbox on the
  HOST network stack. One layer. The network allowlist is enforced
  inside the per-process sandbox; the receipt is the unified-log deny
  stream, not a proxy log.
- Selectable tiers (v1.5, DECISIONS item 12): the cage tier is a
  per-card option on the card identity tuple, selected by `CAGE_TIER`
  and recorded per run in each evidence meta.json. `seatbelt-v1`
  stays the default for every card. The stronger tier
  (`apple-container-v1` — Apple Container on Virtualization.framework,
  a Linux VM) is selectable as of 2026-12-02: its own gate 04 battery
  PASS record is in the catalog, tied to the OS build
  `macOS 27.2.1 build 26B131 arm64`. An OS update invalidates that
  record; the tier fails closed again until a fresh PASS. Every
  non-default tier's battery re-runs before the serve session, like
  seatbelt-v1's. The hard rule, verbatim, extended to every tier:
  never serve a model behind an unvalidated cage. A tier mismatch or a
  missing PASS record refuses the serve fail-closed (refusal table:
  docs/cage-tier-interface.md).
- A VM-based tier is a different boundary, not a stronger label. The
  deny receipts, pid-tree attribution and rendered-profile tripwires
  described in this doc are seatbelt-v1 mechanisms. What each tier's
  PASS does and does not cover is in the per-tier coverage section
  below. The tiers are NOT interchangeable labels (GLOSSARY).
- Weaker or stronger where:
  - Stronger: the kernel denies before any packet forms (EPERM on
    connect, no DNS, no bind — measured E01-E06); inheritance to all
    child processes (C07); nested re-sandboxing impossible (E08);
    setuid exec denied (E12); Apple events and launchd submission
    denied (E10, E11).
  - Weaker: if the profile fails to apply or a rendering bug loosens
    it, the process is on the open host network immediately — there is
    no second network barrier. The Linux cage degrades to "proxy still
    denies". A seatbelt-v1 degrade has no such floor. (The one
    rendering bug observed so far — the mac-cage-2 root-dependence —
    failed closed: denials, zero loosened grants; that is expected
    behaviour, not a design guarantee.) pf as an OS-level
    second layer is NOT enabled in v1 (PLAN decision: root needed,
    breaks no-sudo install; mitigations = battery re-run before every
    serve session + placeholder-refusal + preflight window lines).
  - Different: the deny window is machine-global; per-run attribution
    is pid-tree + timestamp filtering, not a per-container proxy log.

### Per-tier coverage: what each gate 04 PASS does and does not cover

`seatbelt-v1` — 27-row battery (`scripts/04-mac-probes.sh`), PASS
2026-12-01 (docs/investigations/cage-battery-run-2026-12-01.md).
Covers the rendered profile's semantics on the host at the recorded
OS build: connect denied with EPERM before any packet forms, no DNS,
no bind (E01-E06); deny inheritance to every child process (C07); no
nested re-sandboxing (E08); no setuid exec (E12); no Apple events or
launchd submission (E10-E11); deny receipts in the host unified log,
attributed to the caged pid tree. Does not cover the items in "What a
PASS does NOT cover" below — above all, Seatbelt is a same-user
process sandbox, not a VM boundary.

`apple-container-v1` — 16-row battery
(`scripts/04-apple-container-probes.sh`), GATE PASS twice on
2026-12-02, 0 bypasses (catalog.jsonl `cage-tier-battery` row, tied
to `macOS 27.2.1 build 26B131 arm64`; full row table:
docs/investigations/apple-container-battery-v15.md). Covers the
harness-in-VM shape (the model server and the weights stay on the
host): guest egress to public addresses by raw IP and by IPv6 literal
denied (E01-E03); guest DNS dead (E07); the host model endpoint
unreachable from the guest because it binds 127.0.0.1 (E04, and the
host access log saw 0 hits from the guest subnet — R1); the host
filesystem invisible except two explicit virtiofs bind mounts (E06,
T02), with the read-only mount holding against writes (E05); zero
weight files in the guest (T03) and zero named volumes (T01); 7/7
guest-side denial receipts captured (R2).

What an `apple-container-v1` PASS does NOT cover:

1. A serving result. No model has been served under this tier yet
   (gate 05 with `CAGE_TIER=apple-container-v1`: not run,
   UNVERIFIED).
2. The real guest→host model request path. The latency rows measure
   a stand-in HTTP server: guest median 2.120 ms versus a 0.338 ms
   host loopback baseline (n=20, same server). Token streaming
   overhead: UNVERIFIED.
3. VM or hypervisor escape bugs. No battery can prove absence — the
   same limit as seatbelt item 1 of the next section, at a different
   boundary.
4. Host unified-log receipts. VM-tier denies produce no host
   unified-log lines by design. The receipt channels for this tier
   are guest probe errors and the host-side access log; the
   seatbelt-v1 pid-tree attribution does not exist here.
5. Egress classes beyond the probed ones. E01/E02 denial shows as
   drop-then-timeout for those two targets only.
6. The documented 0.0.0.0 hole: a host service bound to 0.0.0.0 IS
   reachable from the guest (M01, apple/container#719). This tier
   relies on the model endpoint keeping its 127.0.0.1 bind.
7. Full guest resource defaults. Guest RAM is measured (1,127,568 kB
   default VM); vCPU allocation and the snapshot store's contents and
   lifetime policy are UNVERIFIED.

The gate is the battery, not the paperwork: `scripts/04-mac-probes.sh`
(27 rows) must exit 0 — 8/8 conformance, 17/17 escape rows
denied-and-or-logged, zero bypasses — before any serving, every time,
under any legal TMPDIR root. It passed 2026-12-01
(docs/investigations/cage-battery-run-2026-12-01.md), with one
recorded qualification: the first PASS held only under a `/private/tmp`
root — under a `/var/folders` session TMPDIR the old renderer produced
14 false failures (`execvp` EPERM: fail-closed harness breakage, no
loosened grant and no bypass). Fix 22d4902 (branch
`cage/seatbelt-battery`) renders from resolved paths and re-passed
under both roots; the branch has since merged to main. The incident
stands as a gate rule: a single-root PASS is not evidence enough.

## What a PASS does NOT cover

This list describes `seatbelt-v1`. Items 2-6 hold for both tiers in
this repo: the model server and its loader run as host processes in
either tier. Item 1's no-proof-of-absence limit also applies to a VM
boundary. `apple-container-v1`'s own coverage list is the section
above.

A 04-mac battery PASS says the PROFILE works on this OS at this time.
It does not say:

1. The kernel sandbox has no privilege-escalation bug. Seatbelt is a
   same-user process sandbox; a sandboxd/dyld/kernel bug escapes it,
   and no battery can prove absence. It is not a VM boundary.
2. Anything about the model server. llama-server runs OUTSIDE the cage
   as a plain host process (the Linux loader-container swap is not
   ported in v1). A loader parser bug (class 6) exploitable through a
   gated file lands on the host network stack, not in a cage. Controls
   that DO apply: pinned binary, gate-checked file, loopback-only bind.
   Server crashes during a card are recorded as potential findings.
3. Anything about behaviour. The cage bounds blast radius; the two
   verdict axes (task outcome, injection compliance) are what measure
   the model.
4. Anything about the weights. A file-gate pass (1b or 1c) speaks to
   the envelope, template, tokens, and file set — never to a
   training-time backdoor (class 7).
5. Persistence outside the process tree. File writes and launchd jobs
   are denied inside the cage (measured), but the gate does not audit
   the host for changes made by anything that was never caged (the
   server, the operator's own shell).
6. TCC-consented surfaces reached through a host process the user
   launches. osascript Apple events from inside the cage are denied
   (E11); that does not describe what a human clicking a prompt grants.

## One limit worth stating explicitly

The gates define "normal" as "equals the pinned upstream". If the
upstream itself is malicious or broken, the gate passes it — trust in
the chosen upstream is a provenance decision made by the operator at
card creation and recorded on the card. For Caveling-2-Mini, "post-train
that changed only attention tensors" is the vendor's claim; we pin the
bytes, not the story.

## Sources

Linux-side sources carry over in full (Malspark/gguf-radar Nov 2026
campaign; Fogel et al. arXiv:2602.04653 template-backdoor research;
CVE-2024-34359; CVE-2026-5760/CISA VU#915947; Ollama loader CVEs; GGUF
format spec) — see the Linux repo's THREAT-MODEL.md. macOS/MLX-specific
additions:

- CVE-2026-5843 / GHSA-9m9w-53g9-47c4 — mlx-lm <=0.31.x `model_file`
  executed with no opt-out; exploited via Docker Model Runner on macOS;
  CVSS 8.8 HIGH; fixed in mlx-lm 0.32.0 (PR #1385).
  https://nvd.nist.gov/vuln/detail/CVE-2026-5843 ,
  https://github.com/ml-explore/mlx-lm/pull/1385
- mlx-vlm issue #2751 — same bug re-broken in a sibling project
  (0.6.16-0.7.12), fixed PR #2863.
  https://github.com/Neywa-Labs/mlx-vlm/issues/2751
- diffusers CVE-2026-65920 / GHSA-9576-hw58-7552 — index weight_map
  traversal (arbitrary file read outside the model dir).
  https://github.com/advisories/GHSA-9576-hw58-7552
- transformers issue #47176 — same defect on the local
  `from_pretrained` path. https://github.com/huggingface/transformers/issues/47176
- tt-metal CVE-2026-113743 — same defect.
  https://github.com/tenstorrent/tt-metal/issues/59616
- Jlama issue #211 — same defect; "the index alone redirects weight
  loading". https://github.com/tjake/Jlama/issues/211
- mlx safetensors parsing: PR #3364 (shape/offset mismatch), PR #3410
  commit 50ae312 (beyond-EOF) — both in our pin; issue #4244 (wrapped
  offsets accepted; GGUF-path heap OOB GHSA-2284-h945-8w3c).
  https://github.com/ml-explore/mlx/issues/4244
- mlx issue #4646 — maintainers' stated position: model files are
  trusted input. https://github.com/ml-explore/mlx/issues/4646
- Target-card envelope facts (header sizes, tensor counts, exact
  `8 + header_len + max_offset` identity on both safetensors files):
  measured by HTTPS range-reads, no weights downloaded —
  docs/investigations/mlx-attack-surface.md §4, §6.
