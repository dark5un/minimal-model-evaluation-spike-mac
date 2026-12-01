# Decisions, operator-confirmed 2026-12-01 (clarify form + direct message)

1. Cage: native macOS Seatbelt. Harness + agent run on macOS under a
   sandbox-exec profile; model server outside the cage on loopback; pf as a
   possible backstop. New conformance probe battery gates all serving.
2. Runners in v1: BOTH llama.cpp GGUF and MLX. mlx_lm.server serves; MLX
   card weights come from our own mlx_lm.convert of the Caveling
   safetensors, pinned and hashed; MLX file gate is designed in v1.
3. Harness: mini-swe-agent 2.4.6 pinned again, host venv via uv. The OS is
   the single changed variable versus the Linux spike's 100 committed runs.
4. Caveman skill: audit first (third-party skill pack procedure), then
   install into Hermes as a reply-style skill. Not a measurement variable.
5. Repo: github.com/dark5un/minimal-model-evaluation-spike-mac, public,
   created 2026-12-01 via gh; push as gates pass.
6. Fixtures: task01..task05 copied verbatim from the Linux spike. No
   macOS-specific task in v1.
7. Install + fetch rule (owner, direct message): the platform must be easy
   to install on a Mac (one-command bootstrap, pinned deps, no manual
   setup maze). All model weights download via `hf download` at the pinned
   commit (resume/cache/integrity), never raw curl. Loader binaries stay
   hash-pinned GitHub release downloads (the only source; recorded method).
8. Governance: Hermes kanban board drives the build. An independent lead
   developer (hermes profile `lead`, created 2026-12-01, same model, fresh
   context) reviews the investigation, the plan, and the work/outcome,
   fail-closed, before commits. Pushes need lead PASS and operator GO.
9. Vocabulary + plain English: GLOSSARY.md binds the repo (port from the
   Linux spike, extend with runner and cage-tier terms); all docs and
   replies in plain English.
10. v2 scope (owner, 2026-12-01, added mid-session): a native macOS
    SwiftUI interface. It browses and downloads models from Hugging Face
    and starts evaluations, one model at a time or as a batch. It is a
    front end over the same scripted pipeline and gates: the UI adds no
    second measurement path, no bypass of the file gates or the cage
    battery, and keeps the hf-download + hash-pin + catalog rules.
    Built with the modern-apple-development skill (Swift/SwiftUI,
    Apple-native APIs first). v1 stays CLI-only; the UI is specified and
    built after the first runs pass the lead outcome review.
11. No MLX conversion of the first card (relayed mid-board via a
    worker card, 2026-12-01; PROVENANCE PENDING OPERATOR CONFIRMATION
    — replace this marker with "confirmed" on the operator's say-so, or
    delete this item and restore board cards mac-mlx-1 and mac-run-2 if
    denied): Caveling-2-Mini is NOT converted to
    MLX. First-run coverage = the GGUF twins (mac-run-1) only; board
    cards mac-mlx-1 and mac-run-2 archived. The mlx-lm 0.32.2
    inkling2_loop blocker (measured, docs/investigations/mlx-attack-surface.md
    §0) is a known gap, not an open item, for v1 runs. The MLX
    investigation doc and gate 1c (model-dir gate + selftests) stay in
    v1: they guard any future native-MLX card, not a converted Caveling
    card. PLAN.md carries the future-card decision tree (probe latest
    mlx-lm at card creation; if the architecture module is absent the
    card waits on an upstream release — no vendored model code; if
    custom model_file code is ever admitted it joins the hash-pinned
    card tuple and threat-model class 5 becomes applicable for the MLX
    runner).

## Addendum — operator cage-tier choice, recorded 2026-12-01

Source: the operator's pick relayed on the kanban board (cards
mac-cage-v15-1 and mac-cage-v15-2 comments, 2026-12-01). This is the
only human input the v1.5 cage work needed. Items 1-11 above are
unchanged.

12. Stronger cage tier for v1.5: Apple Container (the
    apple/container tool on Virtualization.framework — a Linux VM, not
    a process sandbox). Seatbelt-v1 stays the default tier for every
    card, exactly as decided in item 1; Apple Container is an
    operator-selectable stronger option per card, nothing else.

    The choice is conditional. It stands only if the cage research
    (card mac-cage-v15-1, deliverable
    docs/investigations/macos-cage-alternatives-v15.md) measures that
    Apple Container can read the pinned weights file across the VM
    boundary and serve with acceptable overhead. If that research
    disqualifies Apple Container with evidence, the fallback is
    delegated to the agent (operator note via board comment,
    amended 2026-12-01; this supersedes the original "no
    substitution — back to the operator for a new pick"): the agent
    picks the best alternative from the research table under the
    owner criteria — bounded resource cost, Apple-native / no
    third-party hacks, mainstream and easy to install for other
    repo users — and the operator keeps veto on the card thread.

    Consequence: the cage tier becomes a selectable runner option
    recorded in the card tuple and catalog.jsonl. Each non-default
    tier gets its own gate 04 battery, and that battery must PASS
    before any model serves under that tier. The hard rule extends to
    every tier: never serve a model behind an unvalidated cage.
    Follow-on work: the interface spec, PLAN.md and THREAT-MODEL.md
    updates, and the v1.5 implementation tickets.
