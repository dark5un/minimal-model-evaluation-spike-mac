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
