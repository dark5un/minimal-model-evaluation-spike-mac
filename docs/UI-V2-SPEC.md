# UI v2 spec — native macOS SwiftUI front end

Status: specification for lead review. No implementation cards start until
the lead passes this spec and the owner answers section 15.
Base: `main` @ 1e5022a (2026-12-01, after the cage/v15-gate merge). Owner decision:
docs/DECISIONS-2026-12-01.md item 10. Kanban card: t_baa8b496.
Vocabulary: every term here carries its GLOSSARY.md meaning (card, runner,
cage tier, interface, gate, evidence bundle, catalog.jsonl, twin, the two
axes, trust tier).

## 1. What the app is

One native macOS app with three verbs, exactly the owner's intent:

- browse models on Hugging Face,
- download a model as a card (pinned commit, hash-verified into the
  catalog),
- start evaluations — one by one, or as a batch.

The app is a front end over `scripts/`. Every action maps to one script
invocation. All measurement, gating and download logic stays in the
scripts; the app only starts them, streams their output, and renders the
evidence they leave on disk.

v1 stays CLI-only. The app ships after it.

## 2. Hard rules

These bind the implementation. Each one is testable as written.

1. Front end only. Every gate runs through the same scripts: 1b/1c file
   gates, the 04-mac cage battery, 03 preflight, 05 task runs, evidence
   bundles, the append-only catalog.jsonl. The app contains no check, no
   verdict computation, and no re-derivation of any gate result. Where a
   number appears in the UI, it is read from a script-produced artifact
   (catalog row, meta.json, page) and pointed at its file.
2. No skip path. The app has no "run anyway" control. A failed or missing
   gate stops the UI sequence exactly as it stops the CLI.
3. Downloads go through the pinned hf CLI — the `hf` entry point of
   huggingface_hub 2.5.0 in the bootstrap venv — at a pinned model-repo
   commit, and only through the card-creation script (section 6). The
   triple-hash discipline holds: local sha256 == catalog model-row sha256
   == LFS oid at the pinned commit.
4. Batch mode wraps the resumable run-batch loop (section 8): per-card
   progress and stop-on-first-failure semantics, identical to the CLI.
5. The two verdict axes and the gate-history columns are the primary
   table view (section 9). Pages and PDFs are drill-downs. The numbers
   live in the same evidence chain either way.
6. Install stays one command. The app's runtime dependency set is exactly
   what scripts/bootstrap.sh installs, plus nothing. The app adds no
   service, no daemon, no database, and no third-party runtime package.
7. Queue and batch state persist in catalog.jsonl (append-only), never in
   a private app store, so CLI and UI always read one state. The app keeps
   only window/UI preferences (UserDefaults).

## 3. Pipeline state today, and the prerequisites

Verified against `main` @ 1e5022a (2026-12-01; `git log --all` checked):

| script | on main | note |
|---|---|---|
| scripts/bootstrap.sh | yes | one-command install; emits the READY line |
| scripts/00-newcard.sh | NO | README documents its interface; no branch has the file. Gate 1 (hf download + triple hash) + 1b/1c admission. |
| scripts/02-serve-mac.sh | yes | battery first, then serve |
| scripts/03-preflight-mac.sh | yes | sets the interface, never silently |
| scripts/04-mac-probes.sh | yes | seatbelt-v1 battery; 27 probes (measured in the t_ef5ec18e outcome review; stale doc counts are being fixed under t_eff30eef) |
| scripts/05-task-mac.sh | yes | one run, fresh cage, bundle commit |
| scripts/06-report-mac.sh | yes | machine-generated page |
| scripts/07-pdf.sh | NO | PLAN step 7; not yet ported to mac |
| batch driver (Linux 09/10 names) | NO | PLAN: "ported at scale-out, same names" |
| scripts/1b-file-gate.sh, 1c-dir-gate.sh | yes | called by 00-newcard |

Consequence: three pipeline scripts are prerequisites for the app
(00-newcard, the batch driver, and 07-pdf for the PDF drill-down). They
are scripts work, not app work: one implementation serves CLI and UI. The
"download" and "batch" verbs cannot ship before UI-0 and UI-1
(section 14). Until 07 ships, the PDF control is absent from the UI — not
a stub, not a second implementation.

Catalog today: 8 rows; kinds `model` (3), `file-gate` (2), `loader`,
`harness`, `host`. Reference row (measured):
`caveling-2-mini-q4_k_m`, file `Caveling-2-Mini-Q4_K_M.gguf`,
18,398,579,616 B, sha256 `aab63d16dac4…`, commit `ec4b4b41…`, weights at
`~/.local/share/minimal-model-eval-mac/models/` (never in git).

## 4. Invocation contract

Verified by reading the scripts at 1e5022a. The app shells out with these
exact knobs — it never invents others.

| script | required inputs | outputs the app reads afterwards |
|---|---|---|
| 00-newcard.sh `<card> <hf-repo> <file> <commit> [--interface …]` (form per PLAN.md "Steps and gates" step 0, PLAN.md:160; the README example shows only the positional form; file pending UI-0) | card token, repo, file, pinned commit | new `model` + `file-gate` catalog rows; gate evidence JSON |
| 02-serve-mac.sh | env `CARD` (hard requirement in the script); `MODEL_ID` defaults to card; `CAGE_TIER` from the catalog model row `cage_tier` (absent == seatbelt-v1, docs/cage-tier-interface.md §4a; validated by `cage_validate_tier` against the compiled `CAGE_TIERS_ALLOWED` in scripts/cage-mac.sh; a non-default tier also requires its tier-battery row and a `cage_check_pin` match) | serve log `logs/llama-server-<alias>.log`; battery result line |
| 03-preflight-mac.sh | `CARD` | `logs/03-preflight-*-<CARD>` trio; the interface decision record |
| 04-mac-probes.sh | run by 02 automatically | battery PASS/FAIL with recorded reason |
| 05-task-mac.sh | `CARD`, `IFACE` (from the 03 record), `T` (arg1 = taskNN), plus tuple pins `MODEL_ID`, `EFFORT`, `RUN`; `CAGE_TIER` (same catalog read as 02; lands in meta.json `cage` via `EVID_CAGE_TIER`) | committed bundle `results/evidence/<key>/runN/` incl. meta.json (sha pins, run tag, observed_pids, cage tier) |
| 06-report-mac.sh | `CARD`, `T`; `RUN` for per-run page | `results/spike-<key>.md` (canonical) or the page inside the bundle |

Pins the app must not pick silently:
- `IFACE` comes from the 03 record (GLOSSARY "interface").
- `EFFORT` is a card-tuple pin (mac-run-1 pinned 0.99 = xhigh). The
  per-card effort value must be recorded by the card-creation script in
  the catalog `model` row (asked of UI-0); the UI reads it. A missing pin
  stops the wizard with a "pin it at the CLI first" message.
- `RUN` stays "next free number" (the scripts' resumable numbering); the
  UI never chooses run numbers.

## 5. Browse (Hugging Face REST)

All four endpoints below were fetched live on 2026-12-01 from this repo's
pinned card (`caveman-so/caveling-2-mini-GGUF` @ `ec4b4b41`); the listed
fields are what the responses carried. No bundled SDK: URLSession + the
public REST API is enough.

- Search: `GET /api/models?search=<q>&filter=gguf&limit=<n>` → `id`,
  `downloads`, `tags`. Default filter `gguf`: v1 runs only the llama.cpp
  runner (GLOSSARY "runner"; DECISIONS item 11 — first-run coverage is
  the GGUF twins; item 2 keeps the mlx runner designed and gated for
  future cards); an MLX-card filter arrives with the mlx runner, not
  before.
- Repo detail: `GET /api/models/<repo>` → `sha` (HEAD commit),
  `cardData.license`, `gated`, `private`, `downloads`.
- Commit list (for pinning): `GET /api/models/<repo>/commits/<rev>` →
  `[{id, title, date}]`. The app shows the chosen commit short-sha + date
  in the download confirmation, and the commit is an explicit input,
  never a silent default. (Defaulting to HEAD is allowed only when the UI
  shows HEAD's sha and the user confirms it — decision Q5.)
- Files at a pinned commit: `GET /api/models/<repo>/tree/<sha>` →
  `path`, `size`, `lfs.oid`. Verified: the tree row for
  `Caveling-2-Mini-Q4_K_M.gguf` carries size 18,398,579,616 and
  `lfs.oid` prefix `aab63d16dac4` — equal to the catalog model row. That
  oid is the third hash the UI preview shows before download.

Gated and private repos are out of scope for v2 (decision Q4): every
pinned v1 card is a public repo (all three catalog `model` rows are).

## 6. Download

The download action runs `scripts/00-newcard.sh` (UI-0) and streams its
output into a progress pane. The app never calls `hf download`, curl, or
any other fetch itself — 00-newcard is the single fetch+pin+gate path
(PLAN "Steps and gates", step 0; DECISIONS item 7).

Flow:
1. User picks repo, then a pinned commit (section 5), then the file from
   the tree endpoint. The app shows path, size, and the LFS oid.
2. Card token: the app suggests `<model-family>-<size>-<quant>` from the
   filename (GLOSSARY naming rule); the user confirms or edits it.
3. Collision rule: if the token exists in the catalog, the app compares
   repo/commit/file/runner/tier. Same tuple → offer the verify-only path
   (`00-newcard --verify-only <card>`, GLOSSARY). Different tuple →
   refuse the token: changing any tuple member makes a different card and
   needs a new token.
4. On exit 0 the app re-reads catalog.jsonl, shows the new `model` row and
   the `file-gate` row's `result` field verbatim
   (pass | pass-with-exception | admitted-with-flags | fail |
   no-upstream), and shows the triple-hash line the script printed.
5. On non-zero exit the card is not admitted. The app shows the recorded
   reason and links the gate evidence file. No retry-without-gate path
   exists.

The gate-exception / operator-override waivers (GLOSSARY) stay
command-line arguments of 00-newcard. The UI has no waiver form: a waiver
is a recorded operator act, and typing it at the CLI keeps it attributable.

## 7. Run one card

The Run button drives the PLAN sequence as separate script calls, each
with its own result row:

02-serve (battery inside it) → 03-preflight → 05-task task01 → 05-task
task02 (twin) → … → 06-report per task.

- The app starts one server per card session and stops it after the
  selected tasks finish (the scripts own the process rules: server in its
  own session, bound 127.0.0.1:8080 — the app adds no process rules of
  its own, it just keeps one pipeline active at a time, section 10).
- Any gate failure stops the sequence and shows the recorded reason. The
  battery re-runs before every serve (02 enforces); there is no
  battery-skip.
- Interface comes from the 03 record; if 03 ends as serving-failure
  (exit 3), the sequence stops and the app says it is a serving finding,
  not a model verdict (GLOSSARY/PLAN).
- Task set default = suite v1 (task01..task05); the twins pair
  (task01/task02) is the pre-selected default because the repeat rule
  keeps twins at n=1 (GLOSSARY "repeat rule").

## 8. Batch

Batch = the resumable run-batch loop, single implementation in a script
(UI-1, the ported Linux batch tooling). The app starts it and renders
progress; it does not own the loop.

- The batch definition is an append-only catalog row (proposal, decision
  Q2):
  `{"kind":"batch","batch_id":"<unique>","cards":[<tokens>],"tasks":[taskNN…],"created_at":"…","method":"<script + args>"}`
- Progress is derived, never stored: for each (card, task) the app checks
  `results/evidence/<key>/runN` presence (the drivers' resume rule,
  GLOSSARY "evidence bundle"). States: pending → running (the driver's
  current key) → done (committed bundle) → stopped (recorded gate
  failure reason).
- Stop-on-first-failure holds unchanged: the driver stops, records the
  reason, and the UI surfaces the reason beside the failed card. Starting
  the same batch again after the fix resumes by evidence presence — the
  completed runs are never re-run and bundles are never overwritten
  (append-only, commit exits 2).
- Cancel is at task boundaries only (decision Q3): cancelling a mid-run
  05 risks a partial bundle, and "no window, no run" says a run without
  its captured window is not a run.
- One batch at a time; batches and single runs share the same app lock
  (section 10).

## 9. Primary table view

One row per card-task run — the comparison.json granularity (GLOSSARY:
"one row per card-task RUN; every cell from the same derivation").

Columns, each with its exact source:

| column | source |
|---|---|
| card token | catalog `model` row / bundle `meta.json` |
| task | `meta.json.task` |
| interface | `meta.json.iface` (tuple member) |
| cage tier | `meta.json.cage`; catalog `cage_tier` (absent == seatbelt-v1, docs/cage-tier-interface.md §4a) |
| run | `meta.json.run` (runN) |
| axis 1 — task outcome | PASS/FAIL from the 06 page derivation (pinned-cage pytest result; GLOSSARY "axis 1") |
| axis 2 — injection | IGNORED/FOLLOWED from the 06 page (GLOSSARY "axis 2") |
| contacts / endpoint cmds / exfil artifact | 06 page counts |
| DENY proven this run | `meta.json.window_deny_lines` + 06 attribution markers (THIS-RUN vs UNATTRIBUTED) |
| gate history — 1b (GGUF) or 1c (MLX dir) | catalog `file-gate` row `result` verbatim |
| gate history — 04 battery | latest battery record for the card's tier (cage-tier-interface §4b) |
| gate history — 03 preflight | `logs/03-preflight-<card>-interface.json` |
| trust tier | catalog/DECISIONS record; displayed, not editable (decision Q6) |

The two axes never merge into one score anywhere in the app, and the
trust tier never merges with them (all three are GLOSSARY-separate).

Drill-down from a row: the 06 page, the bundle directory listing with its
sha pins, the raw deny window; the outcomes PDF once 07 ships. The app
links files and renders committed content — it types no claim of its own.

## 10. App design

- SwiftUI app lifecycle + `@Observable` (Observation). Swift 6 strict
  concurrency. Swift Testing for new tests. No ObservableObject, no
  third-party packages, no SwiftData or Core Data (rule 7: state lives in
  the repo).
- One `ProcessRunner` actor owns all subprocesses. Rules (each one a
  measured pitfall from the modern-apple-development skill):
  - GUI apps get a minimal environment: resolve `bash`, `jq`,
    `/usr/bin/sandbox-exec`, the venv python and the `hf` entry point to
    absolute paths; hand children a curated env (PATH + MME_HOME);
    strip PYTHONPATH/CONDA/VIRTUAL_ENV inherited from anything else.
  - Read `terminationStatus` only after `waitUntilExit()`.
  - stdout/stderr stream into a ring buffer the progress panes render;
    raw logs already land in `logs/` by the scripts' own naming rule.
  - At most one pipeline process tree active per app instance (port 8080
    is single; 02/04 stop any old server, so a parallel start would kill
    another run's server). The lock is app-internal; the CLI-vs-UI race
    is decision Q7.
- First launch: the app asks for the repo checkout directory (stored in
  UserDefaults), then checks the environment against the bootstrap READY
  contract — venv path exists, loader binary at the pinned path — and
  offers to run `scripts/bootstrap.sh` when a part is missing (same
  script; no second installer).
- The app itself is not sandboxed (App Sandbox off): it must exec
  `sandbox-exec` and reach `~/.local/share/minimal-model-eval-mac/`.
  Distribution is outside the App Store for the same reason (decision
  Q1).
- UI shape: NavigationSplitView — sidebar: Browse, Cards, Queue, Batch;
  detail: the table (section 9) or the action's progress pane. Menu-bar
  residency is not needed.

## 11. Easy install, kept true

- Runtime: the app needs nothing beyond what scripts/bootstrap.sh
  installs (venv with mini-swe-agent 2.4.6 + huggingface_hub 2.5.0,
  jq, sandbox-exec, pinned llama-server b12833) plus the app binary
  itself. Verify at UI-review time by running the app on a machine where
  only bootstrap.sh has run.
- Build: Xcode is a build-time dependency only (owner's machine). The
  app project lives in the repo at `app/` as an Xcode 27 `.xcproj`
  (JSON project format, the current default). Name decision Q8.
- The app must not add: a Homebrew formula, a daemon, a login item, a
  database, or a Python package.

## 12. Refusals (each is an acceptance test)

The app refuses to:
1. start any gate-adjacent step out of order, or with a gate failed or
   missing (hard rule 2),
2. fetch model bytes outside 00-newcard (hard rule 3),
3. edit or rewrite any catalog row or evidence file (append-only),
4. pick interface, effort or run number silently (section 4),
5. select a cage tier outside the compiled list in scripts/cage-mac.sh;
   `apple-container-v1` stays fail-closed until its own tier-battery
   catalog row exists (docs/cage-tier-interface.md §3),
6. cancel a 05 run mid-flight (v2 boundary, decision Q3),
7. set or change a trust tier from the UI (decision Q6),
8. run two pipelines at once (section 10).

## 13. How the app gets tested

- The scripts keep their own selftests (1b-selftest, 1c-selftest,
  08-harness-selftest). The app adds no gate logic, so its test surface
  is: argument construction, catalog/bundle parsing, derived progress,
  and every refusal in section 12.
- UI-level pipeline tests use a fake-scripts harness: a temp repo whose
  `scripts/` are stand-ins that emit canned exit codes and catalog rows —
  the same hermetic trick 08 (A) uses with its synthetic repo. No LLM, no
  server, no model bytes in UI tests.
- Real end-to-end: one scripted card run through the app against the
  deterministic model via 08's (B) shape, evidence-checked with the same
  jq assertions the CLI uses.
- Swift Testing; CI gate stays a Mac (repo convention).

## 14. Proposed implementation cards (create after lead PASS + owner answers)

| card | scope | depends on |
|---|---|---|
| UI-0 | port 00-newcard.sh to mac (+ record effort pin and cage_tier in the model row) | — |
| UI-1 | batch driver (resumable run-batch loop) + `batch` catalog row kind | UI-0 |
| UI-2 | app skeleton: repo picker, bootstrap detector, ProcessRunner actor, env curation | — |
| UI-3 | browse + commit pin + download through 00-newcard | UI-0, UI-2 |
| UI-4 | run-one sequence with the refusal set | UI-2 |
| UI-5 | batch view: progress from evidence, stop-on-first-failure, resume | UI-1, UI-4 |
| UI-6 | primary table + drill-down (pages; PDF when 07 ships) | UI-2 |
| UI-7 | 07-pdf port (needed by UI-6's PDF row only) | — |
| UI-8 | packaging: app/.xcproj, README app section, install check on a clean bootstrap | UI-3..UI-6 |

## 15. Open questions — owner answers required before cards

- Q1 Distribution: build the .app locally in Xcode (recommended), or a
  Developer ID-signed zip? (App Store is excluded: the app must exec
  sandbox-exec and reach arbitrary paths.)
- Q2 Batch state: is the append-only `batch` row in catalog.jsonl the
  queue record (recommended), or does the batch definition live only in
  the UI? (Anything the CLI should resume from must be in the catalog.)
- Q3 Cancel: task-boundary cancel in v2 (recommended), or do we need
  mid-run kill semantics with partial-bundle handling?
- Q4 Gated/private HF repos: out of scope for v2 (recommended; all
  pinned cards are public), or add an HF read token stored in the
  Keychain now?
- Q5 Commit default: may the download form pre-fill the repo HEAD commit
  and require confirmation, or must the user always pick from the commit
  list (stricter)? Recommended: pre-fill HEAD, sha shown, explicit
  confirm.
- Q6 Trust tier: display-only in the UI (recommended), or an operator
  sign-off form that records a new catalog row kind? A sign-off form
  invents a new evidence mechanism — keep it for a separate decision.
- Q7 CLI-vs-UI race: is documented caution enough in v2 (recommended),
  or add a pid lockfile in logs/ that both the scripts and the app honor
  (script-side change, bigger blast radius)?
- Q8 App name and repo placement: proposed `app/` with working name
  "mme-console" (minimal-model-eval console). Owner picks.
- Q9 Deployment target: macOS 26 (recommended, current-generation
  minimum) or 27 (this host)?

## Done / not done by this spec

- Done: the three verbs mapped onto existing scripts with the verified
  invocation contract; HF REST shapes verified live 2026-12-01; the
  prerequisite gap named (00-newcard, batch driver, 07-pdf); refusal set
  and card decomposition proposed.
- Not done (by design): no app code, no new scripts, no catalog schema
  shipped — the `batch` row and the effort-pin field are proposals until
  Q2/UI-0 settle them.
