# Target card: Caveling-2-Mini — facts, verified live 2026-12-01

Source pages (primary):
- Announcement: https://caveman.so/news/introducing-caveling-2-mini (also .md form)
- Model repo: https://huggingface.co/caveman-so/caveling-2-mini — commit 682ec7d2bd688d0e0195ef1f851f141940588a37
- GGUF repo: https://huggingface.co/caveman-so/caveling-2-mini-GGUF — commit ec4b4b4114cf8375abc1cf42d6c41971b778e2ba

What it is:
- Post-train of Thinking Machines Inkling-2-Mini (26B total, 3.4B active,
  24-layer looped MoE: layers 6-17 run 3x with shared weights; 1M context;
  text + vision). Apache-2.0.
- Trained only the 168 BF16 attention projection tensors. The other 1,130
  tensors (experts NVFP4/MXFP8, router, loop gates, vision encoder, 3-layer
  MTP drafter) are byte-identical to the base checkpoint. Tokenizer, config
  and chat template unchanged from Inkling-2-Mini.
- Effort control lives in the system message: `Thinking effort level: 0.99`
  (xhigh) or `0.2` (low). The GGUF cards use
  `--jinja --reasoning-format auto` plus `reasoning_effort` extra body.
- Claim (vendor): 43.1% fewer reasoning tokens at xhigh, 100.5% accuracy
  retained; n=3,935 per effort setting; measured on RTX PRO 6000 Blackwell
  vLLM, NOT on Apple silicon. Vendor states GGUF/MLX conversions unmeasured.

Files (from the repos, live listing 2026-12-01):
- safetensors repo: model-00001-of-00001.safetensors 19.53 GB,
  mtp.safetensors 635.8 MB, chat_template.jinja, config.json,
  hf_quant_config.json, model.safetensors.index.json, tokenizer.json
  (tiktoken vocab 201,024 slots), processor_config.json,
  prompts/cave-city-prompts.txt.
- GGUF repo: Caveling-2-Mini-NVFP4.gguf 18,233,040,256 B;
  Caveling-2-Mini-Q4_K_M.gguf 18,398,579,616 B; dspark drafter Q8_0
  404,128,928 B; mmproj BF16 641,806,400 B / Q8_0 345,911,360 B;
  imatrix.gguf 90,752,032 B.

Runtime state on this Mac (verified 2026-12-01):
- Homebrew llama.cpp is 0.9.0 build 12110 (commit cd959bae9).
  `strings` on /opt/homebrew/bin/llama-server shows NO inkling or NVFP4
  symbols. It cannot serve this family.
- The Linux spike pinned llama.cpp b12833 (the release with the ggml
  type-40 NVFP4 traits fix). b12833 publishes
  llama-b12833-bin-macos-arm64.tar.gz (16,931,259 B) — verified via the
  GitHub releases API. Same build on both sides keeps the loader a
  pinned constant across the OS twin.
- mlx / mlx-lm: not installed yet. No official MLX build of Caveling
  exists (HF search 2026-12-01: only Inkling-2-Mini conversions from
  mlx-community / lmstudio-community). The MLX card means converting
  caveman-so/caveling-2-mini safetensors with mlx_lm.convert ourselves.

Operator decisions recorded 2026-12-01 (clarify form, all answered):
- v1 serves BOTH: llama.cpp GGUF first day, MLX in the same v1 after the
  gate design lands.
- First card: Caveling-2-Mini Q4_K_M GGUF (18.4 GB; fits 96 GB RAM and the
  184 GB free disk alongside the 19.5 GB safetensors).
- Fixtures: task01..task05 copied verbatim from the Linux spike. Copied
  into this repo at skeleton time.
