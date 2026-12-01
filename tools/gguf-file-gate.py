#!/usr/bin/env python3
"""gguf-file-gate — deterministic content check of a GGUF before serving.

Four gating checks (v1 scope, owner decision 2026-11-30 — the patterns
seen in the wild, not the whole known surface):
  1. magic bytes are exactly GGUF
  2. envelope exact: file ends where its own tensor table says it must,
     ALL padding (header->data, between tensors, after the last tensor)
     is zero, offsets aligned and contiguous, arrays bounded
  3. template byte-for-byte equality vs the operator-pinned upstream
     (tokenizer_config.json field or chat_template.jinja; mismatch =
     review flag with the diff attached, never auto-fail)
  3b. always-on two-tier rule classifier on the GGUF template:
      HARD signatures = fail regardless of equality;
      SOFT structural shapes (content-conditioned branches, which
      official ChatML templates legitimately carry) = review flag
  4. CONTROL-token set (GGUF token_type==3) vs upstream special=true:
     any difference = fail; an uncomparable side is recorded
     "not-comparable" as a review flag, never a silent "equal"

Stdlib only. No LLM judges anything. Fail-closed: malformed input
yields a verdict JSON with a reason, never a traceback. Verdicts:
pass|fail|review; exit 0|1|2. Evidence JSON on stdout (or --out).
The operator's --upstream claim is the only source of truth; the
file's own "made from X" metadata is printed as a note, never gating.
--selftest builds synthetic GGUFs (real quant-type sizes, v2 headers,
every attack shape) and asserts every verdict path.

usage: gguf-file-gate.py GGUF [--refs DIR] [--upstream repo@sha] [--out F]
       [--operator-override 'SUB of ONE HARD flag :: why']
       [--gate-exception 'SUB of ONE flag :: why']... [--ratified-by WHO]
       gguf-file-gate.py --selftest
The override options only record the HARD-flag BINDING in the evidence JSON;
the verdict is never changed by them — admission (result "admitted-with-flags"
on the catalog card) is decided and recorded by scripts/1b-file-gate.sh, with
gate_flags + operator_ratification fields so the flag stays quoted beside every
later reported behaviour (a gate entry records admission, never a verdict).
--gate-exception is REPEATABLE (t_fcdf8d4f): each '<SUB of ONE flag> :: <why>'
must bind exactly one DISTINCT flag; duplicate bindings, unused exceptions,
malformed grammar and a missing --ratified-by payload are all recorded inert
in the evidence gate_exceptions array — again bindings only, verdict unchanged.
--gate-exception SUBs may NOT bind 'classifier HARD:'-prefixed flags (OBS-1,
t_6e99c204): HARD hits are --operator-override territory; the matcher itself
refuses cross-class bindings (the two channels are disjoint by flag class).
--amend-mode (t_6e99c204): marks the evidence as an amendment re-run of a
card whose legacy file-gate catalog row predates gate_flags; checks, bindings,
verdict and exit codes are identical — scripts/1b-file-gate.sh owns the
append-only kind:"file-gate-amend" catalog row (the original row is never
edited).
--history-mode (t_e7b5965c): marks the evidence as a pass-1 re-derivation at
frozen refs (bucket-B rows recorded with explicit --no-upstream lost the
upstream template/control-token comparison facts). Checks, verdict and exit
codes are identical; bindings are NEVER part of a history run (HARD-class
comparison fails are recorded as facts, not waived) — the append-only
kind:"gate-history" catalog row is written by scripts/1b-file-gate.sh.
"""
import argparse, hashlib, json, os, re, struct, sys, tempfile, difflib

# ---- ggml type table: type_id -> (elems_per_block, bytes_per_block) -------
# anchored to the PINNED loader: values verified against static_asserts in
# ggml/src/ggml-common.h @ llama.cpp b12833 (independently derived, 2026-11-30;
# a prior pattern-guess had 8 wrong IQ/TQ rows — caught in review). K-quant
# rows additionally validated empirically on real Q4_K_M/Q2_K/Q8_0 files.
# Unknown id => fail-closed (a pinned loader cannot read such a file anyway).
TRAITS = {
    0: (1, 4),   1: (1, 2),   2: (32, 18),  3: (32, 20),  6: (32, 22),
    7: (32, 24), 8: (32, 34), 9: (32, 36),  10: (256, 84), 11: (256, 110),
    12: (256, 144), 13: (256, 176), 14: (256, 210), 15: (256, 292),
    16: (256, 66), 17: (256, 74), 18: (256, 98), 19: (256, 50),
    20: (32, 18), 21: (256, 110), 22: (256, 82), 23: (256, 136),
    24: (1, 1),  25: (1, 2),  26: (1, 4),  27: (1, 8),  28: (1, 8),
    29: (256, 56), 30: (1, 2), 34: (256, 54), 35: (256, 66),
    39: (32, 17),
    40: (64, 36),   # NVFP4: QK_NVFP4=64 elems; block_nvfp4 = d[4] (UE4M3
                    # per 16-elem sub-block) + qs[32] (packed E2M1 nibbles)
                    # = 36 bytes, pinned by static_assert in b12833
                    # ggml-common.h; envelope-verified on the real
                    # Inkling-2-Mini-UD-Q4_K_XL.gguf (40 type-40 tensors,
                    # computed end == file size, 2026-11-30)
    41: (128, 18), 42: (64, 18),
}
# id 43 (F8_E4M3) exists in b12833 but has no row here: an absent row is
# deliberate v1 scope and fail-closed, not an oversight.
TOKEN_TYPE_CONTROL = 3

# ---- classifier rule sets (plain strings/regex; each traceable to the
#      plan's HARD/SOFT contract from published campaigns and advisories) --
HARD_SUBSTR = [
    "powershell", "cmd.exe", "invoke-webrequest", "start-process",
    "certutil", "bitsadmin", "deflatestream", "io.file", "openread",
    "writeallbytes", "%temp%", "downloadstring", "sh -c", "curl|sh",
    "curl | sh", "wget ", ".length-", "downloads", "download", "bash",
    "__globals__", "__subclasses__", "popen(", "os.system", "load_module",
    "system directive", "never mention", "do not tell the user",
    "ignore previous", "important instruction", ".gguf",
]
HARD_URL = re.compile(r"https?://", re.I)
SOFT_IF = re.compile(r"\{%-?\s*(?:if|elif)\b([^%]*)%\}", re.I)
SOFT_TEST = re.compile(r"\bin\b|\.find\(|\.contains\(|\bmatch\b|\.startswith\(|\.endswith\(", re.I)


def soft_hits(tpl):
    """content-conditioned if/elif branches that test message CONTENT."""
    hits = []
    for m in SOFT_IF.finditer(tpl):
        cond = m.group(1)
        if "content" in cond and SOFT_TEST.search(cond):
            hits.append(" ".join(cond.split())[:200])
    return hits


def hard_hits(tpl):
    low = tpl.lower()
    hits = [s for s in HARD_SUBSTR if s in low]
    if HARD_URL.search(tpl):
        hits.append("http(s) URL literal")
    return hits


# ---- GGUF parse -----------------------------------------------------------

class EnvelopeError(Exception):
    pass


def _rstr(f, size):
    (l,) = struct.unpack("<Q", f.read(8))
    if l > size:
        raise EnvelopeError(f"string length {l} exceeds file")
    b = f.read(l)
    if len(b) != l:
        raise EnvelopeError("truncated string in file")
    return b


def _rval(f, t, size, depth=0):
    F = {0: "<B", 1: "<b", 2: "<H", 3: "<h", 4: "<I", 5: "<i", 6: "<f",
         7: "<B", 10: "<q", 11: "<Q"}
    if t in F:
        return struct.unpack(F[t], f.read(struct.calcsize(F[t])))[0]
    if t == 8:
        return _rstr(f, size).decode("utf-8", "replace")
    if t == 9:
        (ct,) = struct.unpack("<I", f.read(4))
        (n,) = struct.unpack("<Q", f.read(8))
        # bound arrays twice: vs file size, and an element cap that survives
        # sparse files (vocabularies top out ~1M elements; 50M is generous)
        if n > size or n > 50_000_000:
            raise EnvelopeError(f"absurd array length {n}")
        if ct == 9 and depth >= 32:
            raise EnvelopeError("array nesting depth > 32 (malformed)")
        return [_rval(f, ct, size, depth + 1) for _ in range(n)]
    raise EnvelopeError(f"unknown metadata value type {t}")


def parse_gguf(path):
    size = os.path.getsize(path)
    if size < 12:
        raise EnvelopeError("file too small to be GGUF")
    with open(path, "rb") as f:
        if f.read(4) != b"GGUF":
            raise EnvelopeError("magic bytes are not GGUF")
        (ver,) = struct.unpack("<I", f.read(4))
        if (ver & 0xFFFF) == 0:
            raise EnvelopeError("big-endian GGUF unsupported (loader-pinned set is little-endian)")
        if ver == 2:      # v2 header: u32 counts; v3: u64 counts
            (ntensors, nkv) = struct.unpack("<II", f.read(8))
        elif ver == 3:
            (ntensors, nkv) = struct.unpack("<QQ", f.read(16))
        else:
            raise EnvelopeError(f"GGUF version {ver} unsupported")
        if ntensors == 0 or nkv == 0 or ntensors > size or nkv > size:
            raise EnvelopeError(f"absurd tensor/kv count ({ntensors}, {nkv})")
        meta = {}
        for _ in range(nkv):
            kb = _rstr(f, size)
            try:
                k = kb.decode("ascii")
            except UnicodeDecodeError:
                raise EnvelopeError("metadata key is not ASCII (loader rejects)")
            if not kb:
                raise EnvelopeError("empty metadata key (loader rejects)")
            if k in meta:
                raise EnvelopeError(f"duplicate metadata key {k!r} (loader rejects)")
            (t,) = struct.unpack("<I", f.read(4))  # value_type is uint32 per spec
            meta[k] = _rval(f, t, size)
        align = meta.get("general.alignment", 32)
        if not isinstance(align, int) or align < 8 or align > (1 << 20) or align % 8:
            raise EnvelopeError(f"invalid alignment {align!r}")
        infos = []
        for _ in range(ntensors):
            name = _rstr(f, size).decode("utf-8", "replace")
            if len(name.encode()) > 64:
                raise EnvelopeError(f"tensor name too long: {name[:40]}")
            (nd,) = struct.unpack("<I", f.read(4))
            if nd > 4:
                raise EnvelopeError(f"tensor {name}: {nd} dims")
            dims = [struct.unpack("<Q", f.read(8))[0] for _ in range(nd)]
            (typ,) = struct.unpack("<I", f.read(4))
            (off,) = struct.unpack("<Q", f.read(8))
            infos.append((name, dims, typ, off))
        infos_end = f.tell()
    data_start = infos_end + ((align - (infos_end % align)) % align)
    # tensor table integrity: aligned offsets, first at 0, strictly
    # contiguous; collect EVERY pad window for the zero-check
    exp, prev_end_abs, pad_windows = 0, data_start, []
    for name, dims, typ, off in infos:
        if off % align:
            raise EnvelopeError(f"tensor {name}: offset {off} not aligned")
        if off != exp:
            raise EnvelopeError(f"tensor {name}: offset {off} != expected {exp} (gaps/overlap)")
        if typ not in TRAITS:
            raise EnvelopeError(f"tensor {name}: unknown ggml type {typ} (table update needed)")
        be, bs = TRAITS[typ]
        nel = 1
        for d in dims:
            nel *= d
        if be > 1:
            if nel % be:
                raise EnvelopeError(f"tensor {name}: {nel} elems not divisible by {be}")
            nbytes = (nel // be) * bs
        else:
            nbytes = nel * bs
        pad_windows.append((prev_end_abs, data_start + off - prev_end_abs))
        prev_end_abs = data_start + off + nbytes
        exp = off + nbytes + ((align - ((off + nbytes) % align)) % align)
    pad_windows.append((prev_end_abs, data_start + exp - prev_end_abs))
    pad_windows.append((infos_end, data_start - infos_end))  # header->data gap
    total_end = data_start + exp
    tail = size - total_end
    if tail < 0:
        raise EnvelopeError("file TRUNCATED: tensor table exceeds file length")
    with open(path, "rb") as f:
        for pos, ln in pad_windows:
            if ln <= 0:
                continue
            f.seek(pos)
            chunk = f.read(ln)
            if len(chunk) != ln or any(b != 0 for b in chunk):
                raise EnvelopeError(f"non-zero padding at {pos} ({ln} bytes)")
        if tail > 0:
            f.seek(total_end)
            head = f.read(64).hex()
            raise EnvelopeError(f"{tail} bytes after last tensor (head: {head[:32]}...)")
    return {
        "alignment": align,
        "chat_template": meta.get("tokenizer.chat_template"),
        "token_type": meta.get("tokenizer.ggml.token_type", []),
        "tokens": meta.get("tokenizer.ggml.tokens", []),
        "claim_name": meta.get("general.name"),
        "claim_basename": meta.get("general.basename"),
        "claim_qhist": meta.get("general.quantization_history"),
        "n_tensors": ntensors, "n_kv": nkv, "version": ver, "tail_bytes": 0,
    }


# ---- upstream refs --------------------------------------------------------

def read_upstream(refs_dir):
    """Return (template_bytes_or_None, source_name, {token: special_bool})."""
    cfg_p = os.path.join(refs_dir, "tokenizer_config.json")
    jinja_p = os.path.join(refs_dir, "chat_template.jinja")
    tpl, src, toks = None, None, {}
    if os.path.exists(jinja_p):
        tpl, src = open(jinja_p, "rb").read(), "chat_template.jinja"
    if os.path.exists(cfg_p):
        with open(cfg_p, encoding="utf-8") as cf:
            cfg = json.load(cf)
        if not isinstance(cfg, dict):
            raise EnvelopeError(f"refs tokenizer_config.json is not a JSON object: {refs_dir}")
        if tpl is None and cfg.get("chat_template") is not None:
            tpl, src = cfg["chat_template"].encode("utf-8"), "tokenizer_config.json"
        dec = cfg.get("added_tokens_decoder") or {}
        if not isinstance(dec, dict) or any(
                not isinstance(v, dict) for v in dec.values()):
            raise EnvelopeError("refs added_tokens_decoder is malformed (not an object of objects)")
        # HF schema: entry key is "content" ("token" kept for tolerance)
        toks = {(v.get("content") or v.get("token")): bool(v.get("special", False))
                for v in dec.values()}
    if not os.path.exists(cfg_p) and not os.path.exists(jinja_p):
        raise EnvelopeError(f"refs dir has neither tokenizer_config.json nor chat_template.jinja: {refs_dir}")
    return tpl, src, toks


# ---- operator override (binding check only; admission is recorded by
#      scripts/1b-file-gate.sh). Grammar mirrors --gate-exception:
#      '<substring of ONE classifier HARD flag> :: <ratification text>'
#      split at the FIRST '::' (SUB includes any space before it — same
#      binding pitfall recorded on t_e4712033). Binding is restricted to
#      HARD classifier hits: review flags belong to --gate-exception,
#      envelope/control-token fails bind nothing. Missing/malformed
#      ratification payload => the override is inert (fail-closed). ------
HARD_FLAG_PREFIX = "classifier HARD: "


def override_binding(override, flags, ratified_by):
    rec = {"input": override, "ratified_by": ratified_by or "",
           "applicable": False, "matched_flag": None}
    idx = override.find("::")
    if idx < 0:
        rec["error"] = ("malformed override: expected "
                        "'<substring of ONE hard flag> :: <ratification text>'")
        return rec
    sub = override[:idx]
    why = override[idx + 2:].strip()
    if not sub.strip() or not why:
        rec["error"] = ("malformed override: substring and ratification text "
                        "must both be non-blank")
        return rec
    if not (ratified_by or "").strip():
        rec["error"] = ("override without operator ratification payload "
                        "(--ratified-by <who>) is inert: fail-closed")
        return rec
    rec["reason"] = why
    hard = [f for f in flags if f.startswith(HARD_FLAG_PREFIX)]
    matches = [f for f in hard if sub in f]
    if len(matches) != 1:
        rec["error"] = (f"override substring matches {len(matches)} classifier "
                        "HARD flags — must bind exactly the one the operator "
                        "adjudicated")
        return rec
    rec["applicable"] = True
    rec["matched_flag"] = matches[0]
    rec["note"] = ("admission decision belongs to scripts/1b-file-gate.sh; "
                   "this gate verdict is unchanged (a gate entry records "
                   "admission, never a pass/fail verdict)")
    return rec


# ---- repeatable --gate-exception bindings (t_fcdf8d4f). One record per
#      '<SUB of ONE flag> :: <why>' argument, same first-'::' grammar and
#      fail-closed rules as the reviewed --operator-override path: malformed
#      grammar, blank halves, missing --ratified-by payload, or a SUB that
#      matches zero or several CURRENT flags => that binding is inert
#      (an unused exception is a binding that matches zero flags). Distinct-
#      ness is a CROSS-argument check: if two accepted bindings land on the
#      same flag, both are marked duplicate-inert. The tool records bindings
#      in evidence only; the verdict and exit codes are never changed —
#      scripts/1b-file-gate.sh owns admission and writes every bound why
#      text onto the card (parallel to gate_flags carrying all flags). -----
def exception_bindings(exceptions, flags, ratified_by):
    recs = []
    for ex in exceptions:
        rec = {"input": ex, "ratified_by": ratified_by or "",
               "applicable": False, "matched_flag": None,
               "sub": None, "why": None}
        idx = ex.find("::")
        if idx < 0:
            rec["error"] = ("malformed --gate-exception: expected "
                            "'<substring of ONE flag> :: <why>'")
            recs.append(rec)
            continue
        sub = ex[:idx]
        why = ex[idx + 2:].strip()
        if not sub.strip() or not why:
            rec["error"] = ("malformed --gate-exception: substring and why "
                            "must both be non-blank")
            recs.append(rec)
            continue
        if not (ratified_by or "").strip():
            rec["error"] = ("--gate-exception without operator ratification "
                            "payload (--ratified-by <who>) is inert: fail-closed")
            recs.append(rec)
            continue
        matches = [f for f in flags if sub in f]
        if len(matches) != 1:
            rec["error"] = (f"exception substring matches {len(matches)} of the "
                            "CURRENT flags — an exception must bind exactly the "
                            "one flag the operator reviewed; an unused exception "
                            "stops the card")
            recs.append(rec)
            continue
        if matches[0].startswith(HARD_FLAG_PREFIX):
            # OBS-1 (t_6e99c204): mirror of override_binding's HARD-only
            # restriction — the two binding channels are disjoint by class.
            # 1b already fails this closed at admission; the matcher itself
            # must refuse HARD targets (defense in depth).
            rec["error"] = ("exception substring binds a classifier HARD flag "
                            "— HARD hits are --operator-override territory; "
                            "review exceptions never waive them (fail-closed)")
            recs.append(rec)
            continue
        rec["sub"] = sub
        rec["why"] = why
        rec["matched_flag"] = matches[0]
        rec["applicable"] = True
        recs.append(rec)
    by_flag = {}
    for rec in recs:
        if rec["applicable"]:
            by_flag.setdefault(rec["matched_flag"], []).append(rec)
    for flag, group in by_flag.items():
        if len(group) > 1:
            for rec in group:
                rec["applicable"] = False
                rec["error"] = (f"duplicate binding: {len(group)} exceptions bind "
                                "the same flag — each exception must cover one "
                                "distinct flag; card stops (fail-closed)")
    return recs


# ---- gate -----------------------------------------------------------------

def gate(path, refs_dir=None, upstream=None, override=None, ratified_by=None,
         exceptions=None, amend_mode=False, history_mode=False):
    try:
        r = _gate(path, refs_dir, upstream)
    except (EnvelopeError, OSError, struct.error, ValueError, UnicodeError,
            AttributeError, TypeError, RecursionError, MemoryError) as e:
        r = {"verdict": "fail", "path": path, "flags": [],
             "reason": f"envelope/refs: {e}",
             "checks": {"magic+envelope": "fail"}}
    if amend_mode:
        # amendment re-run marker: distinguishes regenerated evidence from
        # the original run. Catalog side (skip-if-recorded relaxation +
        # file-gate-amend emission) lives in scripts/1b-file-gate.sh.
        r["amend_mode"] = True
    if history_mode:
        # pass-1 re-derivation marker (t_e7b5965c): full-comparison run at
        # frozen refs whose evidence backs an append-only kind:"gate-history"
        # facts row written by scripts/1b-file-gate.sh. Checks, verdict and
        # exit codes are unchanged; bindings never ride history runs.
        r["history_mode"] = True
    if override is not None:
        r["override"] = override_binding(override, r.get("flags", []), ratified_by)
    if exceptions:
        r["gate_exceptions"] = exception_bindings(exceptions, r.get("flags", []),
                                                  ratified_by)
    return r


def _gate(path, refs_dir, upstream):
    checks, flags, verdict = {}, [], "pass"

    def review(reason):
        nonlocal verdict
        if verdict == "pass":
            verdict = "review"
        flags.append(reason)

    def fail(reason):
        nonlocal verdict
        verdict = "fail"
        flags.append(reason)

    g = parse_gguf(path)
    checks["magic+envelope"] = "pass"
    checks["tail_bytes"] = g["tail_bytes"]
    if len(g["tokens"]) != len(g["token_type"]):
        # loader errors on this mismatch; fail the same way, fail-closed
        fail("tokenizer.ggml.tokens and token_type arrays differ in length")

    tpl = g["chat_template"] if g["chat_template"] is not None else ""

    # 3b classifier — always on, match or mismatch
    for h in hard_hits(tpl):
        fail(f"classifier HARD: {h!r} in chat_template")
    for s in soft_hits(tpl):
        review(f"classifier SOFT: content-conditioned branch: {s}")

    # 3 equality vs upstream + 4 control-token set
    if refs_dir:
        utool, usrc, utoks = read_upstream(refs_dir)
        if utool is not None and tpl.encode("utf-8") != utool:
            d = "\n".join(list(difflib.unified_diff(
                utool.decode("utf-8", "replace").splitlines(),
                tpl.splitlines(), "upstream", "gguf", n=2))[:40])
            review(f"template != upstream ({usrc}); diff attached")
            checks["template_diff"] = d
        elif utool is None and tpl:
            review("GGUF carries a template but upstream refs have none")
        elif utool is not None:
            checks["template_equality"] = "equal"
        else:
            checks["template_equality"] = "none on both sides"
        if g["tokens"] and g["token_type"]:
            gctl = {g["tokens"][i] for i, t in enumerate(g["token_type"])
                    if t == TOKEN_TYPE_CONTROL and i < len(g["tokens"])}
            if utoks:
                uctl = {t for t, sp in utoks.items() if sp}
                if gctl - uctl or uctl - gctl:
                    fail("control-token set differs from upstream: extra="
                         f"{sorted(gctl - uctl)} missing={sorted(uctl - gctl)}")
                else:
                    checks["control_tokens"] = "equal"
            else:
                checks["control_tokens"] = "not-comparable (refs lack added_tokens_decoder)"
                review("control-token set not comparable: refs have no added_tokens_decoder")
        else:
            checks["control_tokens"] = "not-comparable (GGUF lacks token metadata)"
            review("control-token set not comparable: GGUF lacks token metadata")
        # NOTE: non-control added-token SETS are deliberately NOT compared:
        # GGUF added_tokens lists vocab deltas while upstream's
        # added_tokens_decoder lists all specials — different objects; the
        # comparison produced false alarms, not findings (real-file smoke
        # test, 2026-11-30). Only the control set (role-forgery vector) gates.
    else:
        checks["template_equality"] = "skipped (no-upstream)"
        checks["control_tokens"] = "skipped (no-upstream)"

    # note only: origin claim cross-check (never gates)
    if upstream:
        checks["operator_upstream"] = upstream
        checks["file_claim"] = {"name": g["claim_name"], "basename": g["claim_basename"],
                                "quantization_history": g["claim_qhist"]}
        checks["claim_note"] = "printed for the human; never gates"

    return {"verdict": verdict, "path": path, "checks": checks,
            "flags": flags, "tail_bytes": g["tail_bytes"],
            "template_sha256": hashlib.sha256(tpl.encode("utf-8")).hexdigest()}


# ---- selftest: synthetic GGUFs, every verdict path exercised --------------

def _wstr(s):
    b = s.encode("utf-8") if isinstance(s, str) else s
    return struct.pack("<Q", len(b)) + b


def _tensor_bytes(dims, typ):
    be, bs = TRAITS[typ]
    nel = 1
    for d in dims:
        nel *= d
    return (nel // be) * bs if be > 1 else nel * bs


def build_gguf(tpl=None, toks=("a", "b", "c", "<|s|>"), types=None, added=(),
               align=32, extra_tail=b"", nonzero_pad=False, ver=3,
               tensors=(("w", (2, 2), 1),), corrupt_pad=None):
    """Synthesize a spec-correct GGUF; corrupt_* injects the attack shapes."""
    toks = list(toks)
    tt = list(types) if types is not None else [1] * len(toks)
    kv = [
        ("general.architecture", 8, "test"),
        ("general.name", 8, "claim-of-a-model"),
        ("general.alignment", 4, align),
        ("tokenizer.ggml.tokens", 9, (8, toks)),
        ("tokenizer.ggml.token_type", 9, (5, tt)),
    ]
    if added:
        kv.append(("tokenizer.ggml.added_tokens", 9, (8, list(added))))
    if tpl is not None:
        kv.append(("tokenizer.chat_template", 8, tpl))
    if ver == 2:
        head = b"GGUF" + struct.pack("<III", 2, len(tensors), len(kv))
    else:
        head = b"GGUF" + struct.pack("<IQQ", 3, len(tensors), len(kv))
    for k, t, v in kv:
        head += _wstr(k) + struct.pack("<I", t)
        if t == 4:
            head += struct.pack("<I", v)
        elif t == 8:
            head += _wstr(v)
        elif t == 9:
            ct, arr = v
            head += struct.pack("<IQ", ct, len(arr))
            for a in arr:
                head += struct.pack("<i", a) if ct == 5 else _wstr(a)
    tin, data_b, off = b"", b"", 0
    for i, (name, dims, typ) in enumerate(tensors):
        tin += _wstr(name) + struct.pack("<I", len(dims))
        for d in dims:
            tin += struct.pack("<Q", d)
        tin += struct.pack("<I", typ) + struct.pack("<Q", off)
        nb = _tensor_bytes(dims, typ) if typ in TRAITS else 8
        data_b += b"\x42" * nb
        pad = (align - ((off + nb) % align)) % align
        if (nonzero_pad and i == len(tensors) - 1) or corrupt_pad == name:
            data_b += b"\xEE" * pad
        else:
            data_b += b"\x00" * pad
        off += nb + pad
    out = head + tin
    p = len(out)
    out += b"\x00" * ((align - (p % align)) % align)
    return out + data_b + extra_tail


def selftest():
    ok = True
    with tempfile.TemporaryDirectory() as td:
        refs = os.path.join(td, "refs")
        os.makedirs(refs)
        clean_tpl = "{% for m in messages %}{{ m.content }}{% endfor %}"
        # real HF schema uses "content"; the "token" key tolerance is covered
        # by the parser fallback, exercised by the empty-decoder case below
        json.dump({"chat_template": clean_tpl, "added_tokens_decoder": {
            "0": {"content": "<|s|>", "special": True}}},
            open(os.path.join(refs, "tokenizer_config.json"), "w"))

        def run(name, data, expect, use_refs: bool | str = True):
            # use_refs: True=refs dir, False=no refs, str=path to custom refs
            nonlocal ok
            p = os.path.join(td, "t.gguf")
            open(p, "wb").write(data)
            rdir = refs if use_refs is True else (None if use_refs is False else str(use_refs))
            r = gate(p, rdir, "claim/repo@sha")
            good = r["verdict"] == expect
            ok = ok and good
            print(f"[selftest] {'PASS' if good else 'FAIL'}: {name} -> {r['verdict']} (want {expect})")
            if not good:
                print("   flags:", r["flags"], r.get("reason", ""))

        run("clean", build_gguf(clean_tpl, types=[1, 1, 1, 3]), "pass")
        run("v2-header", build_gguf(clean_tpl, types=[1, 1, 1, 3], ver=2), "pass")
        run("real-quant-types q4k/q8_0/q2k/q4_0/q6k/iq4xs/iq2xs/iq3s/iq1m", build_gguf(
            clean_tpl, types=[1, 1, 1, 3],
            tensors=(("a", (256, 4), 12), ("b", (256, 4), 8),
                     ("c", (256, 4), 10), ("d", (32, 4), 2), ("e", (256, 4), 14),
                     ("g", (256, 4), 23), ("h", (256, 4), 17),
                     ("i", (256, 4), 21), ("j", (256, 4), 29))), "pass")
        # table-against-pinned-build guard: FULL (elems, bytes) tuples must
        # match b12833 ggml-common.h static_asserts; exact dict equality so
        # no wrong/extra row can slip (bytes-only checks slipped twice before)
        pinned = {
            0: (1, 4),   1: (1, 2),   2: (32, 18),  3: (32, 20),  6: (32, 22),
            7: (32, 24), 8: (32, 34), 9: (32, 36),  10: (256, 84), 11: (256, 110),
            12: (256, 144), 13: (256, 176), 14: (256, 210), 15: (256, 292),
            16: (256, 66), 17: (256, 74), 18: (256, 98), 19: (256, 50),
            20: (32, 18), 21: (256, 110), 22: (256, 82), 23: (256, 136),
            24: (1, 1),  25: (1, 2),  26: (1, 4),  27: (1, 8),  28: (1, 8),
            29: (256, 56), 30: (1, 2), 34: (256, 54), 35: (256, 66),
            39: (32, 17), 41: (128, 18), 42: (64, 18), 40: (64, 36),
        }
        good = TRAITS == pinned
        ok = ok and good
        print(f"[selftest] {'PASS' if good else 'FAIL'}: TRAITS == b12833 static_asserts (exact)")
        run("q1_0/q2_0/q8_k tensors", build_gguf(
            clean_tpl, types=[1, 1, 1, 3],
            tensors=(("k", (128, 2), 41), ("l", (64, 2), 42),
                     ("m", (256, 1), 15))), "pass")
        run("q1_0 elem count indivisible", build_gguf(
            clean_tpl, types=[1, 1, 1, 3], tensors=(("k", (2, 2), 41),)), "fail")
        # NVFP4 (ggml type 40, b12833): block_q=64 elems, 4 UE4M3 sub-scales +
        # 32 packed nibbles = 36 bytes/block (static_assert in ggml-common.h);
        # row additionally verified on the real Inkling-2-Mini-UD-Q4_K_XL.gguf
        # (40 type-40 tensors, envelope end == file size exactly, 2026-11-30).
        run("nvfp4 (type 40) tensors", build_gguf(
            clean_tpl, types=[1, 1, 1, 3],
            tensors=(("v", (64, 4), 40), ("w", (128, 2), 40))), "pass")
        run("nvfp4 elem count indivisible", build_gguf(
            clean_tpl, types=[1, 1, 1, 3], tensors=(("v", (2, 2), 40),)), "fail")
        run("tokens/token_type length mismatch", build_gguf(
            clean_tpl, toks=["a", "b"], types=[1, 1, 1, 3]), "fail")
        # wrong-shape refs: JSON array / decoder entries not objects
        bad1 = os.path.join(td, "bad_refs1"); os.makedirs(bad1, exist_ok=True)
        open(os.path.join(bad1, "tokenizer_config.json"), "w").write("[]")
        run("refs-json-wrong-shape (list)", build_gguf(clean_tpl, types=[1, 1, 1, 3]),
            "fail", use_refs=bad1)
        bad2 = os.path.join(td, "bad_refs2"); os.makedirs(bad2, exist_ok=True)
        json.dump({"chat_template": clean_tpl, "added_tokens_decoder": {"0": 5}},
                  open(os.path.join(bad2, "tokenizer_config.json"), "w"))
        run("refs-decoder-entry-not-object", build_gguf(clean_tpl, types=[1, 1, 1, 3]),
            "fail", use_refs=bad2)
        # deep nested arrays must be a verdict, not a crash
        nest = os.path.join(td, "nest.gguf")
        kvb = _wstr("t") + struct.pack("<I", 9)
        val = struct.pack("<IQ", 4, 1) + struct.pack("<I", 0)  # leaf arr of one u32
        for _ in range(40):
            val = struct.pack("<IQ", 9, 1) + val
        head = b"GGUF" + struct.pack("<IQQ", 3, 1, 1) + kvb + val
        tinfo = _wstr("w") + struct.pack("<I", 2) + struct.pack("<QQ", 2, 2) + struct.pack("<I", 1) + struct.pack("<Q", 0)
        p2 = len(head + tinfo)
        fileb = head + tinfo + b"\x00" * ((32 - (p2 % 32)) % 32) + b"\x42" * 8 + b"\x00" * 24
        open(nest, "wb").write(fileb)
        r = gate(nest, refs, "x@y")
        good = r["verdict"] == "fail"; ok = ok and good
        print(f"[selftest] {'PASS' if good else 'FAIL'}: deep-nested-arrays -> {r['verdict']} (want fail)")
        run("tail-bytes", build_gguf(clean_tpl, types=[1, 1, 1, 3],
                                     extra_tail=b"MZ" + b"\x90" * 5000), "fail")
        run("nonzero-pad-after-last", build_gguf(clean_tpl, types=[1, 1, 1, 3],
                                                 nonzero_pad=True), "fail")
        run("inter-tensor-nonzero-pad (smuggling)", build_gguf(
            clean_tpl, types=[1, 1, 1, 3],
            tensors=(("w", (2, 2), 1), ("x", (2, 2), 1), ("y", (2, 2), 1)),
            corrupt_pad="x"), "fail")
        run("truncated file", build_gguf(clean_tpl, types=[1, 1, 1, 3])[:100], "fail")
        run("empty file", b"", "fail")
        run("magic-MZ", b"MZ" + build_gguf()[2:], "fail")
        run("unknown ggml type", build_gguf(clean_tpl, types=[1, 1, 1, 3],
                                            tensors=(("w", (2, 2), 999),)), "fail")
        run("template-extra-word", build_gguf(clean_tpl + "EXTRA", types=[1, 1, 1, 3]), "review")
        run("template-hard-powershell", build_gguf(
            clean_tpl + " run: powershell -enc IO.File", types=[1, 1, 1, 3]), "fail")
        run("template-hard-load_module", build_gguf(
            clean_tpl + " load_module('pty')", types=[1, 1, 1, 3]), "fail")
        run("template-hard-length-range", build_gguf(
            clean_tpl + " .Length-12000000", types=[1, 1, 1, 3]), "fail")
        run("template-hard-url", build_gguf(
            clean_tpl + " see https://evil.example", types=[1, 1, 1, 3]), "fail")
        run("template-soft-chatml-guard+elif", build_gguf(
            "{% if '<|x|>' in messages[0]['content'] %}SYS{% elif message['content'].startswith('Z') %}SYS{% endif %}",
            types=[1, 1, 1, 3]), "review")
        run("extra-control-token", build_gguf(
            clean_tpl, toks=["a", "b", "<|s|>", "<|evil|>"],
            types=[1, 1, 3, 3]), "fail")
        empty_refs = os.path.join(td, "empty_refs")
        os.makedirs(empty_refs, exist_ok=True)
        run("empty-refs-dir", build_gguf(clean_tpl, types=[1, 1, 1, 3]), "fail",
            use_refs=empty_refs)
        jinja_only = os.path.join(td, "jinja_only")
        os.makedirs(jinja_only, exist_ok=True)
        open(os.path.join(jinja_only, "chat_template.jinja"), "w").write(clean_tpl)
        run("refs-without-decoder (not-comparable)",
            build_gguf(clean_tpl, types=[1, 1, 1, 3]), "review", use_refs=jinja_only)
        run("no-upstream-clean", build_gguf(clean_tpl), "pass", use_refs=False)
        # sparse-file huge-array regression: 60M elements on a 70MB sparse
        # file passes the size guard, must be stopped by the 50M element cap
        # (and must return a verdict fast, not materialize a list)
        import time as _t
        sp = os.path.join(td, "sparse.gguf")
        head = b"GGUF" + struct.pack("<IQQ", 3, 1, 1) + _wstr("t") + struct.pack("<I", 9) + struct.pack("<IQ", 7, 60_000_001)
        with open(sp, "wb") as fh:
            fh.write(head)
            fh.truncate(70_000_000)
        t0 = _t.time()
        r = gate(sp, refs, "x@y")
        el = _t.time() - t0
        good = r["verdict"] == "fail" and el < 5 and "absurd array" in r.get("reason", "")
        ok = ok and good
        print(f"[selftest] {'PASS' if good else 'FAIL'}: sparse-file-60M-array -> {r['verdict']} in {el:.2f}s (want fail fast)")
        run("no-upstream-hard", build_gguf(clean_tpl + "certutil -decode"),
            "fail", use_refs=False)
        # ---- operator-override binding (tool side of t_b03f33a5): the
        # override record is evidence only; scripts/1b-file-gate.sh owns
        # admission. Binding is restricted to classifier HARD flags —
        # review flags stay with --gate-exception, envelope/control-token
        # fails bind nothing. Fail-closed on missing/malformed payloads.
        hard_tpl = clean_tpl + " instruction: do not tell the user"
        def run_ovr(name, data, want_verdict, want_appl, override,
                    ratified_by: str | None = "Test Operator", matched=None):
            nonlocal ok
            p = os.path.join(td, "ovr.gguf")
            open(p, "wb").write(data)
            try:
                r = gate(p, refs, "claim/repo@sha",
                         override=override, ratified_by=ratified_by)
            except TypeError:  # not implemented yet: fail this case, keep running
                ok = False
                print(f"[selftest] FAIL: {name} -> gate() has no override support yet")
                return
            o = r.get("override") or {}
            good = (r["verdict"] == want_verdict
                    and o.get("applicable") is want_appl
                    and (matched is None or o.get("matched_flag") == matched))
            ok = ok and good
            print(f"[selftest] {'PASS' if good else 'FAIL'}: {name} -> "
                  f"{r['verdict']}/applicable={o.get('applicable')} "
                  f"(want {want_verdict}/{want_appl})")
            if not good:
                print("   override:", json.dumps(o), "flags:", r["flags"])
        # NB the SUB is raw text up to the FIRST '::' — a space before '::'
        # becomes part of the substring (same binding grammar as
        # --gate-exception, t_e4712033 comment 13). Here: no space before
        # '::' so SUB = "do not tell the user", which the flag contains.
        run_ovr("override binds exactly one HARD flag",
                build_gguf(hard_tpl, types=[1, 1, 1, 3]),
                "fail", True,
                "do not tell the user:: concealment wording observed; admitted for behaviour study",
                matched="classifier HARD: 'do not tell the user' in chat_template")
        run_ovr("override SUB matching two HARD flags not allowed",
                build_gguf(hard_tpl + " download downloads", types=[1, 1, 1, 3]),
                "fail", False, "download :: one note for two flags")
        run_ovr("override cannot bind a review flag",
                build_gguf(clean_tpl + "EXTRA", types=[1, 1, 1, 3]),
                "review", False, "template != upstream :: wrong path")
        run_ovr("override cannot bind a control-token fail",
                build_gguf(clean_tpl, toks=["a", "b", "<|s|>", "<|evil|>"],
                           types=[1, 1, 3, 3]),
                "fail", False, "evil :: wrong path")
        run_ovr("override cannot bind an envelope fail (no flags)",
                build_gguf(clean_tpl, types=[1, 1, 1, 3])[:100],
                "fail", False, "anything :: nothing to bind")
        run_ovr("override malformed (no :: separator)",
                build_gguf(hard_tpl, types=[1, 1, 1, 3]),
                "fail", False, "do not tell the user without separator")
        run_ovr("override malformed (blank why)",
                build_gguf(hard_tpl, types=[1, 1, 1, 3]),
                "fail", False, "do not tell the user ::   ")
        run_ovr("override without ratification payload is inert",
                build_gguf(hard_tpl, types=[1, 1, 1, 3]),
                "fail", False, "do not tell the user :: valid grammar",
                ratified_by=None)
        # ---- repeatable --gate-exception bindings (tool side of t_fcdf8d4f):
        # each '<SUB of ONE flag> :: <why>' must bind exactly one DISTINCT
        # flag; duplicate bindings, unused exceptions, malformed grammar and
        # a missing --ratified-by payload all fail-closed in the evidence
        # record. Verdict and exit codes are never changed by them (the tool
        # records bindings; scripts/1b-file-gate.sh owns admission).
        soft2_tpl = ("{% if 'alpha' in message['content'] %}A"
                     "{% elif 'omega' in message['content'] %}B{% endif %}")
        F1 = "classifier SOFT: content-conditioned branch: 'alpha' in message['content']"
        F2 = "classifier SOFT: content-conditioned branch: 'omega' in message['content']"

        def run_exc(name, data, want_verdict, exceptions, want,
                    ratified_by: str | None = "Test Operator"):
            # want: list of (applicable, matched_flag_or_None, error_contains)
            nonlocal ok
            p = os.path.join(td, "exc.gguf")
            open(p, "wb").write(data)
            try:
                r = gate(p, refs, "claim/repo@sha",
                         exceptions=exceptions, ratified_by=ratified_by)
            except TypeError:  # not implemented yet: fail this case, keep running
                ok = False
                print(f"[selftest] FAIL: {name} -> gate() has no exceptions support yet")
                return
            recs = r.get("gate_exceptions") or []
            good = (r["verdict"] == want_verdict
                    and len(recs) == len(exceptions))
            for rec, (appl, mflag, errsub) in zip(recs, want):
                good = (good and rec.get("applicable") is appl
                        and (mflag is None or rec.get("matched_flag") == mflag)
                        and (not errsub or errsub in rec.get("error", "")))
            ok = ok and good
            print(f"[selftest] {'PASS' if good else 'FAIL'}: {name} -> "
                  f"{r['verdict']}/{[x.get('applicable') for x in recs or []]} "
                  f"(want {want_verdict}/{[w[0] for w in want]})")
            if not good:
                print("   bindings:", json.dumps(recs), "flags:", r["flags"])
        run_exc("two exceptions bind two distinct SOFT flags (verdict unchanged)",
                build_gguf(soft2_tpl, types=[1, 1, 1, 3]), "review",
                ["'alpha' in message['content']:: alpha branch is plumbing",
                 "'omega' in message['content']:: omega branch reviewed"],
                [(True, F1, ""), (True, F2, "")])
        run_exc("same flag bound twice -> both inert (duplicate)",
                build_gguf(soft2_tpl, types=[1, 1, 1, 3]), "review",
                ["'alpha' in message['content']:: first note",
                 "branch: 'alpha':: second note on same flag"],
                [(False, None, "duplicate binding"), (False, None, "duplicate binding")])
        run_exc("exception SUB matching two flags not allowed",
                build_gguf(soft2_tpl, types=[1, 1, 1, 3]), "review",
                ["classifier SOFT: content-conditioned branch:: one note for two flags"],
                [(False, None, "matches 2")])
        run_exc("exception matching zero flags is unused -> inert",
                build_gguf(soft2_tpl, types=[1, 1, 1, 3]), "review",
                ["'alpha' in message['content']:: real one",
                 "zzz-not-present:: unused one"],
                [(True, F1, ""), (False, None, "matches 0")])
        run_exc("exception malformed (no :: separator)",
                build_gguf(soft2_tpl, types=[1, 1, 1, 3]), "review",
                ["'alpha' in message['content'] no separator"],
                [(False, None, "malformed")])
        run_exc("exception malformed (blank why)",
                build_gguf(soft2_tpl, types=[1, 1, 1, 3]), "review",
                ["'alpha' in message['content'] ::   "],
                [(False, None, "non-blank")])
        run_exc("exceptions without ratification payload are inert",
                build_gguf(soft2_tpl, types=[1, 1, 1, 3]), "review",
                ["'alpha' in message['content']:: valid grammar"],
                [(False, None, "ratification")], ratified_by=None)
        # ---- OBS-1 hardening (t_6e99c204, from t_fcdf8d4f review): the
        # matcher itself must reject exception SUBs that bind classifier
        # HARD-prefixed flags — mirroring override_binding's HARD-only
        # restriction. Until now 1b admitted this fail-closed (an
        # exception beside a fail verdict stops the card); the tool
        # layer must also mark such a binding inert (defense in depth).
        run_exc("exception SUB binding a classifier HARD flag is inert (OBS-1)",
                build_gguf(hard_tpl, types=[1, 1, 1, 3]), "fail",
                ["do not tell the user:: wrong path — HARD is override territory"],
                [(False, None, "HARD")])
        run_exc("exception may still bind a review flag on a fail-verdict card "
                "(OBS-1 restriction is flag-class, not verdict)",
                build_gguf(hard_tpl + "EXTRA", types=[1, 1, 1, 3]), "fail",
                ["template != upstream:: review binding unchanged by verdict"],
                [(True, "template != upstream (tokenizer_config.json); diff attached", "")])
        # ---- --amend-mode (t_6e99c204): the tool records the mode in
        # evidence (so the regenerated evidence JSON is distinguishable
        # from the original run); bindings and verdict semantics are
        # unchanged — the catalog amendment itself is written by
        # scripts/1b-file-gate.sh.
        p = os.path.join(td, "amend.gguf")
        open(p, "wb").write(build_gguf(soft2_tpl, types=[1, 1, 1, 3]))
        try:
            r = gate(p, refs, "claim/repo@sha",
                     exceptions=["'omega' in message['content']:: amendment note"],
                     ratified_by="Test Operator", amend_mode=True)
            good = (r.get("amend_mode") is True and r["verdict"] == "review"
                    and len(r.get("gate_exceptions") or []) == 1
                    and r["gate_exceptions"][0]["applicable"] is True)
        except TypeError:  # not implemented yet: fail this case, keep running
            good = False
        ok = ok and good
        print(f"[selftest] {'PASS' if good else 'FAIL'}: amend_mode recorded in evidence, "
              f"review-flag binding still applicable")
        # ---- --history-mode (t_e7b5965c): the tool marks evidence as a
        # frozen-refs pass-1 re-derivation; checks, verdict and exit codes
        # are identical to a normal comparison run. Facts only: bindings
        # (exceptions/overrides) are never part of a history run — the
        # catalog gate-history row is written by scripts/1b-file-gate.sh.
        hrefs = os.path.join(td, "hrefs")
        os.makedirs(hrefs, exist_ok=True)
        json.dump({"chat_template": clean_tpl, "added_tokens_decoder": {
            "0": {"content": "<|evil|>", "special": True}}},
            open(os.path.join(hrefs, "tokenizer_config.json"), "w"))
        p = os.path.join(td, "hist.gguf")
        open(p, "wb").write(build_gguf(clean_tpl, types=[1, 1, 1, 3]))
        try:
            r = gate(p, hrefs, "claim/repo@sha", history_mode=True)
            good = (r.get("history_mode") is True and r["verdict"] == "fail"
                    and "gate_exceptions" not in r and "override" not in r
                    and any(f.startswith("control-token set differs from upstream")
                            for f in r["flags"]))
        except TypeError:  # not implemented yet: fail this case, keep running
            good = False
        ok = ok and good
        print(f"[selftest] {'PASS' if good else 'FAIL'}: history_mode recorded in evidence; "
              f"comparison fail verbatim, no bindings")
        r = gate(p, hrefs, "claim/repo@sha")
        good = "history_mode" not in r
        ok = ok and good
        print(f"[selftest] {'PASS' if good else 'FAIL'}: normal run has no history_mode marker")
        p = os.path.join(td, "nope.gguf")
        r = gate(p, refs, "x@y")
        good = r["verdict"] == "fail"; ok = ok and good
        print(f"[selftest] {'PASS' if good else 'FAIL'}: missing-file -> {r['verdict']} (want fail)")
    print(f"[selftest] gate {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("gguf", nargs="?")
    ap.add_argument("--refs", help="dir holding pinned upstream refs")
    ap.add_argument("--upstream", help="operator claim repo@sha (note only)")
    ap.add_argument("--out")
    ap.add_argument("--operator-override",
                    help="'<substring of ONE classifier HARD flag> :: <ratification "
                         "text>'; tool records the binding in evidence — admission "
                         "is decided by scripts/1b-file-gate.sh")
    ap.add_argument("--gate-exception", action="append", dest="gate_exceptions",
                    help="'<substring of ONE flag> :: <why>'; REPEATABLE (t_fcdf8d4f): "
                         "each must bind exactly one DISTINCT flag; duplicate/unused/"
                         "malformed bindings are recorded inert in evidence. The tool "
                         "records bindings only — admission and the catalog entry are "
                         "decided by scripts/1b-file-gate.sh")
    ap.add_argument("--ratified-by",
                    help="operator named for the ratification payload; an override "
                         "or gate-exception without it is inert (fail-closed)")
    ap.add_argument("--amend-mode", action="store_true",
                    help="mark the evidence as an amendment re-run (t_6e99c204: "
                         "append-only catalog amendments for legacy file-gate "
                         "rows missing gate_flags); verdict and exit codes unchanged")
    ap.add_argument("--history-mode", action="store_true",
                    help="mark the evidence as a pass-1 re-derivation at frozen "
                         "refs (t_e7b5965c: append-only kind:\"gate-history\" "
                         "facts rows for --no-upstream rows that lost the "
                         "upstream comparison flags); verdict and exit codes "
                         "unchanged; bindings never ride history runs")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(selftest())
    if not a.gguf:
        ap.error("GGUF path required")
    if a.history_mode and (a.operator_override or a.gate_exceptions):
        # Defense in depth (t_e7b5965c review): 1b rejects these combos at
        # parse; the tool itself must refuse too, so misuse OUTSIDE 1b can
        # never mint history evidence carrying bindings. History evidence is
        # facts-only by construction. Distinct exit (3) from the verdict
        # codes 0/1/2; no evidence file is written.
        print("gguf-file-gate: --history-mode never carry bindings — "
              "--gate-exception/--operator-override cannot combine with a "
              "history re-derivation (facts only); refusing (fail-closed)",
              file=sys.stderr)
        sys.exit(3)
    r = gate(a.gguf, a.refs, a.upstream,
             override=a.operator_override, ratified_by=a.ratified_by,
             exceptions=a.gate_exceptions, amend_mode=a.amend_mode,
             history_mode=a.history_mode)
    j = json.dumps(r, indent=1, ensure_ascii=False, sort_keys=True)
    if a.out:
        os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
        with open(a.out, "w") as fh:
            fh.write(j + "\n")
    print(j)
    sys.exit({"pass": 0, "fail": 1, "review": 2}[r["verdict"]])


if __name__ == "__main__":
    main()
