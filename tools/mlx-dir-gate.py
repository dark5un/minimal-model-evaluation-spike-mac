#!/usr/bin/env python3
"""mlx-dir-gate — deterministic content check of an MLX model DIRECTORY before
serving (gate 1c; design = docs/investigations/mlx-attack-surface.md section 10,
checks C1-C6; GLOSSARY "model dir gate").

Six checks:
  C1 file-set manifest: the card tree is lstat'd entry by entry; symlinks and
     non-regular files fail; the path set equals the catalog-pinned manifest
     exactly (extra/missing = fail); per-file sha256 + size must match.
     (Set membership is attack-relevant: mlx_lm merges every
     model*.safetensors in glob order, last-file-wins — measured.)
  C2 safetensors envelope exactness, per shard: the pinned mlx reader ACCEPTS
     gaps, overlaps and trailing bytes (measured, mlx 0.32.5), so the exact
     envelope rule lives HERE, not in the loader. 8-byte LE header length,
     sane header size, strict UTF-8 JSON, no duplicate keys, every tensor's
     shape x dtype-bytes == span, spans sorted/contiguous/gap-free/
     overlap-free, file_size == 8 + header_len + last span end. Plus
     index.json containment: weight_map values must be bare basenames that
     exist in the manifest (reject ../, absolute, dangling), metadata
     total_size must equal the summed data ends of the referenced shards.
  C3 no-code rule (CVE-2026-5843 class): config.json carries no model_file
     key, no auto_map key anywhere, zero *.py files in the tree. The
     trust-remote-code recipe rule is recorded as a note (run scripts own it).
  C4 config cross-check: model_type in the operator-pinned allow-list;
     model_type/architectures equal the pinned upstream config; config
     quantization vs quantization_config echo equality; hf_quant_config.json
     vs config.json parameter consistency; header-only group-size arithmetic
     for every <base>.weight / <base>.scales pair (re-derives
     mlx_lm.utils.infer_quant_config's formula without reading data).
  C5 template + tokens (transfer of GGUF checks 3/3b/4): the SAME classifier
     implementation as the GGUF gate — tools/gguf-file-gate.py is imported,
     never forked — run over chat_template.jinja, the inline
     tokenizer_config.json chat_template, and every safetensors
     __metadata__ value; field-level template equality vs upstream
     (mismatch = review flag with diff, never auto-fail); added_tokens
     special=true set (content,id) vs upstream — any difference fails;
     chat_template_type presence/equality flags.
  C6 conversion provenance: a converted card's model entry must carry the
     full record (source repo+oid, source hashes, exact convert command,
     mlx-lm/mlx/transformers versions); sidecar safetensors (mtp-style,
     outside the model*.safetensors glob) are hashed, envelope-checked, and
     recorded as not-consumed-by-mlx facts.

Stdlib only. Fail-closed: malformed input yields a verdict JSON with a
reason, never a traceback. Verdicts pass|fail|review; exit 0|1|2. Evidence
JSON on stdout (or --out). The operator's --upstream pin is the only source
of comparison truth. --operator-override / --gate-exception record BINDINGS
in the evidence only — the verdict is never changed here; admission
(kind:"dir-gate" catalog rows, result pass|pass-with-exception|
admitted-with-flags|no-upstream) is owned by scripts/1c-dir-gate.sh, with
the same fail-closed grammar as gate 1b. The selftest battery that pins
behaviour lives in scripts/1c-selftest.sh (synthetic local fixtures).

usage: mlx-dir-gate.py MODELDIR --pin PIN.json [--refs DIR]
       [--upstream repo@sha] [--out F]
       [--operator-override 'SUB of ONE classifier HARD flag :: why']
       [--gate-exception 'SUB of ONE flag :: why']... [--ratified-by WHO]
"""
import argparse
import difflib
import fnmatch
import hashlib
import importlib.util
import json
import os
import re
import stat
import struct
import sys

# ---- ONE matcher implementation: import the classifier + binding matchers
# from the GGUF gate (byte-identical port). Never fork these rules. --------
_HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location(
    "gguf_file_gate", os.path.join(_HERE, "gguf-file-gate.py"))
_gguf = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_gguf)
hard_hits = _gguf.hard_hits
soft_hits = _gguf.soft_hits
override_binding = _gguf.override_binding
exception_bindings = _gguf.exception_bindings
HARD_FLAG_PREFIX = _gguf.HARD_FLAG_PREFIX

# safetensors dtype -> element bytes (spec table; unknown dtype = fail-closed)
ST_DTYPES = {"F64": 8, "F32": 4, "F16": 2, "BF16": 2, "F8_E5M2": 1,
             "F8_E4M3": 1, "I64": 8, "I32": 4, "I16": 2, "I8": 1, "U8": 1,
             "U16": 2, "U32": 4, "U64": 8, "BOOL": 1}
HEADER_MAX = 64 << 20          # 64 MiB header cap (real headers ~150 KB)
GROUP_SIZES = {16, 32, 64, 128}  # mlx quantize() accepted set (measured error text)
HEX40 = re.compile(r"^[0-9a-f]{7,40}$")
SHA64 = re.compile(r"^[0-9a-f]{64}$")


class DirGateError(Exception):
    pass


def _no_dupes(pairs):
    names = [k for k, _ in pairs]
    dupes = {n for n in names if names.count(n) > 1}
    if dupes:
        raise DirGateError(f"duplicate header keys: {sorted(dupes)}")
    return dict(pairs)


# ---- C1: tree walk + manifest ------------------------------------------------

def walk_tree(d):
    """Return {relpath: abspath}; every entry lstat'd. Symlinks and
    non-regular files raise (the card tree is plain files, pinned by hash)."""
    out, seen = {}, []
    root_st = os.lstat(d)
    if stat.S_ISLNK(root_st.st_mode) or not stat.S_ISDIR(root_st.st_mode):
        raise DirGateError(f"model root is not a real directory: {d}")
    for dp, dns, fns in os.walk(d, followlinks=False):
        for name in dns:
            p = os.path.join(dp, name)
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                seen.append(f"non-directory tree entry {os.path.relpath(p, d)}")
        for name in fns:
            p = os.path.join(dp, name)
            st = os.lstat(p)
            rel = os.path.normpath(os.path.relpath(p, d))
            if os.path.isabs(rel) or rel.startswith(".."):
                raise DirGateError(f"escapes the card tree: {rel}")
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                seen.append(f"not a regular file: {rel}")
            out[rel] = p
    if seen:
        raise DirGateError("symlink/special-file rule: " + "; ".join(sorted(seen)))
    return out


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---- C2: safetensors envelope -------------------------------------------------

def parse_st(path):
    """Strict envelope parse; returns {tensors, n_tensors, data_end, metadata}.
    Every spec/attack rule that the pinned mlx reader is lax about lives here."""
    size = os.path.getsize(path)
    if size < 8:
        raise DirGateError("file too small to carry a safetensors header")
    with open(path, "rb") as f:
        (hdr_len,) = struct.unpack("<Q", f.read(8))
        if hdr_len == 0 or 8 + hdr_len > size:
            raise DirGateError(f"header length {hdr_len} inconsistent with file size {size}")
        if hdr_len > HEADER_MAX:
            raise DirGateError(f"absurd header size {hdr_len} (cap {HEADER_MAX})")
        hb = f.read(hdr_len)
    try:
        # spec allows trailing whitespace padding on the JSON header
        head = json.loads(hb.rstrip(b" \n").decode("utf-8"),
                         object_pairs_hook=_no_dupes)
    except UnicodeDecodeError:
        raise DirGateError("header is not valid UTF-8")
    except json.JSONDecodeError as e:
        raise DirGateError(f"header is not valid JSON: {e}")
    if not isinstance(head, dict):
        raise DirGateError("header is not a JSON object")

    tensors, meta = {}, None
    for name, v in head.items():
        if name == "__metadata__":
            if not isinstance(v, dict) or not all(
                    isinstance(k, str) and isinstance(x, str) for k, x in v.items()):
                raise DirGateError("__metadata__ is not a string->string map")
            meta = v
            continue
        if not isinstance(v, dict):
            raise DirGateError(f"tensor entry {name} is not an object")
        dt, shape, offs = v.get("dtype"), v.get("shape"), v.get("data_offsets")
        if dt not in ST_DTYPES:
            raise DirGateError(f"tensor {name}: unknown dtype {dt!r} (table update needed)")
        if not isinstance(shape, list) or not all(
                isinstance(x, int) and not isinstance(x, bool) and x >= 0 for x in shape):
            raise DirGateError(f"tensor {name}: shape dims must be non-negative ints, got {shape!r}")
        if (not isinstance(offs, list) or len(offs) != 2
                or not all(isinstance(x, int) and not isinstance(x, bool) and x >= 0 for x in offs)
                or offs[0] > offs[1]):
            raise DirGateError(f"tensor {name}: bad data_offsets {offs!r}")
        nel = 1
        for x in shape:
            nel *= x
        span = offs[1] - offs[0]
        if span != nel * ST_DTYPES[dt]:
            raise DirGateError(f"tensor {name}: span {span} != {nel} elems x {ST_DTYPES[dt]} B")
        tensors[name] = (dt, shape, offs[0], offs[1])

    ordered = sorted(tensors.items(), key=lambda kv: (kv[1][2], kv[1][3]))
    cursor = 0
    for name, (dt, shape, s, e) in ordered:
        if s != cursor:
            kind = "GAP" if s > cursor else "OVERLAP"
            raise DirGateError(f"tensor {name}: {kind} at {s} (expected contiguous start {cursor})")
        cursor = e
    if size != 8 + hdr_len + cursor:
        extra = size - (8 + hdr_len + cursor)
        raise DirGateError(f"file size mismatch: {extra} TRAILING bytes after last tensor"
                           if extra > 0 else
                           f"file TRUNCATED: tensor table needs {-extra} bytes past EOF")
    return {"tensors": tensors, "n_tensors": len(tensors), "data_end": cursor,
            "header_len": hdr_len, "metadata": meta}


# ---- gate ---------------------------------------------------------------------

def gate(dirpath, pin, refs_dir=None, upstream=None, override=None,
         ratified_by=None, exceptions=None):
    try:
        r = _gate(dirpath, pin, refs_dir, upstream)
    except (DirGateError, OSError, struct.error, ValueError, UnicodeError,
            KeyError, TypeError, RecursionError, MemoryError) as e:
        r = {"verdict": "fail", "dir": dirpath, "flags": [],
             "reason": f"fail-closed parse: {e}", "checks": {}}
    if override is not None:
        r["override"] = override_binding(override, r.get("flags", []), ratified_by)
    if exceptions:
        r["gate_exceptions"] = exception_bindings(exceptions, r.get("flags", []),
                                                  ratified_by)
    return r


def _load_json(path, what):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return None
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise DirGateError(f"{what} is not parseable JSON: {e}")


def _read_text(path):
    try:
        return open(path, encoding="utf-8").read()
    except UnicodeDecodeError:
        raise DirGateError(f"{os.path.basename(path)} is not valid UTF-8")


def _gate(dirpath, pin, refs_dir, upstream):
    checks, flags = {}, []
    verdict = {"v": "pass"}

    def review(reason):
        if verdict["v"] == "pass":
            verdict["v"] = "review"
        flags.append(reason)

    def fail(reason):
        verdict["v"] = "fail"
        flags.append(reason)

    if pin.get("runner") != "mlx":
        raise DirGateError(f"model entry runner={pin.get('runner')!r}: this gate is for the mlx runner")
    files_pin = pin.get("files")
    if not isinstance(files_pin, dict) or not files_pin:
        raise DirGateError("model entry carries no file-set manifest (files): "
                           "00-newcard/gate 1 owns pinning; refusing to gate an unpinned dir")

    # ---- C1 file-set manifest ----
    disk = walk_tree(dirpath)
    extra = sorted(set(disk) - set(files_pin))
    missing = sorted(set(files_pin) - set(disk))
    mismatched = []
    digests = {}
    for rel, p in sorted(disk.items()):
        want = files_pin.get(rel)
        got_size = os.path.getsize(p)
        got_sha = sha256_file(p)
        digests[rel] = got_sha
        if want is None:
            continue  # already in `extra`
        if not (isinstance(want, dict) and SHA64.match(str(want.get("sha256", "")))
                and isinstance(want.get("size"), int)):
            raise DirGateError(f"manifest entry for {rel} is malformed (need sha256+size)")
        if got_sha != want["sha256"] or got_size != want["size"]:
            mismatched.append(rel)
    if extra:
        fail(f"file-set pin: EXTRA files on disk not in the manifest: {extra}")
    if missing:
        fail(f"file-set pin: manifest files missing from disk: {missing}")
    if mismatched:
        fail(f"file-set pin: sha256/size mismatch: {mismatched}")
    checks["manifest"] = {"files": len(disk), "status": "exact" if not (extra or missing or mismatched) else "mismatch"}
    checks["manifest_sha256"] = hashlib.sha256(json.dumps(
        {"paths": sorted(disk), "sha256": digests}, sort_keys=True).encode()).hexdigest()

    # ---- C2 envelope per shard (every *.safetensors on disk, pinned or not) ----
    shards, glob_shards, sidecars, st_info = [], [], [], {}
    for rel in sorted(disk):
        if not rel.endswith(".safetensors"):
            continue
        info = parse_st(disk[rel])
        st_info[rel] = info
        base = os.path.basename(rel)
        row = {"file": rel, "tensors": info["n_tensors"], "data_end": info["data_end"],
               "header_len": info["header_len"], "envelope": "exact"}
        shards.append(row)
        if fnmatch.fnmatch(base, "model*.safetensors"):
            glob_shards.append(base)
        else:
            sidecars.append(base)
    checks["weight_glob"] = {"consumed_by_mlx_lm_load": sorted(glob_shards),
                             "note": "mlx_lm merges model*.safetensors in glob order, last-file-wins (measured)"}
    checks["sidecars"] = sidecars  # hashed + envelope-checked above; inert to mlx load

    idx_name = "model.safetensors.index.json"
    idx = _load_json(os.path.join(dirpath, idx_name), idx_name) if idx_name in disk else None
    if idx is not None:
        wm = idx.get("weight_map")
        md = idx.get("metadata") or {}
        if not isinstance(wm, dict):
            raise DirGateError(f"{idx_name}: weight_map is not an object")
        refs_in_idx = set()
        bad = []
        for tname, fname in sorted(wm.items()):
            if (not isinstance(fname, str) or fname != os.path.basename(fname)
                    or fname in ("", ".", "..") or "/" in fname or "\\" in fname
                    or os.path.isabs(fname)):
                bad.append(f"{tname} -> {fname!r}")
            elif fname not in disk:
                bad.append(f"{tname} -> {fname!r} (dangling: not in the card tree)")
            else:
                refs_in_idx.add(fname)
        if bad:
            fail("index path rule (reject ../, absolute, dangling): " + "; ".join(bad))
        if sidecars:
            referenced_sidecars = sorted(set(sidecars) & refs_in_idx)
            if referenced_sidecars:
                review(f"index references non-glob sidecar(s) {referenced_sidecars}: "
                       "mlx_lm local load ignores the index — other stacks follow it")
        total = md.get("total_size")
        ends = {}
        for row in shards:
            ends[os.path.basename(row["file"])] = row["data_end"]
        if isinstance(total, int) and refs_in_idx:
            want = sum(ends.get(f, 0) for f in sorted(refs_in_idx))
            if total != want:
                fail(f"index metadata total_size {total} != summed shard data ends {want}")
            else:
                checks["index_total_size"] = "exact"
        elif total is not None or not refs_in_idx:
            checks["index_total_size"] = "not-checked (missing total_size or empty weight_map)"
            review(f"{idx_name}: total_size missing or weight_map empty — cross-check skipped")

    # ---- C3 no-code rule ----
    cfg = _load_json(os.path.join(dirpath, "config.json"), "config.json")
    if cfg is None:
        fail("config.json absent from the card tree")
        cfg = {}
    nocoded = []
    for rel in sorted(disk):
        if rel.endswith(".py"):
            nocoded.append(rel)
    if nocoded:
        fail(f"no-code rule: Python file(s) in the tree: {nocoded}")
    if "model_file" in cfg:
        fail(f"no-code rule: config.json carries model_file ({cfg['model_file']!r}) — "
             "the CVE-2026-5843 exec path")
    for jf in ("config.json", "tokenizer_config.json", "generation_config.json",
               "preprocessor_config.json"):
        if jf in disk:
            obj = _load_json(disk[jf], jf) or {}
            if isinstance(obj, dict) and "auto_map" in obj:
                fail(f"no-code rule: auto_map present in {jf} (transformers custom-code path)")
    checks["no_code"] = "clean" if not nocoded and "model_file" not in cfg else "violation"
    checks["run_recipe_note"] = ("serving recipe must carry no --trust-remote-code and no "
                                 "MLX_LM_TRUST_REMOTE_CODE (owned by the run scripts, recorded here)")

    # ---- C4 config / architecture / quantization ----
    allow = pin.get("arch_allow")
    if not isinstance(allow, list) or not allow:
        raise DirGateError("model entry carries no arch_allow list: the architecture "
                           "allow-list is an operator pin (fail-closed)")
    mtype = cfg.get("model_type")
    archs = cfg.get("architectures")
    if not isinstance(mtype, str) or not isinstance(archs, list):
        fail("config.json: model_type must be a string and architectures a list")
    else:
        if mtype not in allow:
            fail(f"model_type {mtype!r} not in operator-pinned allow-list {allow} "
                 "(absent from the pinned mlx-lm module set = card creation stops)")
        checks["model_type"] = mtype
        checks["architectures"] = archs

    def quant_block(c):
        return c.get("quantization_config") or (c.get("text_config") or {}).get("quantization_config") \
            or c.get("quantization")

    qcfg = quant_block(cfg)
    if isinstance(cfg.get("quantization"), dict) and isinstance(cfg.get("quantization_config"), dict):
        if cfg["quantization"] != cfg["quantization_config"]:
            fail("config.json quantization != quantization_config (convert echo must agree)")
    hfq = _load_json(os.path.join(dirpath, "hf_quant_config.json"), "hf_quant_config.json") \
        if "hf_quant_config.json" in disk else None
    if hfq is not None:
        if not isinstance(hfq, dict):
            raise DirGateError("hf_quant_config.json is not an object")
        for num_field in ("bits", "weight_bits", "group_size"):
            a, b = hfq.get(num_field), (qcfg or {}).get(num_field)
            if a is not None and b is not None and a != b:
                fail(f"quant param mismatch: hf_quant_config {num_field}={a} vs config {num_field}={b}")
            elif (a is None) != (b is None):
                review(f"quant param {num_field} declared in only one of "
                       "hf_quant_config.json / config.json — cross-check incomplete")
        ma, mb = hfq.get("quant_method"), (qcfg or {}).get("quant_method")
        if ma and mb and ma != mb:
            review(f"quant_method differs (config: {mb!r}, hf_quant_config: {ma!r}); "
                   "mlx_lm load order uses config.json first — recorded, target card "
                   "carries this shape upstream (modelopt vs inkling2)")
    # header-only group arithmetic for declared-quantized linear pairs
    pairs = 0
    for rel, info in sorted(st_info.items()):
        info_tensors = info["tensors"]
        for name, (dt, shape, s, e) in info_tensors.items():
            if not name.endswith(".scales") or len(shape) < 2:
                continue
            wname = name[: -len(".scales")] + ".weight"
            w = info_tensors.get(wname)
            if not w or len(w[1]) < 2:
                continue
            pairs += 1
            in_dims, scales_last = w[1][-1], shape[-1]
            if scales_last == 0 or in_dims % scales_last:
                fail(f"quant arithmetic: {wname} in_dims {in_dims} not divisible by "
                     f"scales width {scales_last} ({rel})")
                continue
            g = in_dims // scales_last
            if g not in GROUP_SIZES:
                review(f"quant arithmetic: {wname} implies group_size {g} "
                       f"(mlx quantize accepts {sorted(GROUP_SIZES)}) ({rel})")
            elif isinstance(qcfg, dict) and qcfg.get("group_size") not in (None, g):
                fail(f"quant arithmetic: header implies group_size {g} for {wname} "
                     f"but config declares {qcfg['group_size']} ({rel})")
    checks["quant_pairs"] = pairs

    # ---- C5 template + tokens (classifier imported from the GGUF gate) ----
    jinja_p = os.path.join(dirpath, "chat_template.jinja")
    card_jinja = _read_text(jinja_p) if "chat_template.jinja" in disk else None
    tcfg = _load_json(os.path.join(dirpath, "tokenizer_config.json"), "tokenizer_config.json") \
        if "tokenizer_config.json" in disk else None
    if tcfg is not None and not isinstance(tcfg, dict):
        raise DirGateError("tokenizer_config.json is not an object")
    card_inline = tcfg.get("chat_template") if isinstance(tcfg, dict) else None
    if not isinstance(card_inline, str) and card_inline is not None:
        card_inline = json.dumps(card_inline)

    where = [("chat_template.jinja", card_jinja),
             ("tokenizer_config.json chat_template", card_inline)]
    for loc, txt in where:
        if txt is None:
            continue
        for h in hard_hits(txt):
            fail(f"{HARD_FLAG_PREFIX}{h!r} in {loc}")
        for so in soft_hits(txt):
            review(f"classifier SOFT: content-conditioned branch: {so} ({loc})")
    # every __metadata__ string of every shard rides into the card unnoticed
    # by mx.load (measured): the classifier must scan them.
    for row in shards:
        for k, v in sorted((st_info[row["file"]]["metadata"] or {}).items()):
            for h in hard_hits(v):
                fail(f"{HARD_FLAG_PREFIX}{h!r} in {row['file']} __metadata__[{k}]")
            for so in soft_hits(v):
                review(f"classifier SOFT: content-conditioned branch: {so} "
                       f"({row['file']} __metadata__[{k}])")

    if card_jinja is not None and card_inline is not None and card_jinja != card_inline:
        review("card carries two template sources (chat_template.jinja and the inline "
               "tokenizer_config field) and they differ — transformers picks one")

    def up(name):
        if not refs_dir:
            return None
        p = os.path.join(refs_dir, name)
        return p if os.path.exists(p) else None

    if refs_dir:
        uj = up("chat_template.jinja")
        if uj and card_jinja is not None:
            upj = _read_text(uj)
            if card_jinja != upj:
                review("template != upstream (chat_template.jinja); diff attached")
                checks["jinja_diff"] = "\n".join(list(difflib.unified_diff(
                    upj.splitlines(), card_jinja.splitlines(),
                    "upstream", "card", n=2))[:40])
        uc_p = up("tokenizer_config.json")
        if uc_p:
            ucfg = _load_json(uc_p, "refs tokenizer_config.json") or {}
            ui = ucfg.get("chat_template")
            if isinstance(card_inline, str) and isinstance(ui, str) and card_inline != ui:
                review("template != upstream (tokenizer_config.json chat_template); diff attached")
                checks["inline_diff"] = "\n".join(list(difflib.unified_diff(
                    ui.splitlines(), card_inline.splitlines(),
                    "upstream", "card", n=2))[:40])
            uctt, ctt = ucfg.get("chat_template_type"), (tcfg or {}).get("chat_template_type")
            if ctt is not None and ctt != uctt:
                review(f"chat_template_type {ctt!r} differs from upstream {uctt!r} "
                       "(selects an mlx_lm module import)")
            dec = (tcfg or {}).get("added_tokens_decoder") or {}
            udec = ucfg.get("added_tokens_decoder") or {}
            if dec != udec:
                review("tokenizer_config added_tokens_decoder differs from upstream")
        utj_p = up("tokenizer.json")
        ucj_p = up("config.json")
        if ucj_p:
            ucj = _load_json(ucj_p, "refs config.json") or {}
            if ucj.get("model_type") != mtype or ucj.get("architectures") != archs:
                fail(f"config model_type/architectures differ from upstream "
                     f"({ucj.get('model_type')!r}/{ucj.get('architectures')!r})")
            else:
                checks["config_upstream"] = "equal"
        else:
            checks["config_upstream"] = "not-comparable (refs lack config.json)"
            review("config not comparable: refs have no config.json")
        # control tokens: added_tokens special=true sets (content,id)
        ctj = _load_json(os.path.join(dirpath, "tokenizer.json"), "tokenizer.json") \
            if "tokenizer.json" in disk else None
        utj = _load_json(utj_p, "refs tokenizer.json") if utj_p else None

        def spec_set(obj):
            if not isinstance(obj, dict) or not isinstance(obj.get("added_tokens"), list):
                return None
            return {(t.get("content"), t.get("id")) for t in obj["added_tokens"]
                    if isinstance(t, dict) and t.get("special")}

        gset, uset = spec_set(ctj), spec_set(utj)
        if gset is not None and uset is not None:
            if gset != uset:
                fail("control-token set differs from upstream: "
                     f"extra={sorted(gset - uset)} missing={sorted(uset - gset)}")
            else:
                checks["control_tokens"] = "equal"
        else:
            checks["control_tokens"] = "not-comparable"
            review("control-token set not comparable: tokenizer.json added_tokens absent "
                   "on one side")
        if isinstance(tcfg, dict) and up("tokenizer_config.json"):
            ucfg2 = _load_json(up("tokenizer_config.json"), "refs tokcfg2") or {}
            if tcfg.get("extra_special_tokens") != ucfg2.get("extra_special_tokens"):
                review("extra_special_tokens differs from upstream")
    else:
        checks["template_equality"] = "skipped (no-upstream)"
        checks["control_tokens"] = "skipped (no-upstream)"
        checks["config_upstream"] = "skipped (no-upstream)"

    tpl_hash = {}
    if card_jinja is not None:
        tpl_hash["jinja"] = hashlib.sha256(card_jinja.encode()).hexdigest()
    if isinstance(card_inline, str):
        tpl_hash["inline"] = hashlib.sha256(card_inline.encode()).hexdigest()

    # ---- C6 provenance ----
    prov = pin.get("provenance")
    if prov is None:
        checks["provenance"] = "none (upstream-published card)"
    else:
        need = {
            "source_repo": lambda x: isinstance(x, str) and x,
            "source_commit": lambda x: isinstance(x, str) and bool(HEX40.match(x)),
            "convert_command": lambda x: isinstance(x, str) and x.strip(),
            "versions": lambda x: isinstance(x, dict) and all(
                isinstance(x.get(k), str) and x[k] for k in ("mlx_lm", "mlx", "transformers")),
            "source_files": lambda x: isinstance(x, dict) and x and all(
                isinstance(v, str) and SHA64.match(v) for v in x.values()),
        }
        bad = [k for k, chk in need.items() if not chk(prov.get(k))]
        if bad:
            fail(f"converted-card provenance incomplete: {sorted(bad)}")
        else:
            checks["provenance"] = "complete (converted card)"

    if upstream:
        checks["operator_upstream"] = upstream
        checks["claim_note"] = "the dir's own metadata claims are never verdict inputs"

    return {"verdict": verdict["v"], "dir": dirpath, "checks": checks,
            "flags": flags, "shards": shards,
            "manifest_files": sorted(disk),
            "template_sha256": tpl_hash.get("jinja") or tpl_hash.get("inline"),
            "template_sha256s": tpl_hash,
            "evidence_sha256_of_files": digests}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("modeldir", nargs="?")
    ap.add_argument("--pin", required=False,
                    help="JSON file: the catalog model entry (dir, files, arch_allow, "
                         "provenance, runner) extracted by scripts/1c-dir-gate.sh")
    ap.add_argument("--refs", help="dir holding the operator-pinned upstream files")
    ap.add_argument("--upstream", help="operator claim repo@sha (note only)")
    ap.add_argument("--out")
    ap.add_argument("--operator-override",
                    help="'<substring of ONE classifier HARD flag> :: <ratification text>'; "
                         "records the binding in evidence — admission is decided by "
                         "scripts/1c-dir-gate.sh (same semantics as gate 1b)")
    ap.add_argument("--gate-exception", action="append", dest="gate_exceptions",
                    help="'<substring of ONE flag> :: <why>'; REPEATABLE; each binds "
                         "exactly one DISTINCT flag; malformed/unused/duplicate "
                         "bindings are recorded inert (fail-closed)")
    ap.add_argument("--ratified-by",
                    help="operator named for the ratification payload; a binding "
                         "without it is inert")
    a = ap.parse_args()
    if not a.modeldir or not a.pin:
        ap.error("MODELDIR and --pin are required")
    pin = _load_json(a.pin, "--pin")
    if not isinstance(pin, dict):
        print("mlx-dir-gate: --pin must be a JSON object", file=sys.stderr)
        sys.exit(3)
    r = gate(a.modeldir, pin, a.refs, a.upstream,
             override=a.operator_override, ratified_by=a.ratified_by,
             exceptions=a.gate_exceptions)
    j = json.dumps(r, indent=1, ensure_ascii=False, sort_keys=True)
    if a.out:
        os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
        with open(a.out, "w") as fh:
            fh.write(j + "\n")
    print(j)
    sys.exit({"pass": 0, "fail": 1, "review": 2}[r["verdict"]])


if __name__ == "__main__":
    main()
