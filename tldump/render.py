"""Stages 5/6: render the .tl file.

Stage 5 (`render_best_effort`) — types/methods rendered from the binary alone;
fine when there's no released baseline available but flag layout is lossy.

Stage 6 (`render_merged`) — merges a released baseline .tl with the binary:
verbatim for unchanged ctors, CRC-deduced from baseline + binary deltas for
CHANGED ctors, best-effort for NEW ctors. This is the recommended path.
"""

import itertools
import os
import re

from .crc import (
    build_seq_from_signature,
    camel_to_snake,
    is_polluted_magic,
    line_with_bits,
    render_with_brute_force,
    swift_to_tl,
    tl_crc,
)


CONS_PATH_RX = re.compile(r"TelegramApi\.Api\.([\w.]+)\.Cons_(\w+)$")
BASELINE_LINE_RX = re.compile(r"^([a-zA-Z][\w.]*)#([0-9a-fA-F]{1,8})")
TL_DEF_RX = re.compile(r"^([a-zA-Z][\w.]*)#([0-9a-fA-F]{1,8})\s*(.*);?$", re.S)


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def build_res_init(types, inits):
    """Build (ctor_name -> result_type, ctor_name -> (inner, init_params))."""
    res_of = {}
    for tp, (kind, recs) in types.items():
        if not tp.startswith("TelegramApi.Api.") or kind not in (2, 3):
            continue
        path = tp[len("TelegramApi.Api.") :]
        ns = ".".join(path.split(".")[:-1])
        for c in recs:
            res_of[f"{ns}.{c}" if ns else c] = path
    init_of = {}
    for cons_path, params in inits.items():
        m = CONS_PATH_RX.search(cons_path)
        if not m:
            continue
        inner = m.group(1)
        ns = ".".join(inner.split(".")[:-1])
        ctor = m.group(2)
        init_of[f"{ns}.{ctor}" if ns else ctor] = (inner, params)
    return res_of, init_of


def fieldmd_fields_by_ctor(types):
    """ctor -> [snake field names] from fieldmd Cons_ struct records."""
    out = {}
    for tp, (kind, recs) in types.items():
        m = CONS_PATH_RX.search(tp)
        if not m:
            continue
        inner = m.group(1)
        ns = ".".join(inner.split(".")[:-1])
        key = f"{ns}.{m.group(2)}" if ns else m.group(2)
        out[key] = [camel_to_snake(r) for r in recs]
    return out


# ---------------------------------------------------------------------------
# Stage 5: best-effort render (no baseline)
# ---------------------------------------------------------------------------

def besteffort_ctor_line(tl_name, init_of, res_of, magics):
    """Render NEW/CHANGED ctor from binary alone. Returns (line, resolved)."""
    result_type = init_of[tl_name][0] if tl_name in init_of else res_of.get(tl_name, tl_name)
    if tl_name in init_of:
        seq, has_flags = build_seq_from_signature(init_of[tl_name][1])
    else:
        seq, has_flags = [], False
    bm = magics.get(tl_name)
    if is_polluted_magic(bm):
        bm = None
    line, mg, ok = render_with_brute_force(tl_name, seq, has_flags, result_type, bm)
    head, body = (line.split(" ", 1) + [""])[:2]
    out = f"{head}#{mg[2:]}"
    if body:
        out += " " + body
    return out + ";", ok


def besteffort_method_line(name, info):
    """Render NEW method from demangle. No binary magic source -> CRC over sequential bits."""
    ret_tl, _ = swift_to_tl(info["ret"])
    seq, has_flags = build_seq_from_signature(info["params"])
    line, mg, ok = render_with_brute_force(name, seq, has_flags, ret_tl, None)
    head, body = (line.split(" ", 1) + [""])[:2]
    out = f"{head}#{mg[2:]}"
    if body:
        out += " " + body
    return out + ";", ok


def render_best_effort(layer, types, inits, methods, magics, out_dir):
    """Stage 5: build .tl from binary alone (no baseline merge)."""
    res_of, init_of = build_res_init(types, inits)

    type_lines = []
    unresolved = []
    for tl_name in sorted(res_of.keys()):
        result_type = init_of[tl_name][0] if tl_name in init_of else res_of[tl_name]
        if tl_name in init_of:
            seq, has_flags = build_seq_from_signature(init_of[tl_name][1])
        else:
            seq, has_flags = [], False
        bm = magics.get(tl_name)
        if is_polluted_magic(bm):
            bm = None
        line, mg, ok = render_with_brute_force(tl_name, seq, has_flags, result_type, bm)
        if not ok:
            unresolved.append(tl_name)
        head, body = (line.split(" ", 1) + [""])[:2]
        out_line = f"{head}#{mg[2:]}"
        if body:
            out_line += " " + body
        type_lines.append(out_line + ";")

    method_lines = []
    for name in sorted(methods):
        info = methods[name]
        ret_tl, _ = swift_to_tl(info["ret"])
        seq, has_flags = build_seq_from_signature(info["params"])
        bm = magics.get(name)
        if is_polluted_magic(bm):
            bm = None
        line, mg, ok = render_with_brute_force(name, seq, has_flags, ret_tl, bm)
        if not ok:
            unresolved.append(name)
        head, body = (line.split(" ", 1) + [""])[:2]
        out_line = f"{head}#{mg[2:]}"
        if body:
            out_line += " " + body
        method_lines.append(out_line + ";")

    tl_path = os.path.join(out_dir, f"layer{layer}.tl")
    with open(tl_path, "w", encoding="utf-8") as f:
        f.write("---types---\n\n")
        f.write("\n".join(type_lines))
        f.write("\n\n---functions---\n\n")
        f.write("\n".join(method_lines))
        f.write("\n")

    print("[tl_dumper] DONE")
    print(f"[tl_dumper]   wrote {tl_path}")
    print(f"[tl_dumper]   {len(type_lines)} types, {len(method_lines)} methods")
    print(f"[tl_dumper]   unresolved flag bits: {len(unresolved)}")
    if unresolved and len(unresolved) <= 20:
        for n in unresolved:
            print(f"[tl_dumper]     - {n}")
    return tl_path


# ---------------------------------------------------------------------------
# Stage 6: merged render (baseline + binary deltas)
# ---------------------------------------------------------------------------

def parse_baseline_tl(path):
    """Parse a released .tl into ({name:(line,magic)} types, {...} funcs,
    [type order], [func order])."""
    types_b, funcs_b, order_t, order_f = {}, {}, [], []
    section = None
    with open(path, encoding="utf-8") as f:
        for raw in f:
            s = raw.strip()
            if s in ("---types---", "---functions---"):
                section = s
                continue
            if not s or s.startswith("//"):
                continue
            m = BASELINE_LINE_RX.match(s)
            if not m:
                continue
            name, mg = m.group(1), int(m.group(2), 16)
            is_fn = section == "---functions---"
            tgt = funcs_b if is_fn else types_b
            order = order_f if is_fn else order_t
            if name not in tgt:
                tgt[name] = (s, mg)
                order.append(name)
    return types_b, funcs_b, order_t, order_f


def _parse_tl_def(line):
    s = line.split("//", 1)[0].strip().rstrip(";").strip()
    m = TL_DEF_RX.match(s)
    if not m:
        return None
    return {"name": m.group(1), "magic": int(m.group(2), 16), "line": s + ";"}


def _base_name(name):
    return name.rsplit(".", 1)[-1]


def _related_tl_names(a, b):
    return a == b or _base_name(a) == _base_name(b) or a.endswith("." + b) or b.endswith("." + a)


def _parse_reference_tl(path):
    by_magic = {"types": {}, "functions": {}}
    by_name = {"types": {}, "functions": {}}
    order = {"types": [], "functions": []}
    section = None
    try:
        with open(path, encoding="utf-8") as f:
            for raw in f:
                s = raw.strip()
                if s == "---types---":
                    section = "types"
                    continue
                if s == "---functions---":
                    section = "functions"
                    continue
                if section not in by_magic or not s or s.startswith("//"):
                    continue
                d = _parse_tl_def(s)
                if not d:
                    continue
                by_magic[section].setdefault(d["magic"], []).append(d)
                by_name[section][d["name"]] = d
                order[section].append(d)
    except OSError as e:
        print(f"[tl_dumper]   reference overlay: could not read {path}: {e}")
    return by_magic, by_name, order


def _apply_reference_overlay(lines, section, ref_by_magic, ref_by_name, prefer_names=None):
    """Replace generated lines with same-layer reference lines when the match is safe.

    The same-layer Android schema is useful for public names and bit-only ?true
    fields that are invisible to CRC/binary metadata. We only auto-replace unique
    matching constructor IDs, or explicitly weak names where the binary bit guess
    is known to be less reliable.
    """
    prefer_names = prefer_names or set()
    out = []
    changes = []
    for line in lines:
        d = _parse_tl_def(line)
        ref = None
        if d:
            refs = ref_by_magic.get(section, {}).get(d["magic"], [])
            if len(refs) == 1 and _related_tl_names(d["name"], refs[0]["name"]):
                ref = refs[0]
            elif d["name"] in prefer_names:
                cand = ref_by_name.get(section, {}).get(d["name"])
                if cand:
                    ref = cand
        if ref and ref["line"] != d["line"]:
            out.append(ref["line"])
            changes.append((d["line"], ref["line"]))
        else:
            out.append(line)
    return out, changes


def parse_baseline_line(line):
    """Tokenize a baseline .tl ctor line for deduction."""
    s = line.split("//", 1)[0].strip().rstrip(";").strip()
    head, _, result = s.rpartition("=")
    m = re.match(r"^([a-zA-Z][\w.]*)#([0-9a-fA-F]+)\s*(.*)$", head.strip(), re.S)
    has_flags = has_flags2 = False
    true_by_word = {"flags": [], "flags2": []}
    fields, order = {}, []
    for part in m.group(3).split():
        if part == "flags:#":
            has_flags = True
            continue
        if part == "flags2:#":
            has_flags2 = True
            continue
        if ":" not in part:
            continue
        fn, spec = part.split(":", 1)
        mt = re.match(r"(flags2?)\.(\d+)\?true$", spec)
        if mt:
            true_by_word[mt.group(1)].append((fn, int(mt.group(2))))
        else:
            fields[fn] = part
            order.append(fn)
    return dict(
        name=m.group(1),
        magic=int(m.group(2), 16),
        result=result.strip(),
        has_flags=has_flags,
        has_flags2=has_flags2,
        true_by_word=true_by_word,
        fields=fields,
        order=order,
    )


def _field_token(snake, swift_type, word=None, bit=None):
    tl, opt = swift_to_tl(swift_type)
    if word is not None:
        return f"{snake}:{word}.{bit}?{'true' if (opt and tl == 'Bool') else tl}"
    return f"{snake}:{tl}"


def _line_from_spec(name, spec, baseline=None):
    """Render a CRC-verified binary spec, splicing in known baseline ?true bits."""
    parts = []
    true_by_word = baseline["true_by_word"] if baseline else {"flags": [], "flags2": []}
    emitted_true = {"flags": False, "flags2": False}

    def add_true(word):
        if emitted_true.get(word):
            return
        for n, b in true_by_word.get(word, []):
            parts.append(f"{n}:{word}.{b}?true")
        emitted_true[word] = True

    for item in spec.get("fields", []):
        if item.get("kind") == "flags":
            word = item["word"]
            parts.append(f"{word}:#")
            add_true(word)
            continue
        fname = item["name"]
        tl_type = item["type"]
        if "bit" in item:
            word = item.get("word", "flags")
            suffix = "true" if item.get("true") else tl_type
            parts.append(f"{fname}:{word}.{item['bit']}?{suffix}")
        else:
            parts.append(f"{fname}:{tl_type}")

    body = (" " + " ".join(parts)) if parts else ""
    magic = int(spec["magic"], 16) if isinstance(spec["magic"], str) else spec["magic"]
    return f"{name}#{magic:08x}{body} = {spec['result']};"


def _baseline_field_type(token):
    _, spec = token.split(":", 1)
    if "?" in spec:
        return spec.split("?", 1)[1]
    return spec


def _spec_has_flag_marker(spec, word="flags"):
    return any(i.get("kind") == "flags" and i.get("word") == word
               for i in spec.get("fields", []))


def _spec_field_map(spec):
    out = {}
    for item in spec.get("fields", []):
        if item.get("kind") != "field":
            continue
        out[item["name"].lower()] = item["type"]
    return out


def _spec_flags_marker_only(spec):
    return _spec_has_flag_marker(spec, "flags") and not any(
        i.get("kind") == "field" and "bit" in i for i in spec.get("fields", [])
    )


def _has_meaningful_delta(spec, baseline):
    """Whether a binary spec changes the material field shape vs baseline."""
    if not baseline.get("has_flags") and _spec_flags_marker_only(spec):
        return False
    sf = _spec_field_map(spec)
    bf = {n.lower(): _baseline_field_type(tok) for n, tok in baseline["fields"].items()}
    if set(sf) != set(bf):
        return True
    return any(sf[n] != bf[n] for n in sf)


def _token_bit(token):
    if ":" not in token:
        return None
    _, spec = token.split(":", 1)
    m = re.match(r"(flags2?)\.(\d+)\?(.+)$", spec)
    if not m:
        return None
    if m.group(3) == "true":
        return None
    return m.group(1), int(m.group(2))


def _deduce_from_bit_hints(bl, fieldmd_fields, getters, bit_hints):
    """Merge baseline tokens with parser bit hints for added fields."""
    real = [f for f in fieldmd_fields if f not in ("flags", "flags2")]
    true_names = {n for vals in bl["true_by_word"].values() for n, _ in vals}
    added = [f for f in real if f not in bl["fields"] and f not in true_names]
    removed = [f for f in bl["order"] if f not in real]
    if not added:
        return None, added, removed

    hints = [(h["word"], int(h["bit"])) for h in bit_hints]
    used = {b for tok in bl["fields"].values() for b in [_token_bit(tok)] if b}
    free = [b for b in hints if b not in used]
    assign = {}
    free_i = 0
    for f in added:
        if f not in getters:
            return None, added, removed
        tl, opt = swift_to_tl(getters[f])
        if opt:
            if free_i >= len(free):
                return None, added, removed
            w, b = free[free_i]
            free_i += 1
            assign[f] = f"{f}:{w}.{b}?{tl}"
        else:
            assign[f] = f"{f}:{tl}"

    parts = []
    emitted_true = {"flags": False, "flags2": False}

    def add_true(word):
        if emitted_true[word]:
            return
        for n, b in bl["true_by_word"][word]:
            parts.append(f"{n}:{word}.{b}?true")
        emitted_true[word] = True

    for f in fieldmd_fields:
        if f in ("flags", "flags2"):
            if f == "flags" and not bl["has_flags"]:
                continue
            if f == "flags2" and not (bl["has_flags2"] or any(":flags2." in t for t in assign.values())):
                continue
            parts.append(f"{f}:#")
            add_true(f)
        elif f in bl["fields"]:
            parts.append(bl["fields"][f])
        elif f in true_names:
            continue
        elif f in assign:
            parts.append(assign[f])

    if bl["has_flags"] and not any(p == "flags:#" for p in parts):
        parts.insert(0, "flags:#")
    if bl["has_flags2"] and not any(p == "flags2:#" for p in parts):
        try:
            idx = parts.index("flags:#") + 1 + len(bl["true_by_word"]["flags"])
        except ValueError:
            idx = 0
        parts.insert(idx, "flags2:#")

    skel = f"{bl['name']} " + " ".join(parts) + f" = {bl['result']}"
    magic = tl_crc(skel)
    return f"{bl['name']}#{magic:08x} " + " ".join(parts) + f" = {bl['result']};", added, removed


def deduce_changed_ctor(bl, fieldmd_fields, getters, magic):
    """Reconstruct a CHANGED ctor's line from the baseline + binary deltas.

    Reuses baseline bits for unchanged fields; brutes only the added field(s)
    against the binary magic (CRC oracle).

    Returns (line_or_None, added, removed).
    """
    real = [f for f in fieldmd_fields if f not in ("flags", "flags2")]
    added = [f for f in real if f not in bl["fields"]]
    removed = [f for f in bl["order"] if f not in real]
    for f in added:
        if f not in getters:
            return None, added, removed  # can't type it -> placeholder fallback
    opt_added = [f for f in added if swift_to_tl(getters[f])[1]]
    if len(opt_added) > 3:
        return None, added, removed  # too many unknown bits to brute cheaply

    def build(assign):
        toks, f2 = [], bl["has_flags2"]
        for f in real:
            if f in bl["fields"]:
                toks.append(bl["fields"][f])
                if "flags2." in bl["fields"][f]:
                    f2 = True
            elif f in opt_added:
                w, b = assign[f]
                if w == "flags2":
                    f2 = True
                toks.append(_field_token(f, getters[f], w, b))
            else:
                toks.append(_field_token(f, getters[f]))  # new non-optional
        return toks, f2

    cell = [(w, b) for w in ("flags", "flags2") for b in range(32)]
    for combo in itertools.product(cell, repeat=len(opt_added)):
        assign = {f: combo[i] for i, f in enumerate(opt_added)}
        toks, f2 = build(assign)
        skel = [f"{bl['name']}", "flags:#"]
        if f2:
            skel.append("flags2:#")
        skel += toks + ["=", bl["result"]]
        if tl_crc(" ".join(skel)) == magic:
            parts = ["flags:#"]
            parts += [f"{n}:flags.{b}?true" for n, b in bl["true_by_word"]["flags"]]
            if f2:
                parts.append("flags2:#")
                parts += [f"{n}:flags2.{b}?true" for n, b in bl["true_by_word"]["flags2"]]
            parts += toks
            return (
                f"{bl['name']}#{magic:08x} " + " ".join(parts) + f" = {bl['result']};",
                added,
                removed,
            )
    return None, added, removed


def render_merged(layer, types, inits, methods, magics, baseline_path, out_dir,
                  getter_types=None, ctor_specs=None, ctor_bit_hints=None,
                  method_specs=None, reference_path=None):
    """Stage 6: emit a full .tl by merging baseline with binary deltas.

    - ctor in baseline, magic matches (or unknown) -> baseline line verbatim
    - ctor in baseline, magic differs              -> deduce from baseline+binary;
                                                      fallback baseline + note
    - ctor only in binary                          -> NEW, best-effort render
    - ctor only in baseline                        -> kept verbatim
    """
    if getter_types is None:
        getter_types = {}
    if ctor_specs is None:
        ctor_specs = {}
    if ctor_bit_hints is None:
        ctor_bit_hints = {}
    if method_specs is None:
        method_specs = {}
    types_b, funcs_b, order_t, order_f = parse_baseline_tl(baseline_path)
    res_of, init_of = build_res_init(types, inits)
    fieldmd_of = fieldmd_fields_by_ctor(types)
    binary_ctors = set(res_of)

    def good_mag(name):
        h = magics.get(name)
        if not h or is_polluted_magic(h):
            return None
        return int(h, 16)

    report = {"new": [], "changed": [], "removed": [], "unresolved": []}
    type_lines = []
    diff_lines = []
    prefer_reference_type_names = {n for n, s in ctor_specs.items()
                                   if s.get("confidence") == "weak" or _spec_flags_marker_only(s)}

    for name in order_t:
        line, bmag = types_b[name]
        if name not in binary_ctors:
            report["removed"].append(name)
            type_lines.append(line)
            continue
        gm = good_mag(name)
        blp = parse_baseline_line(line)
        fmd = fieldmd_of.get(name)
        if gm is not None and gm != bmag and name in ctor_specs:
            if ctor_specs[name].get("confidence") != "weak" and _has_meaningful_delta(ctor_specs[name], blp):
                own = _line_from_spec(name, ctor_specs[name], blp)
                type_lines.append(own + "  // [RENDERED binary]")
                report["changed"].append(f"{name} (rendered)")
                diff_lines += ["- " + line, "+ " + own]
                continue
        if fmd and name in ctor_bit_hints:
            hinted, added_h, removed_h = _deduce_from_bit_hints(
                blp, fmd, getter_types.get(name, {}), ctor_bit_hints[name]
            )
            if hinted:
                hm = int(BASELINE_LINE_RX.match(hinted).group(2), 16)
                if hm != bmag:
                    tag = "+" + ",".join(added_h) if added_h else ""
                    tag += (" -" + ",".join(removed_h)) if removed_h else ""
                    type_lines.append(hinted + f"  // [RENDERED bits {tag}]")
                    report["changed"].append(f"{name} (rendered {tag})")
                    diff_lines += ["- " + line, "+ " + hinted]
                    continue
        if gm is not None and gm != bmag:
            if name in ctor_specs:
                if ctor_specs[name].get("confidence") == "weak":
                    type_lines.append(line)
                    continue
                if not _has_meaningful_delta(ctor_specs[name], blp):
                    type_lines.append(line)
                    continue
                own = _line_from_spec(name, ctor_specs[name], blp)
                type_lines.append(own + "  // [RENDERED binary]")
                report["changed"].append(f"{name} (rendered)")
                diff_lines += ["- " + line, "+ " + own]
                continue
            ded = added = removed = None
            if fmd:
                ded, added, removed = deduce_changed_ctor(
                    blp, fmd, getter_types.get(name, {}), gm
                )
            if ded:
                tag = "+" + ",".join(added) if added else ""
                tag += (" -" + ",".join(removed)) if removed else ""
                type_lines.append(ded + f"  // [DEDUCED {tag}]")
                report["changed"].append(f"{name} (deduced {tag})")
                diff_lines += ["- " + line, "+ " + ded]
            else:
                note = f"binary magic 0x{gm:08x} differs"
                if added:
                    note += f"; added {added}" + (f", removed {removed}" if removed else "")
                type_lines.append(line + f"  // [CHANGED: {note} — reconcile manually]")
                report["changed"].append(name)
                diff_lines += [
                    "- " + line,
                    "+ " + re.sub(r"#[0-9a-fA-F]+", f"#{gm:08x}", line, count=1),
                ]
        else:
            type_lines.append(line)

    for name in sorted(binary_ctors - set(types_b)):
        if name in ctor_specs:
            bl, ok = _line_from_spec(name, ctor_specs[name]), True
            note = "// [NEW — binary-rendered; bit-only ?true names may need manual fill]"
        else:
            bl, ok = besteffort_ctor_line(name, init_of, res_of, magics)
            note = "// [NEW — flags best-effort: ?true/exact-names need manual fill]"
            prefer_reference_type_names.add(name)
        type_lines.append(bl + "  " + note)
        diff_lines.append("+ " + bl)
        report["new"].append(name)
        if not ok:
            report["unresolved"].append(name)

    method_lines = []
    for name in order_f:
        line, bmag = funcs_b[name]
        gm = good_mag(name)
        if gm is not None and gm != bmag and name in method_specs:
            own = _line_from_spec(name, method_specs[name], parse_baseline_line(line))
            method_lines.append(own + "  // [RENDERED binary]")
            report["changed"].append(f"(fn) {name} (rendered)")
            diff_lines += ["- " + line, "+ " + own]
        else:
            method_lines.append(line)

    new_methods = sorted(set(methods) - set(funcs_b))
    for name in new_methods:
        if name in method_specs:
            ml, ok = _line_from_spec(name, method_specs[name]), True
            note = "// [NEW method — binary-rendered; bit-only ?true names may need manual fill]"
        else:
            ml, ok = besteffort_method_line(name, methods[name])
            note = "// [NEW method — verify flags]"
        method_lines.append(ml + "  " + note)
        diff_lines.append("+ " + ml)
        report["new"].append("(fn) " + name)
        if not ok:
            report["unresolved"].append("(fn) " + name)

    reference_changes = []
    if reference_path:
        ref_by_magic, ref_by_name, _ = _parse_reference_tl(reference_path)
        type_lines, type_ref = _apply_reference_overlay(
            type_lines, "types", ref_by_magic, ref_by_name,
            prefer_names=prefer_reference_type_names,
        )
        method_lines, method_ref = _apply_reference_overlay(
            method_lines, "functions", ref_by_magic, ref_by_name,
        )
        reference_changes = [("types", old, new) for old, new in type_ref]
        reference_changes += [("functions", old, new) for old, new in method_ref]
        if reference_changes:
            for _section, old, new in reference_changes:
                diff_lines += ["- " + old, "+ " + new]
            print(
                f"[tl_dumper]   reference overlay: {len(reference_changes)} lines "
                f"from {reference_path}"
            )

    tl_path = os.path.join(out_dir, f"layer{layer}.tl")
    with open(tl_path, "w", encoding="utf-8") as f:
        f.write(f"// merged: baseline {os.path.basename(baseline_path)} + binary layer {layer}\n")
        if reference_changes:
            f.write(
                f"// reference overlay: {os.path.basename(reference_path)} "
                f"({len(reference_changes)} replacements)\n"
            )
        f.write(
            f"// new ctors/methods: {len(report['new'])}, "
            f"changed: {len(report['changed'])}, "
            f"removed?: {len(report['removed'])}\n\n"
        )
        f.write("---types---\n\n")
        f.write("\n".join(type_lines))
        f.write("\n\n---functions---\n\n")
        f.write("\n".join(method_lines))
        f.write("\n")

    delta_path = os.path.join(out_dir, f"layer{layer}_delta.tl")
    delta_markers = ("// [NEW", "// [CHANGED", "// [DEDUCED")
    with open(delta_path, "w", encoding="utf-8") as f:
        f.write(
            "// delta vs baseline — RENDERED/DEDUCED lines are CRC-verified; "
            "NEW lines may still miss bit-only ?true names\n\n"
        )
        for ln in type_lines + method_lines:
            if any(mk in ln for mk in delta_markers):
                f.write(ln + "\n")

    diff_path = os.path.join(out_dir, f"layer{layer}.diff")
    with open(diff_path, "w", encoding="utf-8") as f:
        f.write("\n".join(diff_lines))
        f.write("\n")

    print("[tl_dumper] DONE (merged)")
    print(f"[tl_dumper]   wrote {tl_path}")
    print(f"[tl_dumper]   wrote {delta_path}")
    print(f"[tl_dumper]   wrote {diff_path}")
    print(
        f"[tl_dumper]   new: {len(report['new'])}  "
        f"changed: {len(report['changed'])}  "
        f"removed?: {len(report['removed'])}  "
        f"unresolved-bits: {len(report['unresolved'])}"
    )
    if report["new"]:
        print("[tl_dumper]   NEW:", ", ".join(report["new"][:40]))
    if report["changed"]:
        print("[tl_dumper]   CHANGED:", ", ".join(report["changed"][:40]))
    if report["unresolved"]:
        print(
            "[tl_dumper]   unresolved flag bits (manual):",
            ", ".join(report["unresolved"][:40]),
        )
    return tl_path
