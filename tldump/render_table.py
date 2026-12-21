"""Render outputs for the embedded-schema-table path (see tlschema.py).

Unlike render.render_merged, the binary here is the complete, CRC-verified
source of truth; the baseline only contributes what the table cannot hold:
names/positions of bit-only `flags.N?true` fields, and the file order.
"""
import json
import os

from .render import parse_baseline_tl
from .tlschema import baseline_true_flags, crc_ok, render_spec

# Core definitions that are not part of TelegramApi's table (built-ins,
# generic wrappers like invokeWithLayer {X:Type}); kept from the baseline.
_NOT_IN_TABLE_OK = ("vector", "true", "error", "null", "boolFalse", "boolTrue")


def _strip_comment(line):
    return line.split("//", 1)[0].rstrip()


def _is_generic(line):
    return "{" in line or "!X" in line


def _section(defs, base, order, kind, report, diff):
    """Merge one section; returns rendered lines."""
    by_name = {d["name"]: d for d in defs}
    lines = []
    seen = set()
    last_of_type = {}       # result type -> index in `lines` (ctors only)
    for name in order:
        bline, bmagic = base[name]
        bline = _strip_comment(bline)
        d = by_name.get(name)
        if d is None:
            if _is_generic(bline) or name in _NOT_IN_TABLE_OK:
                lines.append(bline)
            else:
                report["removed"].append(name)
                diff.append("- " + bline)
            continue
        seen.add(name)
        if d["magic"] == bmagic:
            lines.append(bline)
        else:
            new = render_spec(d["name"], d["magic"], d["spec"], d["type"],
                              baseline_true_flags(bline))
            assert crc_ok(new, d["magic"]), new
            lines.append(new + "  // [CHANGED]")
            report["changed"].append(name)
            diff += ["- " + bline, "+ " + new]
        if kind == "ctor":
            last_of_type[d["type"]] = len(lines) - 1

    new_defs = [d for d in defs if d["name"] not in seen]
    new_defs.sort(key=lambda d: d["name"])
    inserts = []            # (after_index, line) for ctors grouped by type
    for d in new_defs:
        has_hash = any(f.get("hash") for f in d["spec"])
        note = "  // [NEW" + (" — bit-only ?true fields unknown]" if has_hash else "]")
        line = d["line"] + note
        report["new"].append(name_tag(d))
        diff.append("+ " + d["line"])
        if kind == "ctor" and d["type"] in last_of_type:
            inserts.append((last_of_type[d["type"]], line))
        else:
            inserts.append((len(lines) - 1, line))
    # insert from the bottom so earlier indices stay valid; keep name order
    grouped = {}
    for idx, line in inserts:
        grouped.setdefault(idx, []).append(line)
    for idx in sorted(grouped, reverse=True):
        lines[idx + 1:idx + 1] = grouped[idx]
    return lines


def name_tag(d):
    return d["name"] if d["kind"] == "ctor" else f"(fn) {d['name']}"


def _table_only(st, defs):
    """No baseline: ctors grouped by type (table order), then functions."""
    ctors = {d["name"]: d for d in defs if d["kind"] == "ctor"}
    by_type = {}
    for d in ctors.values():
        by_type.setdefault(d["type"], []).append(d)
    tl = []
    for t in st.types:
        tname = st.s(t[0])
        for d in sorted(by_type.pop(tname, []), key=lambda x: x["name"]):
            tl.append(d["line"])
    for rest in by_type.values():
        tl += [d["line"] for d in rest]
    fl = [d["line"] for d in sorted((d for d in defs if d["kind"] == "func"),
                                    key=lambda x: x["name"])]
    return tl, fl


def write_outputs(layer, st, defs, failures, baseline_path, out_dir, binary_path=None):
    ctors = [d for d in defs if d["kind"] == "ctor"]
    funcs = [d for d in defs if d["kind"] == "func"]
    report = {"new": [], "changed": [], "removed": []}
    diff = []

    if baseline_path and os.path.isfile(baseline_path):
        types_b, funcs_b, order_t, order_f = parse_baseline_tl(baseline_path)
        type_lines = _section(ctors, types_b, order_t, "ctor", report, diff)
        func_lines = _section(funcs, funcs_b, order_f, "func", report, diff)
        src = f"+ ?true names from {os.path.basename(baseline_path)}"
    else:
        type_lines, func_lines = _table_only(st, defs)
        src = "(no baseline: bit-only ?true fields are absent)"

    tl_path = os.path.join(out_dir, f"layer{layer}.tl")
    with open(tl_path, "w", encoding="utf-8") as f:
        f.write(f"// LAYER {layer}\n")
        f.write(f"// source: embedded TLS1 schema table, {len(defs)} defs "
                f"CRC32-verified {src}\n")
        if failures:
            f.write(f"// UNVERIFIED (CRC mismatch): {len(failures)} — see the end of the file\n")
        f.write(f"// new: {len(report['new'])}, changed: {len(report['changed'])}, "
                f"removed: {len(report['removed'])}\n\n")
        f.write("---types---\n\n")
        f.write("\n".join(type_lines))
        f.write("\n\n---functions---\n\n")
        f.write("\n".join(func_lines))
        f.write("\n")
        if failures:
            f.write("\n// ---- UNVERIFIED (rendered, CRC mismatch) ----\n")
            for d in failures:
                f.write(f"// {d.get('line') or d['name']}\n")

    delta_path = os.path.join(out_dir, f"layer{layer}_delta.tl")
    with open(delta_path, "w", encoding="utf-8") as f:
        f.write("// delta vs baseline — every line is CRC32-verified against the "
                "binary magic; NEW lines with flags may still miss bit-only ?true fields\n\n")
        for ln in type_lines + func_lines:
            if "// [NEW" in ln or "// [CHANGED" in ln:
                f.write(ln + "\n")

    diff_path = os.path.join(out_dir, f"layer{layer}.diff")
    with open(diff_path, "w", encoding="utf-8") as f:
        f.write("\n".join(diff) + ("\n" if diff else ""))

    json_path = os.path.join(out_dir, f"layer{layer}_dump.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump({
            "layer": layer,
            "source": "tls1",
            "schema_version": st.version,
            "schema_hashes": [f"0x{h:08x}" for h in st.hashes],
            "baseline": os.path.basename(baseline_path) if baseline_path else None,
            "report": report,
            "defs": [{k: d[k] for k in ("kind", "name", "magic", "type", "spec", "line")}
                     for d in defs],
            "unverified": [{k: d.get(k) for k in ("kind", "name", "magic", "type", "line")}
                           for d in failures],
        }, f, indent=1)

    print("[tl_dumper] DONE (schema table)")
    for p in (tl_path, delta_path, diff_path, json_path):
        print(f"[tl_dumper]   wrote {p}")
    print(f"[tl_dumper]   ctors: {len(ctors)}  methods: {len(funcs)}  "
          f"unverified: {len(failures)}")
    print(f"[tl_dumper]   new: {len(report['new'])}  changed: {len(report['changed'])}  "
          f"removed: {len(report['removed'])}")
    for k in ("new", "changed", "removed"):
        if report[k]:
            print(f"[tl_dumper]   {k.upper()}: " + ", ".join(report[k][:40])
                  + (" ..." if len(report[k]) > 40 else ""))
    return tl_path
