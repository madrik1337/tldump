"""Standalone pipeline: Mach-O -> layer -> baseline -> schema -> render.

Two schema sources, tried in order:
  1. the embedded TLS1 schema table (Telegram iOS 13.x+; complete and
     CRC-verified, see tlschema.py)
  2. the legacy symbol-driven extraction (older builds that still export the
     TelegramApi Swift symbols: demangle + disassemble parse_* functions)
"""
import json
import os
import time

from . import extract
from .macho import Macho
from .demangle import demangle_all
from .baseline import resolve_baseline
from .render import render_best_effort, render_merged
from . import tlschema
from .render_table import write_outputs


def run_pipeline(bin_path, out_dir=None, baseline_tl=None, auto_download=True,
                 reference_tl=None):
    if out_dir is None:
        out_dir = os.path.dirname(os.path.abspath(bin_path)) or os.getcwd()
    os.makedirs(out_dir, exist_ok=True)
    t_total = time.time()

    t = time.time()
    print(
        f"[tldump] loading Mach-O and symbol table: {bin_path} "
        "(native reader; usually a few seconds)",
        flush=True,
    )
    m = Macho(bin_path)
    print(
        f"[tldump] loaded {len(m._sym_by_ea)} symbols "
        f"({time.time()-t:.2f}s)",
        flush=True,
    )

    layer = extract.detect_layer(m)
    if layer is None:
        print("[tldump] WARNING: layer not detected, using 0", flush=True)
        layer = 0
    print(f"[tldump] layer = {layer}", flush=True)

    if baseline_tl is None:
        t = time.time()
        baseline_tl = resolve_baseline(out_dir, layer, auto_download=auto_download)
        print(f"[tldump] baseline resolve: {time.time()-t:.2f}s", flush=True)

    t = time.time()
    blob = None if os.environ.get("TLDUMP_FORCE_LEGACY") else tlschema.find_schema_blob(m)
    if blob is not None:
        st, defs, failures = tlschema.decode(blob)
        print(f"[tldump] schema table: {len(st.ctors)} ctors, {len(st.funcs)} methods, "
              f"{len(defs)} CRC-verified, {len(failures)} unverified "
              f"({time.time()-t:.2f}s)", flush=True)
        if reference_tl:
            print("[tldump] note: --reference-tl is ignored for schema-table builds "
                  "(names come from the binary)", flush=True)
        tl_path = write_outputs(layer, st, defs, failures, baseline_tl, out_dir)
        print(f"[tldump] TOTAL {time.time()-t_total:.2f}s -> {tl_path}", flush=True)
        return tl_path
    print("[tldump] no embedded schema table; using legacy symbol-driven extraction",
          flush=True)

    # one demangle pass for every symbol; reused by stages 2/3/4b and magics
    t = time.time()
    name_to_dem = demangle_all(list(m._sym_by_ea.values()))
    dem = {ea: name_to_dem.get(nm, nm) for ea, nm in m._sym_by_ea.items()}
    dem_values = list(dem.values())
    print(f"[tldump] demangled {len(dem)} symbols ({time.time()-t:.2f}s)", flush=True)

    types = extract.extract_types(m)
    inits = extract.extract_inits(dem_values)
    methods = extract.extract_methods(dem_values)
    getter_types = extract.extract_getter_types(dem_values)
    print(f"[tldump] types={len(types)} inits={len(inits)} "
          f"methods={len(methods)} getters={len(getter_types)}", flush=True)

    t = time.time()
    magics, skipped, ctor_specs, ctor_bit_hints = extract.compute_magics(
        m, dem, types, inits
    )
    method_magics, method_skipped, method_specs = extract.compute_method_magics(m, dem, methods)
    magics.update(method_magics)
    print(
        f"[tldump] magics={len(magics)} "
        f"skipped={skipped}+{method_skipped} ({time.time()-t:.2f}s)",
        flush=True,
    )

    json_path = os.path.join(out_dir, f"layer{layer}_dump.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump({"layer": layer, "types": types, "inits": inits,
                   "methods": methods, "magics": magics,
                   "getter_types": getter_types,
                   "ctor_specs": ctor_specs,
                   "ctor_bit_hints": ctor_bit_hints,
                   "method_specs": method_specs}, f, indent=2)

    if baseline_tl and os.path.isfile(baseline_tl):
        tl_path = render_merged(layer, types, inits, methods, magics,
                                baseline_tl, out_dir, getter_types=getter_types,
                                ctor_specs=ctor_specs,
                                ctor_bit_hints=ctor_bit_hints,
                                method_specs=method_specs,
                                reference_path=reference_tl)
    else:
        tl_path = render_best_effort(layer, types, inits, methods, magics, out_dir)

    print(f"[tldump] TOTAL {time.time()-t_total:.2f}s -> {tl_path}", flush=True)
    return tl_path
