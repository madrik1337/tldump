"""Standalone pipeline: extract (LIEF/capstone) -> baseline -> render."""
import json
import os
import time

from . import extract
from .macho import Macho
from .demangle import demangle_all
from .baseline import resolve_baseline
from .render import render_best_effort, render_merged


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
