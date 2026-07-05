"""Baseline TL resolver: user override / cached / auto-download from API.

API has gaps (betas / unreleased layers are 404), so simple `target - 1`
doesn't work. We always query /api/layers and pick the highest indexed layer
strictly below the target.
"""

import json
import os
import re

try:
    import urllib.request
    import ssl

    HTTP_AVAILABLE = True
except ImportError:
    HTTP_AVAILABLE = False


SCHEMA_API_BASE = "https://schema.jppgr.am/api"
SCHEMA_USER_AGENT = "Mozilla/5.0 (compatible; tl_dumper/1.0)"


def _http_get_json(url, timeout=15):
    if not HTTP_AVAILABLE:
        return None
    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": SCHEMA_USER_AGENT, "Accept": "application/json"},
        )
        ctx = ssl.create_default_context()
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return json.loads(r.read().decode("utf-8"))
    except Exception as e:
        print(f"[tl_dumper]   HTTP GET failed ({url}): {e}")
        return None


def _http_get_text(url, timeout=30):
    if not HTTP_AVAILABLE:
        return None
    try:
        req = urllib.request.Request(
            url, headers={"User-Agent": SCHEMA_USER_AGENT, "Accept": "text/plain"}
        )
        ctx = ssl.create_default_context()
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.read().decode("utf-8", "replace")
    except Exception as e:
        print(f"[tl_dumper]   HTTP GET failed ({url}): {e}")
        return None


def highest_indexed_layer_below(target_layer):
    """Highest released layer strictly < target via /api/layers, or None."""
    data = _http_get_json(f"{SCHEMA_API_BASE}/layers")
    if not data:
        return None
    items = data["layers"] if isinstance(data, dict) and "layers" in data else data
    nums = []
    for item in items:
        n = (
            item.get("layer") or item.get("number") or item.get("id")
            if isinstance(item, dict)
            else item
        )
        try:
            n = int(n)
        except (TypeError, ValueError):
            continue
        if n < target_layer:
            nums.append(n)
    return max(nums) if nums else None


def download_baseline(layer, dest_path):
    """Download baseline .tl for `layer` to dest_path. Returns dest_path or None."""
    body = _http_get_text(f"{SCHEMA_API_BASE}/layer?layer={layer}")
    if not body:
        return None
    try:
        with open(dest_path, "w", encoding="utf-8") as f:
            f.write(body)
        return dest_path
    except OSError as e:
        print(f"[tl_dumper]   could not write {dest_path}: {e}")
        return None


def resolve_baseline(out_dir, target_layer, auto_download=True):
    """Resolve a baseline .tl path. Resolution order:

        1. <out_dir>/baseline.tl                          (user override)
        2. <out_dir>/baseline_layer<N>.tl  (largest N < target_layer; cached)
        3. /api/layers -> /api/layer?layer=<N>            (auto-download)

    Returns absolute path or None.
    """
    cand = os.path.join(out_dir, "baseline.tl")
    if os.path.isfile(cand):
        print(f"[tl_dumper]   baseline: user override {cand}")
        return cand

    cached = []
    try:
        for fn in os.listdir(out_dir):
            m = re.match(r"^baseline_layer(\d+)\.tl$", fn)
            if m:
                n = int(m.group(1))
                if target_layer is None or n < target_layer:
                    cached.append((n, os.path.join(out_dir, fn)))
    except OSError:
        pass
    if cached:
        n, p = max(cached)
        print(f"[tl_dumper]   baseline: cached layer {n} -> {p}")
        return p

    if not auto_download:
        return None
    if target_layer is None:
        print("[tl_dumper]   baseline: target layer unknown, skipping auto-download")
        return None
    if not HTTP_AVAILABLE:
        print("[tl_dumper]   baseline: urllib/ssl unavailable, cannot auto-download")
        return None
    print(f"[tl_dumper]   baseline: querying schema.jppgr.am for layer < {target_layer}...")
    n = highest_indexed_layer_below(target_layer)
    if n is None:
        print("[tl_dumper]   baseline: API returned no usable layer below target")
        return None
    dest = os.path.join(out_dir, f"baseline_layer{n}.tl")
    print(f"[tl_dumper]   baseline: downloading layer {n} -> {dest}")
    if download_baseline(n, dest):
        return dest
    return None
