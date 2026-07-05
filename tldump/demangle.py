"""Batch Swift demangling via the official `swift-demangle` (format matches the
regexes ported from the IDA plugin 1:1, verified on layer 227).

macOS: resolved through `xcrun -f swift-demangle`. Linux: set TLDUMP_SWIFT_DEMANGLE
to the swift-demangle from a Swift toolchain (or put it on PATH).
"""
import os
import glob
import shutil
import subprocess


def _tool():
    p = os.environ.get("TLDUMP_SWIFT_DEMANGLE")
    if p:
        return p
    p = shutil.which("swift-demangle")
    if p:
        return p
    for pat in (
        "~/.local/share/swiftly/toolchains/*/usr/bin/swift-demangle",
        "~/.swiftly/toolchains/*/usr/bin/swift-demangle",
    ):
        hits = sorted(glob.glob(os.path.expanduser(pat)), reverse=True)
        if hits:
            return hits[0]
    try:
        r = subprocess.run(["xcrun", "-f", "swift-demangle"],
                           capture_output=True, text=True)
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip()
    except Exception:
        pass
    raise RuntimeError("swift-demangle not found; set TLDUMP_SWIFT_DEMANGLE")


def demangle_all(names):
    """names: iterable of mangled symbols -> {mangled: demangled}.

    One subprocess for everything; output is line-aligned with input.
    """
    uniq = list(dict.fromkeys(n for n in names if n))
    if not uniq:
        return {}
    out = subprocess.run(
        [_tool(), "-compact"],
        input="\n".join(uniq), capture_output=True, text=True,
    ).stdout.splitlines()
    # swift-demangle echoes one output line per input line, in order
    return dict(zip(uniq, out)) if len(out) == len(uniq) else \
        {n: (out[i] if i < len(out) else n) for i, n in enumerate(uniq)}
