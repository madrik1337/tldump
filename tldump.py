#!/usr/bin/env python3
"""Standalone Telegram TL dumper (no IDA).

Accepts either a decrypted TelegramCoreFramework Mach-O or a Telegram .ipa
(the framework is extracted from Payload/<App>.app/Frameworks/
TelegramCoreFramework.framework/TelegramCoreFramework).

Normal run auto-detects the binary layer and downloads/caches the nearest
released baseline layer below it.
"""
import argparse
import os
import re
import shutil
import sys
import tempfile
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from tldump.pipeline import run_pipeline

# Payload/<anything>.app/Frameworks/TelegramCoreFramework.framework/TelegramCoreFramework
# The .app name is not fixed (may be Telegram.app, Tlgram.app, ...), but the
# framework name is what identifies a valid archive.
_IPA_CORE_RE = re.compile(
    r"^Payload/[^/]+\.app/Frameworks/"
    r"TelegramCoreFramework\.framework/TelegramCoreFramework$"
)


def _find_core_in_ipa(zf):
    """Return the archive member for TelegramCoreFramework, or None if absent."""
    for name in zf.namelist():
        # normalize any accidental backslashes, ignore directory entries
        if name.endswith("/"):
            continue
        if _IPA_CORE_RE.match(name.replace("\\", "/")):
            return name
    return None


def extract_core_from_ipa(ipa_path, dest_dir):
    """Validate an .ipa and extract its TelegramCoreFramework binary.

    Raises SystemExit with a clear message if the file is not a valid archive
    or does not contain the framework.
    """
    if not zipfile.is_zipfile(ipa_path):
        sys.exit(f"[tldump] error: {ipa_path} is not a valid .ipa (not a zip archive)")
    with zipfile.ZipFile(ipa_path) as zf:
        member = _find_core_in_ipa(zf)
        if member is None:
            sys.exit(
                f"[tldump] error: {ipa_path} does not contain "
                "Payload/<App>.app/Frameworks/TelegramCoreFramework.framework/"
                "TelegramCoreFramework - not a valid Telegram .ipa"
            )
        out_path = os.path.join(dest_dir, "TelegramCoreFramework")
        with zf.open(member) as src, open(out_path, "wb") as dst:
            shutil.copyfileobj(src, dst)
    print(f"[tldump] extracted {member} from {os.path.basename(ipa_path)}", flush=True)
    return out_path


def main():
    ap = argparse.ArgumentParser(
        usage="%(prog)s <TelegramCoreFramework|Telegram.ipa> [-o OUT_DIR] [--no-net]",
        description=(
            "Dump Telegram TL from a decrypted TelegramCoreFramework or a Telegram "
            ".ipa. By default the layer is detected from the binary and the baseline "
            "is downloaded automatically from schema.jppgr.am."
        ),
    )
    ap.add_argument("binary",
                    help="path to a decrypted TelegramCoreFramework Mach-O or a .ipa")
    ap.add_argument("-o", "--out-dir", default=None,
                    help="output directory (default: next to the input file)")
    ap.add_argument("-b", "--baseline", default=None,
                    help="optional baseline .tl override; not needed for normal runs")
    ap.add_argument("--reference-tl", default=None,
                    help="optional same-layer reference .tl to overlay public names/bit-only flags")
    ap.add_argument("--no-net", action="store_true",
                    help="disable baseline download and use only baseline.tl/cache/override")
    a = ap.parse_args()

    if not os.path.isfile(a.binary):
        sys.exit(f"[tldump] error: no such file: {a.binary}")

    tmp_dir = None
    binary = a.binary
    # default output next to the original input, even when we extract to a temp dir
    out_dir = a.out_dir or (os.path.dirname(os.path.abspath(a.binary)) or os.getcwd())
    try:
        if a.binary.lower().endswith(".ipa") or zipfile.is_zipfile(a.binary):
            tmp_dir = tempfile.mkdtemp(prefix="tldump_ipa_")
            binary = extract_core_from_ipa(a.binary, tmp_dir)
        run_pipeline(binary, out_dir=out_dir, baseline_tl=a.baseline,
                     auto_download=not a.no_net, reference_tl=a.reference_tl)
    finally:
        if tmp_dir:
            shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
