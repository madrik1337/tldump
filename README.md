# tldump — standalone Telegram TL dumper (no IDA)

Extracts the Telegram TL schema from a **decrypted** `TelegramCoreFramework`
Mach-O — headless, no IDA. It auto-detects the binary's layer, downloads the
nearest released baseline below it, and renders the `.tl` schema.

Feed it either the raw framework binary **or** a Telegram `.ipa` — the framework
is pulled from `Payload/<App>.app/Frameworks/TelegramCoreFramework.framework/`.

## Install
```
./install_deps.sh
source .tldump-env   # in new shells
```
Installs system + Python deps (LIEF, capstone, swift-demangle). See the script
for details.

## Usage
```
# from a Telegram .ipa — the framework is extracted and validated automatically
python3 tldump.py Telegram-12.9.ipa -o out/

# from a raw decrypted framework binary
python3 tldump.py TelegramCoreFramework -o out/

# fully offline (you already have a baseline / cache)
python3 tldump.py TelegramCoreFramework -o out/ -b baseline.tl --no-net

# optional: overlay public names / bit-only ?true fields from a same-layer schema
python3 tldump.py TelegramCoreFramework -o out/ -b baseline.tl --reference-tl main_api.tl
```
Outputs `out/layer<N>.tl`, `layer<N>_delta.tl`, `layer<N>.diff`,
`layer<N>_dump.json`.

### .ipa validation
An `.ipa` is accepted only if it contains
`Payload/<App>.app/Frameworks/TelegramCoreFramework.framework/TelegramCoreFramework`.
The `.app` name is not fixed (`Telegram.app`, `Tlgram.app`, …) — validity is
decided purely by the framework's presence. A file that is not a zip, or a zip
without that framework, is rejected.

## How it works (short)
- **layer / types / inits / methods** — LIEF section bytes + a native Mach-O
  export-trie / function-start reader + `swift-demangle`.
- **constructor magics** — each `parse_<ctor>` is disassembled, its
  value-optional guard bits are read in field order, and a canonical TL line is
  rebuilt and CRC32'd.

Baseline resolution: `baseline.tl` → cached `baseline_layer<N>.tl` →
`https://schema.jppgr.am` (highest released `N < layer`). Disable all network
access with `--no-net`.
