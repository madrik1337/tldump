# tldump — standalone Telegram TL dumper (no IDA)

Extracts the Telegram TL schema from a **decrypted** `TelegramCoreFramework`
Mach-O — headless, no IDA. It auto-detects the binary's layer, reads the schema
(the embedded TLS1 table on iOS 13.x+, disassembly on older builds), downloads
the nearest released baseline below it, and renders the `.tl` schema.

Feed it either the raw framework binary **or** a Telegram `.ipa` — the framework
is pulled from `Payload/<App>.app/Frameworks/TelegramCoreFramework.framework/`.

## Install
```
./install_deps.sh
source .tldump-env   # in new shells
```
Installs system + Python deps (capstone, swift-demangle). See the script
for details.

## Usage
```
# from a Telegram .ipa — the framework is extracted and validated automatically
python3 tldump.py Telegram-12.9.ipa -o out/

# from a raw decrypted framework binary
python3 tldump.py TelegramCoreFramework -o out/

# fully offline (you already have a baseline / cache)
python3 tldump.py TelegramCoreFramework -o out/ -b baseline.tl --no-net

# optional (legacy builds only): overlay public names / bit-only ?true fields from a same-layer schema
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
The Mach-O is read by a small native parser (`tldump/macho.py`: segments,
sections, export trie incl. `LC_DYLD_EXPORTS_TRIE`, function starts, chained
fixups) — no LIEF. Layer: `Serialization.currentLayer()` — the Swift export on
older builds, the `@objc currentLayer` method (ObjC method lists) on stripped
ones.

**Telegram iOS 13.x+ (embedded schema table)** — `TelegramApi` no longer exports
its Swift symbols, but ships the whole schema as a zlib-compressed `TLS1` table
in `__TEXT,__const` (`tldump/tlschema.py` documents the format). Every
constructor/method record carries its real magic; each rendered line is checked
against TL CRC32 (namespaces, Swift keyword escapes, capitalised names and
`flags:int` vs `flags:#` are resolved by CRC). The table does not store
bit-only `flags.N?true` fields, so their names/positions come from the
baseline; NEW definitions with a `#` field are marked accordingly. Output is
complete: removed definitions really are gone from the client.

**Older builds (legacy, symbol-driven)**, used when no table is found or with
`TLDUMP_FORCE_LEGACY=1`:
- **layer / types / inits / methods** — Mach-O section bytes + the export trie /
  function starts + `swift-demangle`.
- **constructor magics** — each `parse_<ctor>` is disassembled, its
  value-optional guard bits are read in field order, and a canonical TL line is
  rebuilt and CRC32'd.

Baseline resolution: `baseline.tl` → cached `baseline_layer<N>.tl` →
`https://schema.jppgr.am` (highest released `N < layer`). Disable all network
access with `--no-net`.
