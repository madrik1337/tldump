"""IDA-free Mach-O access: LIEF for section/VA byte reads and a small native
Mach-O symbol reader.

Replaces the ida_bytes / ida_segment / ida_funcs / ida_name / idautils surface
that extract.py used. arm64 only (Telegram frameworks are single-slice arm64).
"""
import bisect
import os
import shutil
import struct
import subprocess
import lief


def _nm_tool():
    if os.environ.get("TLDUMP_NM"):
        return os.environ["TLDUMP_NM"]
    for name in ("llvm-nm", "llvm-nm-20", "llvm-nm-19", "llvm-nm-18", "llvm-nm-17",
                 "llvm-nm-16", "llvm-nm-15", "llvm-nm-14", "llvm-nm-13"):
        if shutil.which(name):
            return name
    return "nm"


NM = _nm_tool()

MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
CPU_TYPE_ARM64 = 0x0100000C
LC_SYMTAB = 0x2
LC_SEGMENT_64 = 0x19
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x80000022
LC_FUNCTION_STARTS = 0x26
N_STAB = 0xE0
N_TYPE = 0x0E
N_SECT = 0x0E
EXPORT_SYMBOL_FLAGS_REEXPORT = 0x08
EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER = 0x10


def _nm_commands(path):
    """Command variants for Darwin nm and llvm-nm on Linux."""
    base = os.path.basename(NM)
    if base.startswith("llvm-nm"):
        return [
            # Do not ask llvm-nm to sort: on small Linux VPS machines numeric
            # sorting large Swift Mach-O symbol tables can take minutes. Python
            # sorts addresses after parsing anyway.
            [NM, "--defined-only", "--no-sort", "--format=bsd", path],
            [NM, "--arch=arm64", "--defined-only", "--no-sort", "--format=bsd", path],
            [NM, "--defined-only", "--format=bsd", path],
            [NM, "--arch=arm64", "--defined-only", "--format=bsd", path],
        ]
    return [
        [NM, "-arch", "arm64", "-n", path],
        [NM, "-n", path],
    ]


def _run_nm(path):
    errors = []
    for cmd in _nm_commands(path):
        try:
            r = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=int(os.environ.get("TLDUMP_NM_TIMEOUT", "600")),
            )
        except subprocess.TimeoutExpired:
            errors.append(f"{' '.join(cmd)}: timed out")
            continue
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout
        err = (r.stderr or r.stdout or "no output").strip().splitlines()
        errors.append(f"{' '.join(cmd)}: {err[0] if err else 'no output'}")
    raise RuntimeError(
        "could not read Mach-O symbols with nm; install llvm-nm or set TLDUMP_NM. "
        + " | ".join(errors[:3])
    )


def _read_cstr(buf, off):
    if off <= 0 or off >= len(buf):
        return None
    end = buf.find(b"\0", off)
    if end < 0:
        end = len(buf)
    return buf[off:end].decode("utf-8", "replace")


def _read_uleb(buf, off, limit=None):
    if limit is None:
        limit = len(buf)
    result = 0
    shift = 0
    while off < limit:
        b = buf[off]
        off += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, off
        shift += 7
    return result, off


def _read_trie_cstr(buf, off):
    end = buf.find(b"\0", off)
    if end < 0:
        end = len(buf)
    return buf[off:end].decode("utf-8", "replace"), min(end + 1, len(buf))


def _macho_slice(buf):
    """Return (offset, endian) for the first/arm64 Mach-O slice."""
    if len(buf) < 4:
        raise RuntimeError("file is too small to be a Mach-O")
    magic_le = struct.unpack_from("<I", buf, 0)[0]
    magic_be = struct.unpack_from(">I", buf, 0)[0]
    if magic_le == MH_MAGIC_64:
        return 0, "<"
    if magic_le == MH_CIGAM_64:
        return 0, ">"
    if magic_be not in (FAT_MAGIC, FAT_MAGIC_64):
        raise RuntimeError("unsupported Mach-O magic")

    nfat = struct.unpack_from(">I", buf, 4)[0]
    arch_size = 32 if magic_be == FAT_MAGIC_64 else 20
    best = None
    for i in range(nfat):
        off = 8 + i * arch_size
        if off + arch_size > len(buf):
            break
        cputype, _cpusubtype = struct.unpack_from(">II", buf, off)
        if magic_be == FAT_MAGIC_64:
            slice_off = struct.unpack_from(">Q", buf, off + 8)[0]
        else:
            slice_off = struct.unpack_from(">I", buf, off + 8)[0]
        if best is None:
            best = slice_off
        if cputype == CPU_TYPE_ARM64:
            best = slice_off
            break
    if best is None:
        raise RuntimeError("fat Mach-O contains no slices")
    magic = struct.unpack_from("<I", buf, best)[0]
    if magic == MH_MAGIC_64:
        return best, "<"
    if magic == MH_CIGAM_64:
        return best, ">"
    raise RuntimeError("selected fat slice is not Mach-O 64-bit")


def _parse_export_trie(buf, dataoff, datasize, image_base=0, text_size=0):
    """Return {va: exported_symbol_name} from the dyld export trie.

    Telegram's Swift frameworks put almost all useful Swift names in the export
    trie, not in LC_SYMTAB. llvm-nm can spend minutes expanding this on small
    Linux VPS hosts; the trie itself is compact and cheap to walk directly.
    """
    if not dataoff or not datasize or dataoff >= len(buf):
        return {}
    trie = buf[dataoff:min(dataoff + datasize, len(buf))]
    if not trie:
        return {}

    out = {}
    stack = [(0, "")]
    seen = set()
    while stack:
        node_off, prefix = stack.pop()
        if node_off in seen or node_off >= len(trie):
            continue
        seen.add(node_off)

        off = node_off
        terminal_size, off = _read_uleb(trie, off)
        terminal_end = min(off + terminal_size, len(trie))
        if terminal_size:
            flags, off = _read_uleb(trie, off, terminal_end)
            if flags & EXPORT_SYMBOL_FLAGS_REEXPORT:
                # Re-exported symbols have no local implementation address.
                pass
            else:
                addr, off = _read_uleb(trie, off, terminal_end)
                if flags & EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER:
                    _resolver, off = _read_uleb(trie, off, terminal_end)
                if prefix and addr:
                    # Export trie addresses are usually image-base-relative.
                    # When a binary uses a non-zero __TEXT vmaddr, normalize to
                    # the VA convention used by LIEF section reads.
                    if image_base and addr < image_base and addr < text_size:
                        addr += image_base
                    out.setdefault(addr, prefix)

        off = terminal_end
        if off >= len(trie):
            continue
        child_count = trie[off]
        off += 1
        children = []
        for _ in range(child_count):
            edge, off = _read_trie_cstr(trie, off)
            child_off, off = _read_uleb(trie, off)
            if edge:
                children.append((child_off, prefix + edge))
        # Preserve nm-like lexical traversal order while using an iterative walk.
        stack.extend(reversed(children))
    return out


def _parse_function_starts(buf, dataoff, datasize, image_base=0):
    if not dataoff or not datasize or dataoff >= len(buf):
        return []
    data = buf[dataoff:min(dataoff + datasize, len(buf))]
    out = []
    off = 0
    addr = image_base
    while off < len(data):
        delta, off = _read_uleb(data, off)
        if not delta:
            break
        addr += delta
        out.append(addr)
    return out


def _read_symbols_native(path):
    """Fast replacement for `nm`: parse export trie + LC_FUNCTION_STARTS.

    The export trie gives the mangled Swift names and addresses. Function-start
    records add redacted placeholders at unnamed starts so `func_end()` keeps
    tight boundaries, matching the useful part of `nm -n` without paying nm's
    multi-minute expansion cost on Linux.
    """
    with open(path, "rb") as f:
        buf = f.read()
    base, endian = _macho_slice(buf)
    if base + 32 > len(buf):
        raise RuntimeError("truncated Mach-O header")
    hdr = struct.unpack_from(endian + "IiiIIIII", buf, base)
    ncmds = hdr[4]
    cmd_off = base + 32
    symtab = None
    export_info = None
    function_starts = None
    text_vmaddr = 0
    text_vmsize = 0
    for _ in range(ncmds):
        if cmd_off + 8 > len(buf):
            break
        cmd, cmdsize = struct.unpack_from(endian + "II", buf, cmd_off)
        if cmd == LC_SYMTAB:
            symtab = struct.unpack_from(endian + "IIII", buf, cmd_off + 8)
        elif cmd == LC_SEGMENT_64:
            segname = buf[cmd_off + 8:cmd_off + 24].split(b"\0", 1)[0]
            vmaddr, vmsize = struct.unpack_from(endian + "QQ", buf, cmd_off + 24)
            if segname == b"__TEXT":
                text_vmaddr = vmaddr
                text_vmsize = vmsize
        elif cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
            dyld = struct.unpack_from(endian + "IIIIIIIIII", buf, cmd_off + 8)
            export_info = (dyld[8], dyld[9])
        elif cmd == LC_FUNCTION_STARTS:
            function_starts = struct.unpack_from(endian + "II", buf, cmd_off + 8)
        if cmdsize < 8:
            break
        cmd_off += cmdsize

    out = {}
    if export_info is not None:
        export_off, export_size = export_info
        out.update(
            _parse_export_trie(
                buf,
                base + export_off,
                export_size,
                image_base=text_vmaddr,
                text_size=text_vmsize,
            )
        )

    # Keep LC_SYMTAB as a supplement for ObjC/data symbols and older builds with
    # a small classic symbol table.
    if symtab is not None:
        symoff, nsyms, stroff, strsize = symtab
        symoff += base
        stroff += base
        strtab = buf[stroff:stroff + strsize]
        entry_size = 16
        limit = min(symoff + nsyms * entry_size, len(buf))
        off = symoff
        while off + entry_size <= limit:
            n_strx, n_type, _n_sect, _n_desc, n_value = struct.unpack_from(
                endian + "IBBHQ", buf, off
            )
            off += entry_size
            if (n_type & N_STAB) or (n_type & N_TYPE) != N_SECT or not n_value:
                continue
            name = _read_cstr(strtab, n_strx)
            if name:
                out.setdefault(n_value, name)

    if function_starts is not None:
        fs_off, fs_size = function_starts
        starts = _parse_function_starts(buf, base + fs_off, fs_size, text_vmaddr)
        for i, addr in enumerate(starts):
            out.setdefault(addr, f"<redacted function {i}>")

    if not out:
        raise RuntimeError("native Mach-O symbol parser found no defined symbols")
    named = [n for n in out.values() if n.startswith("_")]
    if len(named) < 100:
        raise RuntimeError(
            f"native Mach-O symbol parser found too few named symbols ({len(named)})"
        )
    return out


def _read_symbols_nm(path):
    out = {}
    text = _run_nm(path)
    for ln in text.splitlines():
        p = ln.split(maxsplit=2)
        if len(p) == 3 and p[1] in "tTdDsSbB" and p[0]:
            try:
                ea = int(p[0], 16)
            except ValueError:
                continue
            if ea:
                out.setdefault(ea, p[2])
    if not out:
        raise RuntimeError("nm returned no usable symbols")
    return out


def _read_symbols(path):
    if os.environ.get("TLDUMP_USE_NM"):
        return _read_symbols_nm(path)
    try:
        return _read_symbols_native(path)
    except Exception as native_error:
        if os.environ.get("TLDUMP_NO_NM_FALLBACK"):
            raise
        try:
            return _read_symbols_nm(path)
        except Exception as nm_error:
            raise RuntimeError(
                f"native Mach-O symbol parser failed: {native_error}; "
                f"nm fallback failed: {nm_error}"
            ) from nm_error


class Macho:
    def __init__(self, path):
        fat = lief.MachO.parse(path)
        self.bin = fat.at(0) if hasattr(fat, "at") else fat
        self._sym_by_ea = _read_symbols(path)  # ea -> mangled defined symbol
        self._starts = sorted(self._sym_by_ea)

    # --- section access ---------------------------------------------------
    def section(self, name):
        s = self.bin.get_section(name)
        if s is None:
            return None
        return (int(s.virtual_address), int(s.virtual_address) + int(s.size))

    # --- VA byte reads (mirror ida_bytes.get_bytes/get_byte) --------------
    def get_bytes(self, va, n):
        try:
            c = self.bin.get_content_from_virtual_address(int(va), int(n))
        except Exception:
            return None
        if c is None:
            return None
        b = bytes(c)
        return b if len(b) == n else None

    def get_byte(self, va):
        b = self.get_bytes(va, 1)
        return b[0] if b else 0

    def i32(self, va):
        r = self.get_bytes(va, 4)
        return struct.unpack("<i", r)[0] if r else 0

    def u16(self, va):
        r = self.get_bytes(va, 2)
        return struct.unpack("<H", r)[0] if r else 0

    def u32(self, va):
        r = self.get_bytes(va, 4)
        return struct.unpack("<I", r)[0] if r else 0

    def q(self, va):
        r = self.get_bytes(va, 8)
        return struct.unpack("<Q", r)[0] if r else 0

    # --- symbols (mirror idautils.Functions + get_func_name) --------------
    def symbols(self):
        """Yield (ea, mangled_name) for every addressed symbol."""
        return self._sym_by_ea.items()

    def name_at(self, ea):
        return self._sym_by_ea.get(ea)

    def ea_of(self, mangled):
        for ea, n in self._sym_by_ea.items():
            if n == mangled:
                return ea
        return None

    def func_start(self, ea):
        """Largest symbol start <= ea (approx of ida_funcs.get_func().start_ea)."""
        i = bisect.bisect_right(self._starts, ea) - 1
        return self._starts[i] if i >= 0 else None

    def func_end(self, ea):
        """Next symbol start after ea (approx of func.end_ea)."""
        i = bisect.bisect_right(self._starts, ea)
        return self._starts[i] if i < len(self._starts) else ea + 0x200
