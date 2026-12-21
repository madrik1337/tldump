"""IDA-free, dependency-free Mach-O access.

A small native reader: load commands, segment/section map, VA byte reads, the
dyld export trie (LC_DYLD_INFO and the newer LC_DYLD_EXPORTS_TRIE),
LC_FUNCTION_STARTS, LC_SYMTAB and chained-fixup pointer decoding.

Replaces the ida_bytes / ida_segment / ida_funcs / ida_name / idautils surface
that extract.py used. arm64 only (Telegram frameworks are single-slice arm64).
LIEF used to back the byte reads; it was dropped because every 1-byte read went
through a C++ round-trip (slow) and it has no wheels for new Python versions.
"""
import bisect
import os
import shutil
import struct
import subprocess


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
LC_DYLD_EXPORTS_TRIE = 0x80000033
LC_DYLD_CHAINED_FIXUPS = 0x80000034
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




class _LoadCommands:
    """Everything tldump needs from the Mach-O header, in one pass."""

    def __init__(self, buf, base, endian):
        if base + 32 > len(buf):
            raise RuntimeError("truncated Mach-O header")
        hdr = struct.unpack_from(endian + "IiiIIIII", buf, base)
        if hdr[1] != CPU_TYPE_ARM64:
            raise RuntimeError(f"not an arm64 Mach-O (cputype=0x{hdr[1] & 0xFFFFFFFF:x})")
        ncmds = hdr[4]
        self.segments = []       # (vmaddr, vmsize, fileoff, filesize, name)
        self.sections = {}       # sectname -> (va_start, va_end), first one wins
        self.symtab = None
        self.export_trie = None  # (fileoff, size)
        self.function_starts = None
        self.chained_fixups = None
        self.text_vmaddr = 0
        self.text_vmsize = 0
        cmd_off = base + 32
        for _ in range(ncmds):
            if cmd_off + 8 > len(buf):
                break
            cmd, cmdsize = struct.unpack_from(endian + "II", buf, cmd_off)
            if cmd == LC_SEGMENT_64:
                segname = buf[cmd_off + 8:cmd_off + 24].split(b"\0", 1)[0].decode()
                vmaddr, vmsize, fileoff, filesize = struct.unpack_from(
                    endian + "QQQQ", buf, cmd_off + 24)
                nsects = struct.unpack_from(endian + "I", buf, cmd_off + 64)[0]
                self.segments.append((vmaddr, vmsize, fileoff, filesize, segname))
                if segname == "__TEXT":
                    self.text_vmaddr, self.text_vmsize = vmaddr, vmsize
                s_off = cmd_off + 72
                for _s in range(nsects):
                    sectname = buf[s_off:s_off + 16].split(b"\0", 1)[0].decode()
                    addr, size = struct.unpack_from(endian + "QQ", buf, s_off + 32)
                    self.sections.setdefault(sectname, (addr, addr + size))
                    s_off += 80
            elif cmd == LC_SYMTAB:
                self.symtab = struct.unpack_from(endian + "IIII", buf, cmd_off + 8)
            elif cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
                dyld = struct.unpack_from(endian + "IIIIIIIIII", buf, cmd_off + 8)
                if dyld[9]:
                    self.export_trie = (dyld[8], dyld[9])
            elif cmd == LC_DYLD_EXPORTS_TRIE:
                # Xcode 13+ / iOS 15+ linkers move the trie out of LC_DYLD_INFO.
                self.export_trie = struct.unpack_from(endian + "II", buf, cmd_off + 8)
            elif cmd == LC_FUNCTION_STARTS:
                self.function_starts = struct.unpack_from(endian + "II", buf, cmd_off + 8)
            elif cmd == LC_DYLD_CHAINED_FIXUPS:
                self.chained_fixups = struct.unpack_from(endian + "II", buf, cmd_off + 8)
            if cmdsize < 8:
                break
            cmd_off += cmdsize
        self.pointer_format = self._pointer_format(buf, base, endian)

    def _pointer_format(self, buf, base, endian):
        """DYLD_CHAINED_PTR_* of the first fixed-up segment, or None."""
        if not self.chained_fixups:
            return None
        off, size = self.chained_fixups
        off += base
        if size < 28 or off + 28 > len(buf):
            return None
        starts_offset = struct.unpack_from(endian + "I", buf, off + 4)[0]
        sio = off + starts_offset
        seg_count = struct.unpack_from(endian + "I", buf, sio)[0]
        for i in range(min(seg_count, 64)):
            seg_off = struct.unpack_from(endian + "I", buf, sio + 4 + 4 * i)[0]
            if seg_off:
                return struct.unpack_from(endian + "H", buf, sio + seg_off + 6)[0]
        return None


def _read_symbols_native(buf, base, endian, lc):
    """Fast replacement for `nm`: parse export trie + LC_FUNCTION_STARTS.

    The export trie gives the mangled Swift names and addresses. Function-start
    records add redacted placeholders at unnamed starts so `func_end()` keeps
    tight boundaries, matching the useful part of `nm -n` without paying nm's
    multi-minute expansion cost on Linux.
    """
    out = {}
    if lc.export_trie is not None:
        export_off, export_size = lc.export_trie
        out.update(
            _parse_export_trie(
                buf,
                base + export_off,
                export_size,
                image_base=lc.text_vmaddr,
                text_size=lc.text_vmsize,
            )
        )

    # Keep LC_SYMTAB as a supplement for ObjC/data symbols and older builds with
    # a small classic symbol table.
    if lc.symtab is not None:
        symoff, nsyms, stroff, strsize = lc.symtab
        symoff += base
        stroff += base
        strtab = buf[stroff:stroff + strsize]
        entry = struct.Struct(endian + "IBBHQ")
        limit = min(symoff + nsyms * entry.size, len(buf))
        for n_strx, n_type, _n_sect, _n_desc, n_value in entry.iter_unpack(
                buf[symoff:limit - (limit - symoff) % entry.size]):
            if (n_type & N_STAB) or (n_type & N_TYPE) != N_SECT or not n_value:
                continue
            name = _read_cstr(strtab, n_strx)
            if name:
                out.setdefault(n_value, name)

    if lc.function_starts is not None:
        fs_off, fs_size = lc.function_starts
        starts = _parse_function_starts(buf, base + fs_off, fs_size, lc.text_vmaddr)
        for i, addr in enumerate(starts):
            out.setdefault(addr, f"<redacted function {i}>")

    if not out:
        raise RuntimeError("native Mach-O symbol parser found no defined symbols")
    named = sum(1 for n in out.values() if n.startswith("_"))
    if named < 100:
        raise RuntimeError(
            f"native Mach-O symbol parser found too few named symbols ({named})"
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


def _read_symbols(path, buf, base, endian, lc):
    if os.environ.get("TLDUMP_USE_NM"):
        return _read_symbols_nm(path)
    try:
        return _read_symbols_native(buf, base, endian, lc)
    except Exception as native_error:
        if os.environ.get("TLDUMP_NO_NM_FALLBACK"):
            raise
        print(f"[tldump] native symbol reader failed ({native_error}); "
              f"falling back to {NM} (slow)", flush=True)
        try:
            return _read_symbols_nm(path)
        except Exception as nm_error:
            raise RuntimeError(
                f"native Mach-O symbol parser failed: {native_error}; "
                f"nm fallback failed: {nm_error}"
            ) from nm_error


_I32 = struct.Struct("<i")
_U16 = struct.Struct("<H")
_U32 = struct.Struct("<I")
_U64 = struct.Struct("<Q")

# DYLD_CHAINED_PTR_* formats
_PTR_ARM64E = (1, 9, 12)           # arm64e, arm64e_userland, arm64e_userland24
_PTR_OFFSET = (6, 9, 12)           # target is an image-base-relative offset


class Macho:
    def __init__(self, path):
        with open(path, "rb") as f:
            self._buf = f.read()
        self._base, endian = _macho_slice(self._buf)
        if endian != "<":
            raise RuntimeError("big-endian Mach-O is not supported")
        lc = _LoadCommands(self._buf, self._base, endian)
        self._lc = lc
        self._sections = lc.sections
        segs = sorted((s for s in lc.segments if s[1]), key=lambda s: s[0])
        self._seg_va = [s[0] for s in segs]
        self._segs = segs
        self._image_base = lc.text_vmaddr
        self._ptr_fmt = lc.pointer_format
        self._sym_by_ea = _read_symbols(path, self._buf, self._base, endian, lc)
        self._starts = sorted(self._sym_by_ea)
        self._ea_by_name = None

    # --- section access ---------------------------------------------------
    def section(self, name):
        return self._sections.get(name)

    # --- VA -> file offset ------------------------------------------------
    def _off(self, va, n=1):
        """File offset for [va, va+n) or None if not file-backed."""
        i = bisect.bisect_right(self._seg_va, va) - 1
        if i < 0:
            return None
        vmaddr, _vmsize, fileoff, filesize, _ = self._segs[i]
        rel = va - vmaddr
        if rel < 0 or rel + n > filesize:
            return None
        return self._base + fileoff + rel

    # --- VA byte reads (mirror ida_bytes.get_bytes/get_byte) --------------
    def get_bytes(self, va, n):
        if n <= 0:
            return None
        off = self._off(int(va), int(n))
        if off is None:
            return None
        return self._buf[off:off + n]

    def get_byte(self, va):
        off = self._off(va)
        return self._buf[off] if off is not None else 0

    def _unpack(self, st, va):
        off = self._off(va, st.size)
        return st.unpack_from(self._buf, off)[0] if off is not None else 0

    def i32(self, va):
        return self._unpack(_I32, va)

    def u16(self, va):
        return self._unpack(_U16, va)

    def u32(self, va):
        return self._unpack(_U32, va)

    def q(self, va):
        """Raw 8 bytes at va (no fixup decoding)."""
        return self._unpack(_U64, va)

    def ptr(self, va):
        """Pointer stored at va, with chained fixups decoded.

        Returns 0 for binds (imports from other images): their target is not in
        this binary. On pre-chained-fixup builds the raw value is returned.
        """
        raw = self.q(va)
        fmt = self._ptr_fmt
        if fmt is None or raw == 0:
            return raw
        if fmt in _PTR_ARM64E:
            auth, bind = raw >> 63, (raw >> 62) & 1
            if bind:
                return 0
            target = raw & 0xFFFFFFFF if auth else raw & ((1 << 43) - 1)
        else:                                # DYLD_CHAINED_PTR_64 / 64_OFFSET
            if raw >> 63:
                return 0
            target = (raw & ((1 << 36) - 1)) | (((raw >> 36) & 0xFF) << 56)
        if fmt in _PTR_OFFSET or (target < self._image_base):
            target += self._image_base
        return target

    def cstr(self, va, limit=512):
        """NUL-terminated UTF-8 string at va (at most `limit` bytes)."""
        off = self._off(va)
        if off is None:
            return None
        end = self._buf.find(b"\0", off, off + limit)
        if end < 0:
            end = off + limit
        return self._buf[off:end].decode("utf-8", "replace")

    # --- symbols (mirror idautils.Functions + get_func_name) --------------
    def symbols(self):
        """Yield (ea, mangled_name) for every addressed symbol."""
        return self._sym_by_ea.items()

    def name_at(self, ea):
        return self._sym_by_ea.get(ea)

    def ea_of(self, mangled):
        if self._ea_by_name is None:
            self._ea_by_name = {}
            for ea, n in self._sym_by_ea.items():
                self._ea_by_name.setdefault(n, ea)
        return self._ea_by_name.get(mangled)

    def func_start(self, ea):
        """Largest symbol start <= ea (approx of ida_funcs.get_func().start_ea)."""
        i = bisect.bisect_right(self._starts, ea) - 1
        return self._starts[i] if i >= 0 else None

    def func_end(self, ea):
        """Next symbol start after ea (approx of func.end_ea)."""
        i = bisect.bisect_right(self._starts, ea)
        return self._starts[i] if i < len(self._starts) else ea + 0x200
