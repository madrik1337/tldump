"""Stages 0-4b, IDA-free: same logic as the plugin's extract.py, but reading
the binary via the native `macho.Macho` reader + capstone instead of the IDA API.

Stage 0 (layer) serves both schema sources; stages 1-4b are the legacy
symbol-driven extraction, used only when the binary has no embedded TLS1
schema table (see tlschema.py).

Symbol-driven stages (2/3/4b) reuse the exact regexes from the plugin; the
demangled-name format from `swift-demangle` matches them 1:1 (verified layer 227).
"""
import functools
import re
import capstone

from .crc import camel_to_snake

_CS = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
_CS.detail = True


# ---------------------------------------------------------------------------
# Stage 0: layer (Serialization.currentLayer() -> MOV/MOVZ #imm)
# ---------------------------------------------------------------------------
_LAYER_SYM = "_$s12TelegramCore13SerializationC12currentLayerSuyF"


def _objc_imps(m, selector):
    """IMPs of every ObjC method named `selector` (relative method lists).

    Newer builds strip the Swift export of Serialization.currentLayer(), but
    the @objc thunk is still reachable through the ObjC metadata:
    __objc_methname string <- __objc_selrefs pointer <- __objc_methlist entry
    {i32 name->selref, i32 types, i32 imp}, each relative to its own field.
    """
    names = m.section("__objc_methname")
    selrefs = m.section("__objc_selrefs")
    methlist = m.section("__objc_methlist")
    if not (names and selrefs and methlist):
        return []
    blob = m.get_bytes(names[0], names[1] - names[0]) or b""
    needle = selector.encode() + b"\0"
    pos = blob.find(needle)
    while pos > 0 and blob[pos - 1] != 0:
        pos = blob.find(needle, pos + 1)
    if pos < 0:
        return []
    sel_va = names[0] + pos
    refs = {ea for ea in range(selrefs[0], selrefs[1], 8) if m.ptr(ea) == sel_va}
    if not refs:
        return []
    raw = m.get_bytes(methlist[0], methlist[1] - methlist[0]) or b""
    out = []
    for off in range(0, len(raw) - 12, 4):
        ea = methlist[0] + off
        rel = int.from_bytes(raw[off:off + 4], "little", signed=True)
        if ea + rel in refs:
            imp_rel = int.from_bytes(raw[off + 8:off + 12], "little", signed=True)
            out.append(ea + 8 + imp_rel)
    return out


def _layer_from_code(m, ea, max_len=None):
    end = m.func_end(ea)
    n = max(8, end - ea)
    code = m.get_bytes(ea, min(n, max_len) if max_len else n)
    if not code:
        return None
    for insn in _CS.disasm(code, ea):
        if insn.mnemonic in ("mov", "movz"):
            ops = insn.operands
            if len(ops) == 2 and ops[1].type == capstone.arm64.ARM64_OP_IMM:
                v = ops[1].imm & 0xFFFFFFFF
                if 50 <= v <= 1000:
                    return v
        if insn.mnemonic in ("ret", "b", "bl"):
            break
    return None


def detect_layer(m):
    ea = m.ea_of(_LAYER_SYM)
    if ea is None:
        # stripped Swift export: go through the @objc `currentLayer` thunk
        for imp in _objc_imps(m, "currentLayer"):
            v = _layer_from_code(m, imp, max_len=64)
            if v is not None:
                return v
        return None
    end = m.func_end(ea)
    code = m.get_bytes(ea, max(8, end - ea))
    if not code:
        return None
    for insn in _CS.disasm(code, ea):
        if insn.mnemonic in ("mov", "movz"):
            ops = insn.operands
            if len(ops) == 2 and ops[1].type == capstone.arm64.ARM64_OP_IMM:
                v = ops[1].imm & 0xFFFFFFFF
                if 50 <= v <= 1000:
                    return v
    return None


# ---------------------------------------------------------------------------
# Stage 1: __swift5_fieldmd type descriptors  (pure byte walking)
# ---------------------------------------------------------------------------
def _rd(m, ea):
    v = m.i32(ea)
    return 0 if v == 0 else ea + v


def _rind(m, ea):
    v = m.i32(ea)
    if v == 0:
        return 0
    ind = v & 1
    t = ea + (v & ~1)
    return m.ptr(t) if ind else t


def _cstr(m, ea):
    return m.cstr(ea) if ea else None


def _ctxname(m, ea, depth=0):
    if not ea or depth > 12:
        return None
    nm = _cstr(m, _rd(m, ea + 8))
    par = _rind(m, ea + 4)
    pn = _ctxname(m, par, depth + 1) if par else None
    if nm is None:
        return pn
    return f"{pn}.{nm}" if pn else nm


def _symref(m, ea):
    b = m.get_byte(ea)
    if b in (1, 2):
        off = m.i32(ea + 1)
        t = ea + 1 + off
        if b == 2:
            t = m.ptr(t)
        return _ctxname(m, t)
    return _cstr(m, ea)


def extract_types(m):
    seg = m.section("__swift5_fieldmd")
    if not seg:
        raise RuntimeError("__swift5_fieldmd not found")
    start, end = seg
    out = {}
    ea = start
    guard = 0
    while ea < end and guard < 300000:
        guard += 1
        mtn = _rd(m, ea)
        kind = m.u16(ea + 8)
        frs = m.u16(ea + 10)
        nf = m.u32(ea + 12)
        base = ea + 16
        if frs == 0 or frs > 64 or nf > 200000:
            ea += 4
            continue
        tname = _symref(m, mtn) if mtn else None
        if tname and (tname == "TelegramApi.Api" or tname.startswith("TelegramApi.Api.")):
            recs = []
            for i in range(nf):
                rec_name = _cstr(m, _rd(m, base + i * frs + 8))
                if rec_name:
                    recs.append(rec_name)
            out[tname] = [kind, recs]
        ea = base + nf * frs
    return out


# ---------------------------------------------------------------------------
# Stages 2/3/4b: symbol-driven (demangle + regex), identical patterns
# ---------------------------------------------------------------------------
_CONS_INIT_RX = re.compile(
    r"((?:TelegramApi\.)?Api\.[\w.]*?\.Cons_\w+)\.init\((.*?)\)\s*->"
)
_METHOD_RX = re.compile(r"Api\.functions\.([\w.]+?)\.(\w+)\((.*)\)\s*->")
_METHOD_RET_RX = re.compile(r"DeserializeFunctionResponse<(.+?)>\s*\)\s*$")
_GETTER_RX = re.compile(
    r"TelegramApi\.Api\.([\w.]+)\.Cons_(\w+)\.(\w+)\.getter\s*:\s*(.+)$"
)


def extract_inits(dem_values):
    out = {}
    for dem in dem_values:
        if ".Cons_" not in dem or ".init(" not in dem:
            continue
        mm = _CONS_INIT_RX.search(dem)
        if mm and mm.group(1) not in out:
            out[mm.group(1)] = mm.group(2)
    return out


def extract_methods(dem_values):
    out = {}
    for dem in dem_values:
        if "Api.functions." not in dem:
            continue
        mm = _METHOD_RX.search(dem)
        if not mm:
            continue
        name = f"{mm.group(1)}.{mm.group(2)}"
        if name in out:
            continue
        rm = _METHOD_RET_RX.search(dem)
        out[name] = {"params": mm.group(3), "ret": rm.group(1) if rm else "X"}
    return out


def extract_getter_types(dem_values):
    out = {}
    for dem in dem_values:
        if ".getter" not in dem or ".Cons_" not in dem:
            continue
        mm = _GETTER_RX.search(dem)
        if not mm:
            continue
        inner = mm.group(1)
        ns = ".".join(inner.split(".")[:-1])
        key = f"{ns}.{mm.group(2)}" if ns else mm.group(2)
        out.setdefault(key, {})[camel_to_snake(mm.group(3))] = mm.group(4).strip()
    return out


# ---------------------------------------------------------------------------
# Stage 4: ctor magics — recovered from parser flag-bit usage + CRC (no binary
# magic constant exists on this build; see compute_magics).
# ---------------------------------------------------------------------------
_PARSE_FN_RX = re.compile(r"TelegramApi\.Api\.([\w.]+)\.parse_(\w+)")
A64 = capstone.arm64


def _memo_per_binary(fn):
    """Cache fn(m, ea, *args) per Macho instance.

    compute_magics / _choose_optional_bits ask for the same bit lists of the
    same function several times (up to 8 disassemblies per parser before);
    the results are pure functions of (binary, ea, args).
    """
    @functools.wraps(fn)
    def wrapper(m, ea, *args, **kw):
        cache = m.__dict__.setdefault("_tldump_memo", {})
        key = (fn.__name__, ea, args, tuple(sorted(kw.items())))
        if key not in cache:
            r = fn(m, ea, *args, **kw)
            cache[key] = tuple(r) if isinstance(r, list) else r
        r = cache[key]
        return list(r) if isinstance(r, tuple) else r
    return wrapper


_COND_BR = ("b.eq", "b.ne", "b.lt", "b.gt", "b.ge", "b.le", "b.hi", "b.lo",
            "b.cs", "b.cc", "b.mi", "b.pl", "cbz", "cbnz", "tbz", "tbnz")


@_memo_per_binary
def parser_bits_cfg(m, pe):
    """Fallback bit extractor for the Optional<Int32> flags pattern, where the
    flags value flows through sxtw/csel into a register the simple dataflow can't
    track. Instead of identifying the flags register, we keep every
    `tbz/tbnz #bit (<32)` whose taken branch contains a BufferReader read — i.e.
    exactly the value-optional guards (true-bools have no read; sentinels are bit
    32; loop counters guard no read). Returns ordered (word, bit) like parser_bits."""
    end = m.func_end(pe)
    code = m.get_bytes(pe, min(end - pe, 30000))
    if not code:
        return []

    def canon(reg):
        nm = _CS.reg_name(reg) or ""
        return nm[1:] if nm[:1] in "wx" and nm[1:].isdigit() else nm

    ins = list(_CS.disasm(code, pe))
    idx = {x.address: i for i, x in enumerate(ins)}
    order, seen, regs = [], set(), []
    for i, x in enumerate(ins):
        if x.mnemonic not in ("tbz", "tbnz"):
            continue
        ops = x.operands
        reg = canon(ops[0].reg)
        bit = next((o.imm for o in ops if o.type == A64.ARM64_OP_IMM), None)
        if bit is None or bit >= 32:
            continue
        if x.mnemonic == "tbz":             # branch if 0 -> skip; present = fall-through
            start = i + 1
        else:                               # tbnz: present = branch target
            tgt = next((o.imm for o in ops if o.type == A64.ARM64_OP_IMM and o.imm != bit), None)
            start = idx.get(tgt)
        if start is None:
            continue
        read = False                        # reader call in the guarded block?
        j = start
        while j < len(ins) and j - start <= 14:
            y = ins[j]
            if y.mnemonic == "bl" and y.operands and y.operands[0].type == A64.ARM64_OP_IMM:
                nm = m.name_at(m.func_start(y.operands[0].imm) or y.operands[0].imm) or ""
                if "BufferReader" in nm or ".parse" in nm:
                    read = True
                    break
            if y.mnemonic in _COND_BR:
                break
            j += 1
        if not read:
            continue
        if reg not in regs:
            regs.append(reg)
        key = (reg, bit)
        if key not in seen:
            seen.add(key)
            order.append((reg, bit))
    word_of = {r: i for i, r in enumerate(regs)}
    return [(word_of[r], b) for r, b in order]


@_memo_per_binary
def parser_bits_raw(m, pe, min_bits=2):
    """Return first-seen bit tests for likely parser flag registers.

    The reader-guarded CFG pass is precise for integer/object reads, but some
    Swift string/vector paths go through local redacted helpers before the real
    BufferReader read. In those cases the flag register still has a distinctive
    cluster of tbz/tbnz tests in TL field order. This helper deliberately only
    returns registers with at least `min_bits` distinct tests; callers accept it
    only when the count matches the optional fields from metadata.
    """
    end = m.func_end(pe)
    code = m.get_bytes(pe, min(end - pe, 30000))
    if not code:
        return []

    def canon(reg):
        nm = _CS.reg_name(reg) or ""
        return nm[1:] if nm[:1] in "wx" and nm[1:].isdigit() else nm

    order, seen, regs, bits_per_reg = [], set(), [], {}
    for x in _CS.disasm(code, pe):
        if x.mnemonic not in ("tbz", "tbnz"):
            continue
        ops = x.operands
        if not ops or ops[0].type != A64.ARM64_OP_REG:
            continue
        bit = next((o.imm for o in ops if o.type == A64.ARM64_OP_IMM), None)
        if bit is None or bit >= 32:
            continue
        reg = canon(ops[0].reg)
        if reg not in regs:
            regs.append(reg)
        bits_per_reg.setdefault(reg, set()).add(bit)
        key = (reg, bit)
        if key not in seen:
            seen.add(key)
            order.append(key)

    flag_regs = [r for r in regs if len(bits_per_reg.get(r, ())) >= min_bits]
    word_of = {r: i for i, r in enumerate(flag_regs)}
    return [(word_of[r], b) for r, b in order if r in word_of]


@_memo_per_binary
def parser_bits(m, pe, min_bits=2):
    """Disasm a parse_<ctor> and return the ordered list of value-optional flag
    bits as (word, bit): word=0 for the first flags register, 1 for the second
    (flags2). Bits are taken in first-occurrence (address) order, which matches
    TL field order; bit>=32 (Optional sentinels) and true-bool bits (no guarded
    read) are naturally excluded. min_bits filters non-flag (bool/loop) regs."""
    end = m.func_end(pe)
    code = m.get_bytes(pe, min(end - pe, 30000))
    if not code:
        return []

    def canon(reg):
        """Canonical reg number, collapsing the w<n>/x<n> pair (capstone gives
        them distinct ids, but flags is often mov'd as x<n> then tbz'd as w<n>)."""
        nm = _CS.reg_name(reg) or ""
        return nm[1:] if nm[:1] in "wx" and nm[1:].isdigit() else nm

    order = []          # (canon_reg, bit) first occurrences, in address order
    seen = set()
    regs_in_order = []
    bits_per_reg = {}
    read_int_regs = set()   # regs holding a BufferReader.readInt32 result (= flag words)
    w0_fresh = False        # w0/x0 currently holds a fresh readInt32 result
    for insn in _CS.disasm(code, pe):
        mn, ops = insn.mnemonic, insn.operands
        if mn == "bl" and ops and ops[0].type == A64.ARM64_OP_IMM:
            nm = m.name_at(m.func_start(ops[0].imm) or ops[0].imm) or ""
            w0_fresh = "readInt32" in nm
            continue
        if mn == "mov" and len(ops) == 2 and ops[0].type == ops[1].type == A64.ARM64_OP_REG:
            if w0_fresh and canon(ops[1].reg) == "0":
                read_int_regs.add(canon(ops[0].reg))   # flags moved to a callee-saved reg
        if mn in ("tbz", "tbnz"):
            reg = canon(ops[0].reg)
            bit = next((o.imm for o in ops if o.type == A64.ARM64_OP_IMM), None)
            if bit is None or bit >= 32:               # bit>=32 = Optional sentinel
                continue
            bits_per_reg.setdefault(reg, set()).add(bit)
            if reg not in regs_in_order:
                regs_in_order.append(reg)
            key = (reg, bit)
            if key not in seen:
                seen.add(key)
                order.append((reg, bit))
        # any write to w0/x0 (other than the mov we consumed) invalidates freshness
        if ops and ops[0].type == A64.ARM64_OP_REG and canon(ops[0].reg) == "0" and mn != "bl":
            if not (mn == "mov" and len(ops) == 2):
                w0_fresh = False
    # flag words = registers that hold a readInt32 result AND are bit-tested; fall back to
    # the >=min_bits heuristic if dataflow found none (e.g. flags tested straight from w0).
    flag_regs = [r for r in regs_in_order if r in read_int_regs]
    if not flag_regs:
        flag_regs = [r for r in regs_in_order if len(bits_per_reg[r]) >= min_bits]
    word_of = {r: i for i, r in enumerate(flag_regs)}
    return [(word_of[r], b) for r, b in order if r in word_of]


def compute_magics(m, dem, types, inits):
    """Recover ctor magics WITHOUT a binary constant: read value-optional flag
    bits from each parse_<ctor>, rebuild the canonical TL line, CRC32 it.
    Returns ({tl_name: '0xMAGIC'}, n_skipped, {tl_name: render_spec})."""
    from .crc import tl_crc
    from .render import build_res_init
    _, init_of = build_res_init(types, inits)

    parse_ea = {}       # ctor -> parser ea
    for ea, d in dem.items():
        mm = _PARSE_FN_RX.search(d or "")
        if not mm:
            continue
        comps = mm.group(1).split(".")
        ns = ".".join(comps[:-1])
        parse_ea[f"{ns}.{mm.group(2)}" if ns else mm.group(2)] = ea

    out = {}
    specs = {}
    bit_hints = {}
    skipped = 0
    for ctor, ea in parse_ea.items():
        hints = parser_bits_raw(m, ea) or parser_bits_cfg(m, ea) or parser_bits(m, ea)
        if hints:
            bit_hints[ctor] = [
                {"word": "flags2" if w == 1 else "flags", "bit": b}
                for w, b in hints
            ]
        if ctor not in init_of:
            skipped += 1
            continue
        result = init_of[ctor][0]
        toks = _tokens_from_params(init_of[ctor][1])
        chosen = _choose_optional_bits(m, ea, toks, parser=True)
        if chosen is None:
            skipped += 1      # shared-bit / truncated-init / wrong-count -> baseline
            continue
        words, confidence = chosen
        line = _canon(ctor, toks, words, result)
        magic = f"0x{tl_crc(line):08x}"
        out[ctor] = magic
        specs[ctor] = _render_spec(ctor, toks, words, result, magic, line, confidence)
    return out, skipped, specs, bit_hints


def compute_method_magics(m, dem, methods):
    """Recover function IDs from their static serializer builders.

    Function symbols write the request constructor ID as an immediate before
    serializing params, so methods can use the same metadata+bit renderer as
    ctors. This fixes changed/new functions where the baseline merge used to
    keep stale value-optionals or render `flags.N?Bool` as bit-only `?true`.
    """
    from .crc import swift_to_tl, tl_crc

    method_ea = {}
    for ea, d in dem.items():
        mm = _METHOD_RX.search(d or "")
        if not mm:
            continue
        name = f"{mm.group(1)}.{mm.group(2)}"
        method_ea.setdefault(name, ea)

    out, specs, skipped = {}, {}, 0
    for name, info in methods.items():
        ea = method_ea.get(name)
        if ea is None:
            skipped += 1
            continue
        magic_int = _method_magic_immediate(m, ea)
        if magic_int is None:
            skipped += 1
            continue
        ret_tl, _ = swift_to_tl(info["ret"])
        toks = _tokens_from_params(info["params"])
        chosen = _choose_optional_bits(m, ea, toks, parser=False)
        if chosen is None:
            skipped += 1
            continue
        words, confidence = chosen
        line = _canon(name, toks, words, ret_tl)
        magic = f"0x{magic_int:08x}"
        # Keep the binary magic as authoritative, but expose only CRC-consistent
        # specs to the renderer. Mismatches are useful diagnostics, not lines.
        if tl_crc(line) != magic_int:
            skipped += 1
            continue
        out[name] = magic
        specs[name] = _render_spec(name, toks, words, ret_tl, magic, line, confidence)
    return out, skipped, specs


def _tokens_from_params(params):
    """positional tokens preserving flags/flags2 position.

    Token shapes: ("flags",) / ("flags2",) / (name, tl_type, optional).
    """
    from .crc import split_args, swift_to_tl, camel_to_snake

    toks = []
    for p in split_args(params):
        if ":" not in p:
            continue
        nm, ty = p.split(":", 1)
        nm = nm.strip()
        tl, opt = swift_to_tl(ty)
        if nm in ("flags", "flags2") and tl == "int":
            toks.append((nm,))
        else:
            toks.append((camel_to_snake(nm), tl, opt))
    return toks


def _choose_optional_bits(m, ea, toks, parser):
    """Assign recovered flag bits to optional value fields.

    Non-Bool optionals are always serialized values. Bool optionals become
    `flags.N?Bool` when the binary has a guarded read/write for them; when a
    Bool shares a flag bit with an adjacent optional value (e.g. token +
    app_sandbox), reuse that neighboring bit.
    """
    all_opt = [i for i, t in enumerate(toks) if len(t) == 3 and t[2]]
    non_bool = [i for i in all_opt if toks[i][1] != "Bool"]
    if not all_opt:
        return {}, "strong"

    candidates = []
    if parser:
        candidates.extend([
            (parser_bits(m, ea), "strong"),
            (parser_bits_cfg(m, ea), "strong"),
            (parser_bits_raw(m, ea), "strong"),
            (parser_bits(m, ea, min_bits=1), "weak"),
            (parser_bits_raw(m, ea, min_bits=1), "weak"),
        ])
    else:
        candidates.extend([
            (serializer_bits_raw(m, ea), "strong"),
            (serializer_bits_raw(m, ea, min_bits=1), "strong"),
        ])

    seen = set()
    for bits, confidence in candidates:
        key = tuple(bits)
        if not bits or key in seen:
            continue
        seen.add(key)
        if len(bits) == len(all_opt):
            return dict(zip(all_opt, bits)), confidence
        if len(bits) == len(non_bool):
            words = dict(zip(non_bool, bits))
            for i in all_opt:
                if i in words or toks[i][1] != "Bool":
                    continue
                prev = next((j for j in range(i - 1, -1, -1) if j in words), None)
                nxt = next((j for j in range(i + 1, len(toks)) if j in words), None)
                if prev is None and nxt is None:
                    continue
                words[i] = words[prev if prev is not None else nxt]
            return words, confidence
    return None


@_memo_per_binary
def serializer_bits_raw(m, ea, min_bits=2):
    """First-seen tbz/tbnz bits for likely method `flags` registers."""
    end = m.func_end(ea)
    code = m.get_bytes(ea, min(end - ea, 30000))
    if not code:
        return []

    def canon(reg):
        nm = _CS.reg_name(reg) or ""
        return nm[1:] if nm[:1] in "wx" and nm[1:].isdigit() else nm

    order, regs, bits_per_reg, seen = [], [], {}, set()
    for x in _CS.disasm(code, ea):
        if x.mnemonic not in ("tbz", "tbnz"):
            continue
        ops = x.operands
        if not ops or ops[0].type != A64.ARM64_OP_REG:
            continue
        bit = next((o.imm for o in ops if o.type == A64.ARM64_OP_IMM), None)
        if bit is None or bit >= 32:
            continue
        reg = canon(ops[0].reg)
        if reg not in regs:
            regs.append(reg)
        bits_per_reg.setdefault(reg, set()).add(bit)
        key = (reg, bit)
        if key not in seen:
            seen.add(key)
            order.append(key)

    flag_regs = [r for r in regs if len(bits_per_reg.get(r, ())) >= min_bits]
    if not flag_regs:
        return []
    # Methods have one flags word in all known signatures here. Prefer the first
    # candidate register so nested object serialization later in the function is
    # ignored by the caller's expected-count check.
    reg = flag_regs[0]
    return [(0, b) for r, b in order if r == reg]


def _method_magic_immediate(m, ea):
    """Find the request ID immediate written near the start of a method body."""
    code = m.get_bytes(ea, min(m.func_end(ea) - ea, 512))
    if not code:
        return None

    val = None
    for x in _CS.disasm(code, ea):
        ops = x.operands
        if x.mnemonic in ("mov", "movz") and len(ops) == 2:
            if ops[0].type == A64.ARM64_OP_REG and ops[1].type == A64.ARM64_OP_IMM:
                if (_CS.reg_name(ops[0].reg) or "") == "w8":
                    val = ops[1].imm & 0xFFFF
        elif x.mnemonic == "movk" and val is not None and len(ops) >= 2:
            if ops[0].type == A64.ARM64_OP_REG and ops[1].type == A64.ARM64_OP_IMM:
                if (_CS.reg_name(ops[0].reg) or "") == "w8":
                    shift = getattr(ops[1], "shift", None)
                    amount = shift.value if shift is not None else 0
                    val |= (ops[1].imm & 0xFFFF) << amount
        elif x.mnemonic == "bl" and val is not None:
            return val & 0xFFFFFFFF
    return None


def _canon(name, toks, words, result):
    """Canonical TL line preserving field order incl. flags/flags2 position.
    true-bool optionals emit flags.0?true (dropped by tl_crc)."""
    parts = []
    for i, t in enumerate(toks):
        if len(t) == 1:                          # flags / flags2 marker, in place
            parts.append(f"{t[0]}:#")
        elif i in words:                         # value-optional
            w, b = words[i]
            parts.append(f"{t[0]}:{'flags2' if w == 1 else 'flags'}.{b}?{t[1]}")
        elif t[2]:                               # true-bool optional
            parts.append(f"{t[0]}:flags.0?true")
        else:
            parts.append(f"{t[0]}:{t[1]}")
    body = (" " + " ".join(parts)) if parts else ""
    return f"{name}{body} = {result}"


def _render_spec(name, toks, words, result, magic, line, confidence="strong"):
    fields = []
    for i, t in enumerate(toks):
        if len(t) == 1:
            fields.append({"kind": "flags", "word": t[0]})
            continue
        item = {"kind": "field", "name": t[0], "type": t[1], "optional": bool(t[2])}
        if i in words:
            w, b = words[i]
            item.update({"word": "flags2" if w == 1 else "flags", "bit": b})
        elif t[2] and t[1] == "Bool":
            item.update({"word": "flags", "bit": 0, "true": True})
        fields.append(item)
    return {
        "magic": magic,
        "result": result,
        "fields": fields,
        "line": line,
        "confidence": confidence,
    }
