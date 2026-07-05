"""TL primitives: CRC32 rule, Swift→TL type mapping, bit brute-forcer.

Pure-Python; no IDA imports. Safe to use standalone.
"""

import re
import zlib
import itertools


PRIMITIVE_MAP = {
    "Swift.Int32": "int",
    "Swift.Int64": "long",
    "Swift.Double": "double",
    "Swift.String": "string",
    "Swift.Bool": "Bool",
    "TelegramApi.Buffer": "bytes",
    "Swift.Int": "int",
}


_CRC_TRUE_RX = re.compile(r"\s+\w+:flags\d*\.\d+\?true")
_CRC_GENERICS_RX = re.compile(r"\{[^}]+\}")


def camel_to_snake(name):
    if name in {"A", "M1"}:
        return name
    # acronym-aware: split ABCd -> ABC_d first, then aB -> a_B (so gAHash -> g_a_hash)
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", name)
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s)
    return s.lower()


def split_args(s):
    """Split a comma-separated arg list while respecting <[(>) depth."""
    out = []
    depth = 0
    cur = ""
    for ch in s:
        if ch in "[<(":
            depth += 1
        elif ch in "])>":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def swift_to_tl(swift_type):
    """Map a Swift type string to (tl_type, is_optional)."""
    t = swift_type.strip()
    optional = t.endswith("?")
    if optional:
        t = t[:-1].strip()
    if t.startswith("[") and t.endswith("]"):
        inner, _ = swift_to_tl(t[1:-1])
        return f"Vector<{inner}>", optional
    if t in PRIMITIVE_MAP:
        return PRIMITIVE_MAP[t], optional
    if t.startswith("TelegramApi.Api."):
        return t[len("TelegramApi.Api.") :], optional
    return t.split(".")[-1], optional


def tl_crc(line):
    """TL CRC32 rule used by Telegram's TL compiler:

       - drop every  field:flags.N?true  conditional-bool field
       - bytes -> string
       - Vector<X> -> Vector X
       - drop {generics}
    """
    s = _CRC_TRUE_RX.sub("", line)
    s = s.replace(":bytes", ":string").replace("?bytes", "?string")
    s = s.replace("Vector<", "Vector ").replace(">", "")
    s = _CRC_GENERICS_RX.sub("", s)
    return zlib.crc32(s.encode()) & 0xFFFFFFFF


def is_polluted_magic(hex_str):
    """Filter address-like values masquerading as ctor magics."""
    if not hex_str:
        return True
    n = int(hex_str, 16)
    return 0x00800000 <= n <= 0x00C00000


def build_seq_from_signature(params_str):
    """Parse a Swift `init` param string into ordered TL field tuples.

    Returns (seq, has_flags_field) where seq=[(snake_name, tl_type, optional)]
    and has_flags_field is True if there was an explicit `flags: Int32` arg.
    """
    has_flags_field = False
    seq = []
    for p in split_args(params_str):
        if ":" not in p:
            continue
        nm, ty = p.split(":", 1)
        nm = nm.strip()
        tl_type, opt = swift_to_tl(ty)
        if nm == "flags" and tl_type == "int":
            has_flags_field = True
            continue
        seq.append((camel_to_snake(nm), tl_type, opt))
    return seq, has_flags_field


def line_with_bits(name, seq, has_flags_field, bits, ret_type):
    """Render a TL line with given bit positions for value-optional fields."""
    parts = ["flags:#"] if has_flags_field else []
    bi = 0
    for fname, tl_type, opt in seq:
        if opt:
            if tl_type == "Bool":
                parts.append(f"{fname}:flags.{bits[bi]}?true")
            else:
                parts.append(f"{fname}:flags.{bits[bi]}?{tl_type}")
            bi += 1
        else:
            parts.append(f"{fname}:{tl_type}")
    body = (" " + " ".join(parts)) if parts else ""
    return f"{name}{body} = {ret_type}"


def render_with_brute_force(name, seq, has_flags_field, ret_type, target_magic,
                            max_brute_optionals=5):
    """Render a TL line, brute-forcing flag bits if a target magic is known.

    max_brute_optionals: search cap (combinations grow fast). C(32,5)=201K is
    fast; above this we fall back to sequential bits and mark unresolved.

    Returns (line, magic_hex_str, ok).
    """
    nopt = sum(1 for _, _, o in seq if o)
    seq_bits = tuple(range(nopt))
    seq_line = line_with_bits(name, seq, has_flags_field, seq_bits, ret_type)

    if target_magic is None:
        return seq_line, f"0x{tl_crc(seq_line):08x}", True

    target = int(target_magic, 16)
    if tl_crc(seq_line) == target:
        return seq_line, target_magic, True

    if nopt > 0 and has_flags_field and nopt <= max_brute_optionals:
        for bits in itertools.combinations(range(0, 32), nopt):
            cand = line_with_bits(name, seq, has_flags_field, bits, ret_type)
            if tl_crc(cand) == target:
                return cand, target_magic, True

    return seq_line, target_magic, False
