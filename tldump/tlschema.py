"""Embedded TL schema table (Telegram iOS 13.x+).

Newer TelegramCoreFramework builds no longer export TelegramApi Swift symbols
(no `parse_*`, no `Cons_*.init`, no `currentLayer`), so the symbol-driven
pipeline finds nothing. Instead, TelegramApi ships its whole schema as a
zlib-compressed binary table ("TLS1") that the runtime decodes at start-up
(error string: "TelegramApi: the compressed schema table does not decode").

This module finds that blob and decodes it. Every constructor/function record
carries its real magic, so each rendered line is checked against TL CRC32.

TLS1 layout (all little-endian u32 unless noted), version 3:

  header (0x48 bytes)
    0  magic 'TLS1'        1  version          2,3 schema hashes
    4  total size          5  n_types          6  n_ctors
    7  n_funcs             8  n_params         9  n_ctor_index
    10 strings_off         11 strings_size     12 types_off
    13 ctor_index_off      14 ctors_off        15 params_off
    16 funcs_off
  types[n_types]        12 B: name, first (into ctor_index), count
  ctor_index[n]          4 B: ctor number, grouped by type
  ctors[n_ctors]        28 B: name, magic, type(u16)|nflagw(u16),
                              param_first, param_count, obj_size, aux
                              (sorted by magic)
  params[n_params]      20 B: name, kind(u8), elem_kind(u8), optional(u8),
                              boxed(u8), _(u8), flag_field(u8: index of the
                              controlling `#` param, 255=none),
                              bit(u8), slot(u8), type_ref, field_offset
  funcs[n_funcs]        28 B: name, magic, param_first, param_count,
                              result_param, obj_size, aux
  strings                    NUL-terminated, offsets relative to strings_off

Param kinds: 0 int, 1 long, 2 int256, 3 double, 4 string, 5 bytes, 6 object
(type_ref = type index), 7 vector (elem_kind; type_ref for object elements).
Bit-only `flags.N?true` fields are NOT stored (they are just bits of the flags
word at runtime and do not take part in the CRC) — their names come from the
baseline schema.
"""
import itertools
import re
import struct
import zlib

from .crc import tl_crc

TLS1_MAGIC = b"TLS1"
# zlib CMF/FLG pairs for 32K window: no/fast/default/best compression
_ZLIB_HDR = re.compile(rb"\x78[\x01\x5e\x9c\xda]")

K_INT, K_LONG, K_INT256, K_DOUBLE, K_STRING, K_BYTES, K_OBJECT, K_VECTOR = range(8)
_PRIM = {K_INT: "int", K_LONG: "long", K_INT256: "int256", K_DOUBLE: "double",
         K_STRING: "string", K_BYTES: "bytes"}


def find_schema_blob(m):
    """Return the decompressed TLS1 bytes, or None.

    Scans read-only sections for a zlib stream whose output starts with
    'TLS1'. Only a 64-byte probe is inflated per candidate, so this is cheap.
    """
    for sect in ("__const", "__cstring", "__text"):
        rng = m.section(sect)
        if not rng:
            continue
        start, end = rng
        data = m.get_bytes(start, end - start)
        if not data:
            continue
        for mm in _ZLIB_HDR.finditer(data):
            pos = mm.start()
            d = zlib.decompressobj()
            try:
                # a dynamic-Huffman block header can be a few hundred bytes
                probe = d.decompress(data[pos:pos + 2048], 8)
            except zlib.error:
                continue
            if probe.startswith(TLS1_MAGIC):
                print(f"[tldump] TLS1 schema table: zlib stream at "
                      f"0x{start + pos:x} ({sect})", flush=True)
                return zlib.decompressobj().decompress(data[pos:])
    return None


class SchemaTable:
    def __init__(self, blob):
        if not blob.startswith(TLS1_MAGIC):
            raise ValueError("not a TLS1 schema table")
        h = struct.unpack_from("<17I", blob, 0)
        self.version = h[1]
        if self.version != 3:
            print(f"[tldump] WARNING: TLS1 version {self.version} (decoder written "
                  "for v3); results are CRC-checked anyway", flush=True)
        (n_types, n_ctors, n_funcs, n_params, n_index,
         s_off, s_size, t_off, i_off, c_off, p_off, f_off) = h[5:17]
        self.hashes = (h[2], h[3])
        self._blob = blob
        self._s_off, self._s_end = s_off, s_off + s_size
        self.types = [struct.unpack_from("<3I", blob, t_off + 12 * i) for i in range(n_types)]
        self.index = struct.unpack_from(f"<{n_index}I", blob, i_off)
        self.ctors = [struct.unpack_from("<7I", blob, c_off + 28 * i) for i in range(n_ctors)]
        self.params = [struct.unpack_from("<I8BII", blob, p_off + 20 * i)
                       for i in range(n_params)]
        self.funcs = [struct.unpack_from("<7I", blob, f_off + 28 * i) for i in range(n_funcs)]
        self._str_cache = {}

    def s(self, off):
        r = self._str_cache.get(off)
        if r is None:
            a = self._s_off + off
            r = self._blob[a:self._blob.index(b"\0", a, self._s_end)].decode("utf-8", "replace")
            self._str_cache[off] = r
        return r

    def type_name(self, idx):
        return self.s(self.types[idx][0]) if 0 <= idx < len(self.types) else f"Type{idx}"

    # --- rendering ------------------------------------------------------
    def _elem(self, kind, ref):
        if kind in _PRIM:
            return _PRIM[kind]
        if kind == K_OBJECT:
            return self.type_name(ref)
        return f"?kind{kind}"

    def param_type(self, p):
        kind, elem, _opt, _boxed = p[1], p[2], p[3], p[4]
        ref = p[9]
        if kind == K_VECTOR:
            return f"Vector<{self._elem(elem, ref)}>"
        return self._elem(kind, ref)

    def _fields(self, first, count):
        """[(name_snake, tl_type, flag_word|None, bit|None)] in TL order."""
        out = []
        for i in range(first, first + count):
            p = self.params[i]
            name = self.s(p[0])
            word = p[6]
            out.append((name, self.param_type(p),
                        None if word == 255 or not p[3] else word,
                        p[7] if word != 255 and p[3] else None))
        return out

    def records(self):
        """Yield dicts for every ctor and function (raw, camelCase names)."""
        for c in self.ctors:
            yield {
                "kind": "ctor", "name": self.s(c[0]), "magic": c[1],
                "type": self.type_name(c[2] & 0xFFFF),
                "fields": self._fields(c[3], c[4]),
            }
        for f in self.funcs:
            ret = self.params[f[4]]
            yield {
                "kind": "func", "name": self.s(f[0]), "magic": f[1],
                "type": self.param_type(ret),
                "fields": self._fields(f[2], f[3]),
            }


def snake(name):
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", name)
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s)
    return s.lower()


def _name_variants(raw):
    """TL spellings of a Swift field name, most likely first.

    Swift escapes keywords with backticks (`protocol`); a few TL names keep
    capitals (srp_B, A, M1) that plain snake_case would lower.
    """
    raw = raw.strip("`")
    out = [snake(raw)]
    if re.fullmatch(r"[A-Z][A-Z0-9]*", raw):
        out.insert(0, raw)
    elif re.search(r"[A-Z]", raw):
        keep = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", raw)
        keep = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", keep)
        keep = "_".join(t if len(t) == 1 else t.lower() for t in keep.split("_"))
        out.append(keep)
    return list(dict.fromkeys(out))


_FLAGS_NAME = re.compile(r"^flags\d*$")
_MAX_COMBOS = 512


def _line(name, magic, tokens, result):
    return f"{name}#{magic:08x}{''.join(' ' + t for t in tokens)} = {result};"


def crc_ok(line, magic):
    core = re.sub(r"#[0-9a-f]+", "", line, count=1).rstrip(";")
    return tl_crc(core) == magic


def solve(name_cands, fields, result, magic):
    """Find the TL spelling of a record whose CRC equals `magic`.

    fields: [(raw_name, tl_type, flag_word|None, bit|None)].
    Returns (line, spec) or (None, spec_of_first_guess). The spec is a list of
    {name, type, word?, bit?, hash?} usable to re-render with ?true fields.
    """
    # A conditional field stores the *param index* of its controlling '#'.
    # Referenced ones are always '#'; an unreferenced `flags` int may be either
    # '#' (only bit-only ?true fields) or a plain int (receivedNotifyMessage).
    used = {f[2] for f in fields if f[2] is not None}
    if any(w >= len(fields) or fields[w][1] != "int" for w in used):
        return None, None
    hash_names = {i: fields[i][0].strip("`") for i in used}
    dims = []   # per field: list of (token, spec)
    for i, (raw, ty, word, bit) in enumerate(fields):
        names = _name_variants(raw)
        if i in used:
            dims.append([(f"{hash_names[i]}:#",
                          {"name": hash_names[i], "type": "#", "hash": True})])
        elif ty == "int" and word is None and _FLAGS_NAME.match(raw.strip("`")):
            nm = raw.strip("`")
            dims.append([(f"{nm}:#", {"name": nm, "type": "#", "hash": True}),
                         (f"{nm}:int", {"name": nm, "type": "int"})])
        elif word is not None:
            wn = hash_names[word]
            dims.append([(f"{n}:{wn}.{bit}?{ty}",
                          {"name": n, "type": ty, "word": wn, "bit": bit}) for n in names])
        else:
            dims.append([(f"{n}:{ty}", {"name": n, "type": ty}) for n in names])
    first_spec = [d[0][1] for d in dims]
    for full in name_cands:
        for n, combo in enumerate(itertools.product(*dims)):
            if n >= _MAX_COMBOS:
                break
            line = _line(full, magic, [t for t, _ in combo], result)
            if crc_ok(line, magic):
                return line, (full, [sp for _, sp in combo])
    return None, (name_cands[0], first_spec)


def render_spec(name, magic, spec, result, true_flags=()):
    """Render a solved spec, optionally adding bit-only `?true` fields.

    true_flags: [(name, word_name, bit, anchor)] where `anchor` is the name of
    the field the flag followed in the baseline (None = right after its `#`).
    Flags whose word is not a `#` of this spec are dropped.
    """
    parts = []
    for f in spec:
        if f.get("hash"):
            parts.append([f"{f['name']}:#", f["name"]])
        elif "word" in f:
            parts.append([f"{f['name']}:{f['word']}.{f['bit']}?{f['type']}", f["name"]])
        else:
            parts.append([f"{f['name']}:{f['type']}", f["name"]])
    words = {f["name"] for f in spec if f.get("hash")}
    have = {f["name"] for f in spec}
    for tname, wname, bit, anchor in true_flags:
        if wname not in words or tname in have:
            continue
        ref = anchor if anchor in have or anchor in {t for t, _w, _b, _a in true_flags} else wname
        idx = next((i for i, (_t, n) in enumerate(parts) if n == ref), None)
        if idx is None:
            idx = next(i for i, (_t, n) in enumerate(parts) if n == wname)
        parts.insert(idx + 1, [f"{tname}:{wname}.{bit}?true", tname])
        have.add(tname)
    return _line(name, magic, [t for t, _ in parts], result)


_TRUE_TOKEN = re.compile(r"^(\w+):(\w+)\.(\d+)\?true$")


def baseline_true_flags(line):
    """[(name, word, bit, anchor)] of the `?true` fields of a baseline line."""
    body = line.split("//", 1)[0].split("=", 1)[0].split()[1:]
    out, anchor = [], None
    for tok in body:
        mm = _TRUE_TOKEN.match(tok)
        name = tok.split(":", 1)[0]
        if mm:
            out.append((mm.group(1), mm.group(2), int(mm.group(3)), anchor))
        if ":" in tok:
            anchor = name
    return out


def _ns_candidates(rec):
    """Candidate full names: ctor names lose their namespace in the table."""
    name = rec["name"]
    if rec["kind"] == "func" or "." in name:
        return [name]
    ty = rec["type"].replace("Vector<", "").rstrip(">")
    cands = [name]
    if "." in ty:
        cands.insert(0, ty.split(".")[0] + "." + name)
    return cands


def decode(blob):
    """Decode the TLS1 table into CRC-verified TL definitions.

    Returns (table, defs, failures). Each def/failure is a dict
      {kind, name, magic, type, spec, line}
    `line` excludes bit-only ?true fields (they are not in the table).
    """
    st = SchemaTable(blob)
    defs, failures = [], []
    for rec in st.records():
        line, solved = solve(_ns_candidates(rec), rec["fields"], rec["type"], rec["magic"])
        if solved is None:
            rec.update(spec=None, line=None)
            failures.append(rec)
            continue
        rec["name"], rec["spec"] = solved
        if line is None:
            rec["line"] = render_spec(rec["name"], rec["magic"], rec["spec"], rec["type"])
            failures.append(rec)
        else:
            rec["line"] = line
            defs.append(rec)
    return st, defs, failures
