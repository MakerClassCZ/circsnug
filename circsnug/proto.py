"""Constant tables of function pointers ("protocols"), found through DWARF.

A table is a variable whose type is a struct with function pointer fields. Its address comes
from DW_AT_location, its fields and their offsets from the struct's DW_TAG_member DIEs, and the
function in each field is read from the linked image, so a static table is found as well as a
global one. A NULL field is None: the table does not implement it.
"""
import dataclasses
import json

from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

DW_OP_addr = 0x03
DW_OP_plus_uconst = 0x23
QUALIFIERS = ("DW_TAG_const_type", "DW_TAG_volatile_type", "DW_TAG_restrict_type", "DW_TAG_atomic_type")


@dataclasses.dataclass
class Table:
    var: str
    type: str  # the typedef name if there is one, else the struct tag
    addr: int
    slots: dict  # field -> function name, or None when the field is NULL
    targets: dict  # field -> function address, or None
    names: frozenset = frozenset()  # every name the type goes by (typedefs and tag)


def _origin(die):
    """The DIE that carries the declaration of die (definitions point at it)."""
    for a in ("DW_AT_specification", "DW_AT_abstract_origin"):
        if a in die.attributes:
            return die.get_DIE_from_attribute(a)
    return None


def _attr(die, name):
    seen = 0
    while die is not None and seen < 4:
        if name in die.attributes:
            return die, die.attributes[name]
        die, seen = _origin(die), seen + 1
    return None, None


def _type(die):
    holder, a = _attr(die, "DW_AT_type")
    return holder.get_DIE_from_attribute("DW_AT_type") if a is not None else None


def _name(die):
    a = die.attributes.get("DW_AT_name")
    return a.value.decode(errors="replace") if a is not None else None


def _strip(t, names=None):
    """Skip qualifiers and typedefs; collect the typedef names on the way."""
    while t is not None and (t.tag in QUALIFIERS or t.tag == "DW_TAG_typedef"):
        if t.tag == "DW_TAG_typedef" and names is not None and _name(t):
            names.append(_name(t))
        t = _type(t)
    return t


def _location(die, addr_size):
    _, a = _attr(die, "DW_AT_location")
    if a is None or not isinstance(a.value, list) or not a.value or a.value[0] != DW_OP_addr:
        return None
    return int.from_bytes(bytes(a.value[1:1 + addr_size]), "little")


def _member_offset(m):
    a = m.attributes.get("DW_AT_data_member_location")
    if a is None:
        return 0  # a union member
    if isinstance(a.value, int):
        return a.value
    v = a.value
    if v and v[0] == DW_OP_plus_uconst:
        n, shift = 0, 0
        for b in v[1:]:
            n |= (b & 0x7F) << shift
            shift += 7
            if not b & 0x80:
                break
        return n
    return None


def _is_function_pointer(t):
    t = _strip(t)
    if t is None or t.tag != "DW_TAG_pointer_type":
        return False
    return _strip(_type(t)) is not None and _strip(_type(t)).tag == "DW_TAG_subroutine_type"


def _fields(struct):
    """(name, offset) of each function pointer field of a struct DIE."""
    out = []
    for m in struct.iter_children():
        if m.tag != "DW_TAG_member" or not _is_function_pointer(_type(m)):
            continue
        off = _member_offset(m)
        if off is not None and _name(m):
            out.append((_name(m), off))
    return out


class _Image:
    def __init__(self, f):
        self.secs = [(s["sh_addr"], s["sh_size"], s) for s in f.iter_sections()
                     if s["sh_flags"] & 2 and s["sh_type"] != "SHT_NOBITS" and s["sh_size"]]
        self.data = {}

    def word(self, addr, size):
        for lo, n, s in self.secs:
            if lo <= addr and addr + size <= lo + n:
                if s.name not in self.data:
                    self.data[s.name] = s.data()
                d = self.data[s.name]
                return int.from_bytes(d[addr - lo:addr - lo + size], "little")
        return None


def _functions(f, thumb):
    by_addr = {}
    for sec in f.iter_sections():
        if not isinstance(sec, SymbolTableSection):
            continue
        for s in sec.iter_symbols():
            if s["st_info"]["type"] != "STT_FUNC" or not s.name:
                continue
            a = s["st_value"] & ~1 if thumb else s["st_value"]
            # Keep a global name over a local alias at the same address.
            if a not in by_addr or s["st_info"]["bind"] == "STB_GLOBAL":
                by_addr[a] = s.name
    return by_addr


def tables(elf_path, type_name=None):
    """Every constant table of function pointers in the ELF, or only those whose struct goes by
    type_name (a typedef or the struct tag)."""
    with open(elf_path, "rb") as fh:
        f = ELFFile(fh)
        thumb = f["e_machine"] == "EM_ARM"
        image = _Image(f)
        funcs = _functions(f, thumb)
        # --emit-relocs keeps .rel(a).debug_*; the linked values are already final.
        dw = f.get_dwarf_info(relocate_dwarf_sections=False)
        out = {}
        fields_cache = {}
        for cu in dw.iter_CUs():
            size = cu["address_size"]
            # File scope only: walking into every function body is most of the time.
            for die in cu.get_top_DIE().iter_children():
                if die.tag != "DW_TAG_variable" or "DW_AT_location" not in die.attributes:
                    continue
                names = []
                t = _strip(_type(die), names)
                if t is None or t.tag != "DW_TAG_structure_type":
                    continue
                if _name(t):
                    names.append(_name(t))
                if type_name is not None and type_name not in names:
                    continue
                addr = _location(die, size)
                if addr is None or addr in out:
                    continue
                key = (t.cu.cu_offset, t.offset)
                if key not in fields_cache:
                    fields_cache[key] = _fields(t)
                if not fields_cache[key]:
                    continue
                slots, targets = {}, {}
                for field, off in fields_cache[key]:
                    v = image.word(addr + off, size)
                    if v is None:
                        break  # not in the image (bss): no constant table
                    v = v & ~1 if thumb else v
                    targets[field] = v or None
                    slots[field] = funcs.get(v, hex(v)) if v else None
                else:
                    _, var = _attr(die, "DW_AT_name")
                    out[addr] = Table(var.value.decode(errors="replace") if var else hex(addr),
                                      names[0] if names else "?", addr, slots, targets,
                                      frozenset(names))
        return sorted(out.values(), key=lambda t: (t.type, t.var))


def slots(db):
    """Rows (type, names, tbl, addr, field, impl, impl_addr) of every table in the build of db,
    read from its ELF once and kept in the proto_slots table. Fields keep their struct order."""
    have = db.execute("SELECT 1 FROM sqlite_master WHERE name = 'proto_slots'").fetchone()
    if not have:
        row = db.execute("SELECT value FROM meta WHERE key = 'elf'").fetchone()
        if not row:
            raise ValueError("this database does not say which ELF it was built from")
        rows = []
        for t in tables(row[0]):
            names = json.dumps(sorted(t.names))
            for field, impl in t.slots.items():
                rows.append((t.type, names, t.var, t.addr, field, impl, t.targets[field]))
        db.execute("CREATE TABLE proto_slots(type TEXT, names TEXT, tbl TEXT, addr INTEGER, "
                   "field TEXT, impl TEXT, impl_addr INTEGER)")
        db.executemany("INSERT INTO proto_slots VALUES (?, ?, ?, ?, ?, ?, ?)", rows)
        db.commit()
    return db.execute("SELECT type, names, tbl, addr, field, impl, impl_addr FROM proto_slots "
                      "ORDER BY type, tbl, rowid").fetchall()


NOTES_SECTION = ".circuitpy.analysis"


def notes(elf_path):
    """(kind, what) of each note the source put in NOTES_SECTION, in link order. The section is
    not loaded, so notes cost no flash; kinds are 'noraise' (a function, or TYPE.FIELD for every
    function put in that field) and 'assume-noraise' (taken as never raising, not checked)."""
    with open(elf_path, "rb") as fh:
        sec = ELFFile(fh).get_section_by_name(NOTES_SECTION)
        data = sec.data() if sec is not None else b""
    out = []
    for text in data.split(b"\0"):
        kind, _, what = text.decode(errors="replace").strip().partition(" ")
        if what:
            out.append((kind, what.strip()))
    return out


class _Classifier:
    """The call graph of db, loaded once, with assumed functions taken as never raising."""

    def __init__(self, db, assume=()):
        from circsnug import behave

        self.behave = behave
        self.g = g = behave.Graph(db)
        self.assume = list(assume)
        self.status, self.path = g.classify(g.ids(behave.RAISE), stop=self.assume)
        self.by_addr = {}
        for i, r in g.sym.items():
            if r["kind"] == "func":
                self.by_addr.setdefault(r["addr"], i)

    def row(self, i, **row):
        row.update(status=self.behave.WORD[self.status(i)], where=self.g.where(i), via=self.path(i)[1:])
        return row


def _field_rows(db, spec, c):
    type_name, _, field = spec.rpartition(".")
    if not type_name:
        raise ValueError("give the field as TYPE.FIELD, for example lvgl_protocol_t.detach")
    mine = [r for r in slots(db) if type_name in json.loads(r[1])]
    if not mine:
        raise ValueError(f"no table of {type_name} in this build (not compiled in, or every use inlined)")
    fields = list(dict.fromkeys(r[4] for r in mine))
    if field not in fields:
        raise ValueError(f"{type_name} has no function pointer field {field!r}; fields: {', '.join(fields)}")
    out = []
    for _, _, tbl, _, f, impl, impl_addr in mine:
        if f != field:
            continue
        row = {"table": tbl, "impl": impl, "status": "not implemented", "where": None, "via": []}
        if impl_addr is not None:
            i = c.by_addr.get(impl_addr) or next(iter(c.g.ids([impl])), None)
            if i is None:
                row["status"] = "not in the graph"
            else:
                row = c.row(i, **row)
        out.append(row)
    return out


def check(db, spec, assume=()):
    """Whether each function put in field TYPE.FIELD may raise: one row per table, with
    status 'may raise', 'unknown', 'never' or 'not implemented' (NULL field), and the chain."""
    return _field_rows(db, spec, _Classifier(db, assume))


def check_notes(db, extra_assume=()):
    """Check every noraise note of the build: one row per function checked, with the note it
    comes from. A function note whose function is not in the build (inlined everywhere, or not
    compiled), or a field note whose type has no table, is 'not in this build'. A note that a
    header repeats in every file that includes it is checked once."""
    row = db.execute("SELECT value FROM meta WHERE key = 'elf'").fetchone()
    if not row:
        raise ValueError("this database does not say which ELF it was built from")
    found = list(dict.fromkeys(notes(row[0])))
    assume = [w for k, w in found if k == "assume-noraise"] + list(extra_assume)
    c = _Classifier(db, assume)
    out = []
    for kind, what in found:
        if kind != "noraise":
            continue
        if "." in what:
            try:
                out += [dict(r, note=what) for r in _field_rows(db, what, c)]
            except ValueError:
                out.append({"note": what, "table": None, "impl": None, "status": "not in this build",
                            "where": None, "via": []})
            continue
        ids = sorted(c.g.ids([what]))
        if not ids:
            out.append({"note": what, "table": None, "impl": what, "status": "not in this build",
                        "where": None, "via": []})
        for i in ids:
            out.append(c.row(i, note=what, table=None, impl=what))
    return out
