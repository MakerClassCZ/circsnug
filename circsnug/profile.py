"""A board's profile: what of its firmware changes how much RAM Python code
takes there. Read from the ELF alone: the names (qstrs) and modules that are
built in, the frozen modules, the sizes of the structures an import allocates
and whether .mpy files stay in flash. libsnug and the Lab use it."""
import argparse
import hashlib
import json
import os
import re
import sys

FORMAT = 1
STRUCTS = ("mp_raw_code_t", "mp_obj_fun_bc_t", "mp_module_context_t", "mp_obj_module_t", "mp_obj_dict_t", "mp_obj_type_t",
           "mp_obj_property_t", "mp_obj_list_t", "mp_obj_tuple_t", "mp_obj_str_t", "mp_map_elem_t", "qstr_pool_t")


class Image:
    """The initialised bytes of an ELF, by address."""

    def __init__(self, path):
        from elftools.elf.elffile import ELFFile
        self.fh = open(path, "rb")
        self.elf = ELFFile(self.fh)
        self.parts = [(s["sh_addr"], s.data()) for s in self.elf.iter_sections()
                      if s["sh_flags"] & 2 and s["sh_type"] == "SHT_PROGBITS" and s["sh_size"]]
        self.syms = {}
        for s in self.elf.get_section_by_name(".symtab").iter_symbols():
            if s["st_shndx"] != "SHN_UNDEF" and s.name:
                name = re.sub(r"\.(lto_priv|constprop|isra|part|llvm)\..*$", "", s.name)
                self.syms.setdefault(name, (s["st_value"], s["st_size"]))

    def read(self, addr, n):
        for a, d in self.parts:
            if a <= addr and addr + n <= a + len(d):
                return d[addr - a:addr - a + n]
        raise KeyError(f"no data at {addr:#x}")

    def u32(self, addr):
        return int.from_bytes(self.read(addr, 4), "little")

    def cstr(self, addr):
        out = b""
        while True:
            c = self.read(addr + len(out), 1)
            if c == b"\0":
                return out.decode("utf-8", "replace")
            out += c


def structs(image, names):
    """{struct: (size, {member: (offset, size)})} from the debug info."""
    out, want = {}, set(names)
    if not image.elf.has_dwarf_info():
        return out
    for cu in image.elf.get_dwarf_info(relocate_dwarf_sections=False).iter_CUs():
        for die in cu.get_top_DIE().iter_children():
            if die.tag != "DW_TAG_typedef" or "DW_AT_name" not in die.attributes:
                continue
            name = die.attributes["DW_AT_name"].value.decode()
            if name not in want or name in out or "DW_AT_type" not in die.attributes:
                continue
            s = die.get_DIE_from_attribute("DW_AT_type")
            while s.tag == "DW_TAG_typedef":
                s = s.get_DIE_from_attribute("DW_AT_type")
            if s.tag != "DW_TAG_structure_type" or "DW_AT_byte_size" not in s.attributes:
                continue
            members = {}
            for m in s.iter_children():
                if m.tag == "DW_TAG_member" and "DW_AT_name" in m.attributes:
                    at = m.attributes.get("DW_AT_data_member_location")
                    members[m.attributes["DW_AT_name"].value.decode()] = at.value if at else None
            out[name] = (s.attributes["DW_AT_byte_size"].value, members)
        if len(out) == len(want):
            break
    return out


def pools(image, layout):
    """The const qstr pools, newest first: [(name, [strings])]."""
    out = []
    for name in ("mp_qstr_frozen_const_pool", "mp_qstr_const_pool", "mp_qstr_const_pool_static", "mp_qstr_special_const_pool"):
        if name not in image.syms:
            continue
        base = image.syms[name][0]
        n = image.u32(base + layout["len"])
        strings = []
        if layout.get("blob") is not None and image.u32(base + layout["blob"]):
            blob, offs = image.u32(base + layout["blob"]), image.u32(base + layout["offsets"])
            for k in range(n):
                strings.append(image.cstr(blob + int.from_bytes(image.read(offs + 2 * k, 2), "little")))
        else:
            for k in range(n):
                strings.append(image.cstr(image.u32(base + layout["qstrs"] + 4 * k)))
        out.append((name, strings))
    return out


def modules(image, names_by_qstr):
    """Built-in module names from mp_builtin_module_table (key, value pairs;
    the keys are qstr objects of object representation A or C)."""
    if "mp_builtin_module_table" not in image.syms:
        return []
    addr, size = image.syms["mp_builtin_module_table"]
    keys = [image.u32(addr + k) for k in range(0, size, 8)]
    best = []
    for shift in (3, 4):
        found = [names_by_qstr.get(k >> shift) for k in keys]
        if None not in found and "gc" in found and "sys" in found:
            best = found
    return sorted(best)


def frozen(image):
    if "mp_frozen_names" not in image.syms:
        return []
    addr, size = image.syms["mp_frozen_names"]
    text = image.read(addr, size).split(b"\0")
    return sorted(t.decode("utf-8", "replace") for t in text if t)


def make(elf, board=None, meta=None):
    image = Image(elf)
    st = structs(image, STRUCTS)
    if "qstr_pool_t" not in st:
        sys.exit(f"{elf}: no debug info for qstr_pool_t")
    layout = st["qstr_pool_t"][1]
    got = pools(image, layout)
    order, names = {}, []
    for _, strings in reversed(got):
        for s in strings:
            order[len(names)] = s
            names.append(s)
    fun = st.get("mp_obj_fun_bc_t", (0, {}))[1]
    version = None
    for _, d in image.parts:
        m = re.search(rb"Adafruit CircuitPython (\d[^ ;\0]*)", d)
        if m:
            version = m.group(1).decode()
            break
    qs = sorted(set(names))
    prof = {
        "format": FORMAT, "board": board, "version": version,
        "commit": (meta or {}).get("commit"), "language": (meta or {}).get("lang"), "variables": (meta or {}).get("vars") or [],
        "pointer_bytes": image.elf.elfclass // 8,
        "mpy_code": "flash" if "port_internal_flash_xip_address" in image.syms and "storage_map_file" in image.syms else "ram",
        "qstr_hashes": "hashes" in layout,
        "settrace": "rc" in fun,
        "structs": {k: v[0] for k, v in sorted(st.items())},
        "modules": modules(image, order), "frozen": frozen(image),
        "names_sha256": hashlib.sha256("\0".join(qs).encode()).hexdigest()[:16],
        "names": qs,
    }
    return prof


def command(argv, ensure_db):
    ap = argparse.ArgumentParser(prog="csnug profile", description="A board's profile for libsnug and the Lab (JSON)")
    ap.add_argument("spec", help="a build spec, or an ELF file with debug info")
    ap.add_argument("-o", "--output", help="write the profile here (default: print a summary)")
    ap.add_argument("--json", action="store_true", help="print the whole profile")
    a = ap.parse_args(argv)
    meta = None
    if a.spec.endswith(".elf"):
        elf, board = a.spec, None
    else:
        d = os.path.dirname(os.path.abspath(ensure_db(a.spec)))
        elf, mp = os.path.join(d, "fw.elf"), os.path.join(d, "meta.json")
        if not os.path.exists(elf):
            sys.exit(f"{elf}: not there; the profile is read from the ELF (csnug db {a.spec} --rebuild)")
        meta = json.load(open(mp)) if os.path.exists(mp) else None
        board = (meta or {}).get("board")
    p = make(elf, board, meta)
    if a.output:
        with open(a.output, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(p, fh, indent=1, ensure_ascii=False)
            fh.write("\n")
    if a.json:
        print(json.dumps(p, ensure_ascii=False))
        return
    print(f"{p['board'] or elf}  {p['version']}")
    print(f"  names built in     {len(p['names'])} ({p['names_sha256']})")
    print(f"  modules            {len(p['modules'])}" + ("" if p["modules"] else "  (table not understood)"))
    print(f"  frozen modules     {len(p['frozen'])}")
    print(f"  imported .mpy code in {p['mpy_code']}")
    print(f"  name hashes {'kept' if p['qstr_hashes'] else 'not kept'}, settrace {'on' if p['settrace'] else 'off'}, pointers {p['pointer_bytes']} B")
    print("  " + ", ".join(f"{k} {v}" for k, v in p["structs"].items()))
    if a.output:
        print(f"wrote {a.output}")
