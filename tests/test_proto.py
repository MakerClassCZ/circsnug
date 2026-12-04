"""Protocol tables found through DWARF: python3 -m pytest tests/test_proto.py"""
import os
import shutil
import subprocess

import pytest

from circsnug import proto

FIXTURE = r"""
typedef struct _proto_t {
    unsigned short name;
    int (*self)(int);
    void (*attach)(int, void *);
    void (*detach)(int);
    int count;
} proto_t;

typedef struct { void (*cb)(void); } other_t;

volatile int sink;
__attribute__((noinline)) void nlr_jump(void *v) { sink = (int)(long)v; for (;;) {} }
__attribute__((noinline)) static void may_fail(int x) { if (x) nlr_jump(0); }
__attribute__((noinline)) static int a_self(int x) { return x + 1; }
__attribute__((noinline)) static void a_attach(int x, void *p) { (void)p; may_fail(x); }
__attribute__((noinline)) void a_detach(int x) { (void)x; }
__attribute__((noinline)) static void b_detach(int x) { (void)x; }
__attribute__((noinline)) static void o_cb(void) {}

const proto_t a_proto = {.name = 1, .self = a_self, .attach = a_attach, .detach = a_detach, .count = 3};
__attribute__((used)) static const proto_t b_proto = {.name = 2, .detach = b_detach};
__attribute__((used)) static const other_t other = {o_cb};

// Frees through a pointer, as LVGL does: the tool can't follow the call.
void (*volatile hook)(void);
__attribute__((noinline)) static void free_it(void) { hook(); }
__attribute__((noinline)) void c_detach(int x) { (void)x; free_it(); }

// Reached from _start, as a firmware reaches its tables, so --gc-sections keeps them.
const void *volatile keep[] = {&a_proto, &b_proto, &other, c_detach};
int main(void) { return a_proto.count + (keep[0] != 0); }
void _start(void) { main(); }
"""

# As CircuitPython builds: a section per function, so every call keeps its relocation.
COMMON = ["-g", "-O1", "-nostdlib", "-ffunction-sections", "-fdata-sections", "-Wl,--emit-relocs"]
COMPILERS = {
    "host": ["gcc", "-no-pie"] + COMMON,
    "thumb": ["arm-none-eabi-gcc", "-mcpu=cortex-m0plus", "-mthumb"] + COMMON,
}


@pytest.fixture(params=sorted(COMPILERS))
def elf(request, tmp_path):
    cmd = COMPILERS[request.param]
    if not shutil.which(cmd[0]):
        pytest.skip(cmd[0] + " not installed")
    src = tmp_path / "p.c"
    src.write_text(FIXTURE)
    out = tmp_path / "p.elf"
    subprocess.run(cmd + [str(src), "-o", str(out)], check=True)
    return str(out)


def by_var(tables):
    return {t.var: t for t in tables}


def test_finds_tables_of_the_type_static_ones_too(elf):
    tables = by_var(proto.tables(elf, "proto_t"))
    assert set(tables) == {"a_proto", "b_proto"}
    assert tables["a_proto"].type == "proto_t"


def test_struct_tag_matches_too(elf):
    assert set(by_var(proto.tables(elf, "_proto_t"))) == {"a_proto", "b_proto"}


def test_slots_name_the_function_in_each_field(elf):
    a = by_var(proto.tables(elf, "proto_t"))["a_proto"].slots
    assert a == {"self": "a_self", "attach": "a_attach", "detach": "a_detach"}


def test_null_field_is_none(elf):
    b = by_var(proto.tables(elf, "proto_t"))["b_proto"].slots
    assert b == {"self": None, "attach": None, "detach": "b_detach"}


def test_only_function_pointer_fields(elf):
    for t in proto.tables(elf, "proto_t"):
        assert "count" not in t.slots and "name" not in t.slots


def test_no_type_lists_every_table(elf):
    names = {t.var for t in proto.tables(elf)}
    assert {"a_proto", "b_proto", "other"} <= names


@pytest.fixture
def db(request, elf, tmp_path):
    from circsnug import graph
    if request.node.callspec.params["elf"] == "host":
        pytest.skip("graph build reads firmware (ARM, RISC-V, Xtensa), not x86")
    path = str(tmp_path / "p.db")
    graph.main(["build", elf, "--db", path])
    return graph.open_db(path)


# What CircuitPython would put in a header: a note in a section that is not loaded.
NOTES = r"""
#define CIRCUITPY_ANALYSIS_NOTE(text) \
    __asm__ (".pushsection .circuitpy.analysis,\"\"\n.asciz \"" text "\"\n.popsection")
#define CIRCUITPY_NORAISE(what) CIRCUITPY_ANALYSIS_NOTE("noraise " #what)
#define CIRCUITPY_ASSUME_NORAISE(fn) CIRCUITPY_ANALYSIS_NOTE("assume-noraise " #fn)
CIRCUITPY_NORAISE(proto_t.detach);
CIRCUITPY_NORAISE(proto_t.attach);
CIRCUITPY_NORAISE(a_detach);
CIRCUITPY_NORAISE(c_detach);
#ifdef ASSUME
CIRCUITPY_ASSUME_NORAISE(may_fail);
CIRCUITPY_ASSUME_NORAISE(free_it);
#endif
"""


@pytest.fixture(params=["plain", "assume"])
def noted(request, tmp_path):
    cmd = COMPILERS["thumb"] + ["-Wl,--gc-sections"]
    if not shutil.which(cmd[0]):
        pytest.skip(cmd[0] + " not installed")
    src = tmp_path / "n.c"
    src.write_text(FIXTURE + NOTES)
    out = tmp_path / "n.elf"
    extra = ["-DASSUME"] if request.param == "assume" else []
    subprocess.run(cmd + extra + [str(src), "-o", str(out)], check=True)
    from circsnug import graph
    path = str(tmp_path / "n.db")
    graph.main(["build", str(out), "--db", path])
    return request.param, str(out), graph.open_db(path)


def test_notes_are_read_from_the_elf(noted):
    variant, elf, _ = noted
    want = [("noraise", "proto_t.detach"), ("noraise", "proto_t.attach"), ("noraise", "a_detach"),
            ("noraise", "c_detach")]
    if variant == "assume":
        want += [("assume-noraise", "may_fail"), ("assume-noraise", "free_it")]
    assert proto.notes(elf) == want


def test_notes_are_not_loaded(noted):
    from elftools.elf.elffile import ELFFile
    _, elf, _ = noted
    with open(elf, "rb") as fh:
        sec = ELFFile(fh).get_section_by_name(".circuitpy.analysis")
        assert sec is not None and not sec["sh_flags"] & 2  # SHF_ALLOC


def test_check_notes(noted):
    variant, _, db = noted
    rows = {(r["note"], r["impl"]): r["status"] for r in proto.check_notes(db)}
    attach = "never" if variant == "assume" else "may raise"
    assert rows[("proto_t.attach", "a_attach")] == attach
    assert rows[("proto_t.attach", None)] == "not implemented"
    assert rows[("proto_t.detach", "a_detach")] == "never"
    assert rows[("a_detach", "a_detach")] == "never"
    # An assumed function that calls through a pointer no longer makes its callers unknown.
    assert rows[("c_detach", "c_detach")] == ("never" if variant == "assume" else "unknown")


def by_impl(rows):
    return {(r["table"], r["impl"]): r for r in rows}


def test_check_field_classifies_each_implementation(db):
    rows = by_impl(proto.check(db, "proto_t.attach"))
    assert rows[("a_proto", "a_attach")]["status"] == "may raise"
    assert rows[("a_proto", "a_attach")]["via"][-1] == "nlr_jump"
    assert rows[("b_proto", None)]["status"] == "not implemented"


def test_check_field_never(db):
    rows = by_impl(proto.check(db, "proto_t.detach"))
    assert {k: r["status"] for k, r in rows.items()} == {
        ("a_proto", "a_detach"): "never", ("b_proto", "b_detach"): "never"}


def test_slots_are_cached_in_the_database(db):
    proto.check(db, "proto_t.detach")
    n = db.execute("SELECT COUNT(*) FROM proto_slots").fetchone()[0]
    assert n >= 6


def test_unknown_field_or_type(db):
    with pytest.raises(ValueError, match="fields: self, attach, detach"):
        proto.check(db, "proto_t.nope")
    with pytest.raises(ValueError, match="no table"):
        proto.check(db, "nope_t.attach")
