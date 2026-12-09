"""Calls through a pointer in Thumb code, tail calls too: python3 -m pytest tests/test_thumb_calls.py"""
import json
import shutil
import struct
import subprocess

import pytest
from elftools.elf.elffile import ELFFile

from circsnug import graph

# A callback called last, as ports/stm/peripherals/timers.c's callback_router does: at -Os,
# as CircuitPython builds, GCC makes that call a tail call, bx rN, for a Cortex-M4. For a
# Cortex-M0+ it uses blx and pop {pc}; its pop {rN}; bx rN returns are in CASES below.
FIXTURE = r"""
volatile int sink;
__attribute__((noinline)) void nlr_jump(void *v) { sink = (int)(long)v; for (;;) {} }
void (*volatile callback[4])(void);
__attribute__((noinline)) void route(unsigned i) { if (callback[i]) { callback[i](); } }
__attribute__((noinline)) void call_then_store(unsigned i) { callback[i](); sink = 1; }
__attribute__((noinline)) void plain(void) { sink = 2; }
void _start(void) { route(1); call_then_store(2); plain(); nlr_jump(0); }
"""
CC = ["arm-none-eabi-gcc", "-mcpu=cortex-m4", "-mthumb", "-Os", "-nostdlib", "-ffunction-sections",
      "-fdata-sections", "-Wl,--emit-relocs"]


@pytest.fixture
def elf(tmp_path):
    if not shutil.which(CC[0]):
        pytest.skip(CC[0] + " not installed")
    src = tmp_path / "t.c"
    src.write_text(FIXTURE)
    out = tmp_path / "t.elf"
    subprocess.run(CC + [str(src), "-o", str(out)], check=True)
    return str(out)


@pytest.fixture
def db_path(elf, tmp_path):
    path = str(tmp_path / "t.db")
    graph.main(["build", elf, "--db", path])
    return path


def _halfwords(elf, name):
    with open(elf, "rb") as fh:
        f = ELFFile(fh)
        sym = next(s for s in f.get_section_by_name(".symtab").iter_symbols() if s.name == name)
        text = f.get_section(sym["st_shndx"])
        start = (sym["st_value"] & ~1) - text["sh_addr"]
        code = text.data()[start : start + sym["st_size"]]
    return struct.unpack(f"<{len(code) // 2}H", code[: len(code) // 2 * 2])


def test_the_fixture_makes_a_pointer_tail_call(elf):
    # bx rN, rN not lr: the case this file is about
    assert any(h & 0xFF87 == 0x4700 and (h >> 3) & 0xF != 14 for h in _halfwords(elf, "route"))


def test_pointer_calls_are_counted(db_path):
    rows = dict(graph.open_db(db_path).execute("SELECT s.name, c.icalls FROM code c JOIN symbols s ON s.id = c.id"))
    assert rows["route"] == 1
    assert rows["call_then_store"] == 1
    assert rows["plain"] == 0


def test_a_tail_call_through_a_pointer_is_unknown(db_path, capsys):
    graph.main(["raises", db_path, "--json"])
    status = {r["function"]: r["status"] for r in json.loads(capsys.readouterr().out)["functions"]}
    assert status["route"] == "unknown"
    assert status["call_then_store"] == "unknown"
    assert status["plain"] == "never"


# Instruction sequences as GCC 15.3 emitted them in CircuitPython builds (cortex-m4, cortex-m0plus).
CASES = {
    # callback_router: ldr r3, [pc, #12]; subs r0, #1; ldr.w r3, [r3, r0, lsl #2]; cbz r3; bx r3; bx lr
    "callback_router": ([0x4B03, 0x3801, 0xF853, 0x3020, 0xB103, 0x4718, 0x4770], 1),
    # mp_printf: ... bl mp_vprintf; add sp, #8; pop {r3}; add sp, #12; bx r3: a return
    "mp_printf": ([0xB503, 0xAA03, 0xCA02, 0x9201, 0xF7EB, 0xFD26, 0xB002, 0xBC08, 0xB003, 0x4718], 0),
    # __aeabi_uidivmod: ... pop {r1, r2, r3}; muls r2, r0; subs r1, r1, r2; bx r3: a return
    "__aeabi_uidivmod": ([0x2900, 0xD0F8, 0xB503, 0xF7FF, 0xFFC1, 0xBC0E, 0x4342, 0x1A89, 0x4718], 0),
    # nlr_push: ... mov r1, lr; str r1, [r0, #8]; ldr r1, [pc, #0]; bx r1: to nlr_push_tail
    "nlr_push": ([0x4671, 0x6081, 0x4900, 0x4708], 0),
    # and made up ones
    "bx_lr": ([0x4770], 0),
    "blx": ([0x4798, 0x4770], 1),
    # pop {r4}; bx r3: r3 is not what was popped
    "popped_another": ([0xBC10, 0x4718], 1),
    # ldr r1, [pc, #0]; mov r3, r1; bx r3: a copy of a fixed address
    "mov_copies": ([0x4900, 0x460B, 0x4718], 0),
    # ldr.w r3, [pc, #4]; bx r3
    "ldr_w_literal": ([0xF8DF, 0x3004, 0x4718], 0),
    # pop {r3, pc}; bx r3: what follows a return is reached by a branch
    "after_a_return": ([0xBD08, 0x4718], 1),
    # it eq; ldreq r3, [pc, #0]; bx r3: the load may not happen
    "conditional_literal": ([0xBF08, 0x4B00, 0x4718], 1),
    # it eq; moveq r0, #1; ldr r3, [pc, #0]; bx r3: the IT block has ended
    "after_an_it_block": ([0xBF08, 0x2001, 0x4B00, 0x4718], 0),
    # cbz r0, L; ldr r3, [pc, #0]; L: bx r3: the path through cbz did not load r3
    "branch_target": ([0xB100, 0x4B00, 0x4718], 1),
}


@pytest.mark.parametrize("name", sorted(CASES))
def test_thumb_sequences(name):
    words, want = CASES[name]
    code = struct.pack(f"<{len(words)}H", *words)
    assert graph._scan_thumb(code, 0x1000, [])[3] == want
