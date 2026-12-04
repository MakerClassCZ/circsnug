"""Symbol values are per ELF: python3 -m pytest tests/test_graph_symvals.py"""
import shutil
import subprocess

import pytest
from elftools.elf.elffile import ELFFile

from circsnug import graph

CC = ["arm-none-eabi-gcc", "-mcpu=cortex-m0plus", "-mthumb", "-O1", "-nostdlib",
      "-ffunction-sections", "-Wl,--emit-relocs"]


def _elf(tmp_path, name, n):
    if not shutil.which(CC[0]):
        pytest.skip(CC[0] + " not installed")
    src = tmp_path / (name + ".c")
    src.write_text("".join(f"void f{i}(void) {{}}\n" for i in range(n)) + "void _start(void) {}\n")
    out = tmp_path / (name + ".elf")
    subprocess.run(CC + [str(src), "-o", str(out)], check=True)
    return str(out)


def _values(path):
    with open(path, "rb") as fh:
        f = ELFFile(fh)
        sec = f.get_section_by_name(".symtab")
        index = f.get_section_index(".symtab")
        want = [s["st_value"] for s in sec.iter_symbols()]
        got = graph._symbol_values(f, index)
        return want, list(got)


def test_second_elf_gets_its_own_symbols(tmp_path):
    small = _elf(tmp_path, "small", 2)
    big = _elf(tmp_path, "big", 40)
    for path in (small, big, small):
        want, got = _values(path)
        assert got == want
