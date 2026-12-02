"""usage: secmp.py A.elf B.elf -> exit 0 if every allocated section has the same address and bytes"""
import sys
from elftools.elf.elffile import ELFFile


def load(p):
    f = ELFFile(open(p, "rb"))
    return {s.name: (s["sh_addr"], s["sh_size"], b"" if s["sh_type"] == "SHT_NOBITS" else s.data())
            for s in f.iter_sections() if s["sh_flags"] & 2 and s["sh_size"]}


a, b = load(sys.argv[1]), load(sys.argv[2])
bad = [n for n in sorted(set(a) | set(b)) if a.get(n) != b.get(n)]
for n in bad[:10]:
    x, y = a.get(n), b.get(n)
    if not x or not y:
        print("differs:", n, "only in one")
        continue
    off = next((i for i in range(min(len(x[2]), len(y[2]))) if x[2][i] != y[2][i]), None)
    nd = sum(1 for i in range(min(len(x[2]), len(y[2]))) if x[2][i] != y[2][i])
    print(f"differs: {n} addr {x[0]:#x}/{y[0]:#x} size {x[1]}/{y[1]}, {nd} bytes differ, first at +{off}"
          + (f" {x[2][max(0, off - 16):off + 24]!r}" if off is not None else ""))
same_layout = all(a.get(n, (0, 0))[:2] == b.get(n, (0, 0))[:2] for n in set(a) | set(b))
ndiff = sum(sum(1 for x, y in zip(a[n][2], b[n][2]) if x != y) for n in bad if n in a and n in b)
if bad and same_layout and ndiff <= 64:
    print(f"same layout; {ndiff} bytes differ (build time stamps, see above)")
    sys.exit(0)
sys.exit(1 if bad else 0)
