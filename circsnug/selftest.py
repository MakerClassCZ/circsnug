"""Regression checks: build a database from each fixture ELF and compare
with tests/expected.json. Fixtures live in cache/fixtures (too big for git):
NAME.elf and, when there is one, NAME.elf.map.

  csnug test            all fixtures
  csnug test --quick    ARM only (the ESP ones take minutes)
  csnug test --update   write the current values as the new expectations
"""
import json
import os
import sqlite3
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.expanduser(os.environ.get("CSNUG_FIXTURES", "~/.cache/circsnug/fixtures"))
EXPECTED = os.path.join(os.path.dirname(HERE), "tests", "expected.json")


def measure(elf):
    from circsnug import graph as sizegraph
    from elftools.elf.elffile import ELFFile

    db_path = os.path.join(tempfile.mkdtemp(), "t.db")
    rc = sizegraph.main(["build", elf, "--db", db_path])
    db = sqlite3.connect(db_path)
    one = lambda q, *a: db.execute(q, a).fetchone()[0]
    flash = int(one("SELECT value FROM meta WHERE key = 'flash_total'"))
    f = ELFFile(open(elf, "rb"))
    relocs, _ = sizegraph.read_relocations(f, sizegraph.image(f))
    funcs = {r[0] for r in db.execute("SELECT addr FROM symbols WHERE kind = 'func'")}
    calls = [t for _, t, k, _ in relocs if k == "call"]
    on_start = sum(1 for t in calls if t in funcs) / max(1, len(calls))
    from circsnug import behave

    g = behave.Graph(sizegraph.open_db(db_path))
    status, _ = g.classify(g.ids(behave.RAISE))
    raising = sum(1 for i in g.funcs() if status(i) == "yes")
    with_file = one("SELECT COALESCE(SUM(excl), 0) FROM symbols WHERE file IS NOT NULL AND section IN (SELECT name FROM sections WHERE flash = 1)")
    return {
        "conserved": rc == 0,
        "flash": flash,
        "symbols": one("SELECT COUNT(*) FROM symbols"),
        "edges": one("SELECT COUNT(*) FROM edges"),
        "roots_in_flash": one("SELECT COUNT(*) FROM dom d JOIN symbols s ON s.id = d.id WHERE d.root = 1 AND s.section IN (SELECT name FROM sections WHERE flash = 1)"),
        "calls_on_function_start": round(on_start, 3),
        "attributed": round(with_file / flash, 3),
        "loops": one("SELECT COALESCE(SUM(loops), 0) FROM code"),
        "sites": one("SELECT COUNT(*) FROM sites"),
        "jump_tables": one("SELECT COUNT(*) FROM symbols WHERE norm LIKE '[jump table in %'"),
        "abs_nodes": one("SELECT COUNT(*) FROM symbols WHERE kind = 'abs'"),
        "may_raise": raising,
    }


# How far a value may move before it counts as a regression (relative).
TOLERANCE = {"edges": 0.02, "roots_in_flash": 0.10, "loops": 0.05, "sites": 0.02, "symbols": 0.02, "jump_tables": 0.10, "abs_nodes": 0.10, "may_raise": 0.05}
FLOOR = {"calls_on_function_start": 0.01, "attributed": 0.01}  # may not drop by more than this


def run(argv=None):
    argv = sys.argv[2:] if argv is None else argv
    if not os.path.isdir(FIX):
        print(f"no fixtures in {FIX}")
        return 1
    names = sorted(n[:-4] for n in os.listdir(FIX) if n.endswith(".elf"))
    if "--quick" in argv:
        names = [n for n in names if not n.startswith("esp")]
    expected = json.load(open(EXPECTED)) if os.path.exists(EXPECTED) else {}
    got, failures = {}, []
    for n in names:
        print(f"== {n}", flush=True)
        got[n] = m = measure(os.path.join(FIX, n + ".elf"))
        e = expected.get(n)
        if not e:
            print("   (no expectations yet)")
            continue
        for k, v in m.items():
            want = e.get(k)
            bad = False
            if k in ("conserved", "flash"):
                bad = v != want
            elif k in FLOOR:
                bad = v < want - FLOOR[k]
            elif k in TOLERANCE and want:
                bad = abs(v - want) / want > TOLERANCE[k]
            if bad:
                failures.append(f"{n}: {k} {v} (expected {want})")
            print(f"   {'FAIL' if bad else 'ok  '} {k:24s} {v}" + (f"  (expected {want})" if v != want else ""))
    if "--update" in argv:
        expected.update(got)
        os.makedirs(os.path.dirname(EXPECTED), exist_ok=True)
        json.dump(expected, open(EXPECTED, "w"), indent=1, sort_keys=True)
        print(f"wrote {EXPECTED}")
    print("\n" + ("\n".join(failures) if failures else "all checks passed"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
