#!/usr/bin/env python3
"""circsnug: a queryable size database for firmware ELF files.

Build the ELF with build.sh (-g, -fdebug-prefix-map, -Wl,--emit-relocs;
these do not change the firmware bytes). See docs/agent.md for the workflow.

Commands:
  build ELF --db OUT.db [--meta key=value ...]
  top DB [-n 30] [--retained] [--kind func|object|anon] [--section .text] [--file SUBSTR]
  card DB NAME              size, source, retained size, dominator, aliases, clones
  refs DB NAME              who references it, what it references
  why DB NAME               shortest chain from a root, and its dominators
  dominated DB NAME         what would go with it (retained size)
  files DB [--by file|dir] [--lines]
  inlines DB [--name F]     functions inlined in several places (estimates!)
  dupes DB                  functions equal after masking addresses, near-equal ones, similar
                            ones of different size in the same file, repeated strings;
                            equal code that points at different targets is listed as
                            "constants" with no saving
  refcost DB [--by name|file]  literal-pool words per group of targets (cost of pointers)
  diff OLD.db NEW.db [--by symbol|file|dir] [--mem flash|ram] [--threshold 4]
  report OLD.db NEW.db      markdown for a change: flash and RAM, files, symbols, why new ones
  ram DB [--by symbol|file|dir] [--section .bss]   RAM by section and symbol
  smells DB [--only slow,complex,frames,lines,recursion]   constructs worth a look for speed
  measure OLD.db NEW.db --change TEXT --method M --predicted N   log actual vs predicted
  log [show|add]            calibration records and per-method accuracy
  insights DB               ranked leads from all analyses (start here)
  guide                     which command answers which question
All query commands accept --json. sg.py runs the same commands by board name.
"""
import argparse
import bisect
import hashlib
import collections
import difflib
import json
import os
import re
import sqlite3
import struct
import sys

# GCC clone suffixes, possibly stacked: foo.constprop.0.isra.0 (Xtensa: foo$constprop$0)
SUFFIX = re.compile(r"[.$](?:lto_priv|constprop|isra|part|cold|localalias)[.$]\d+")


def norm(name):
    return SUFFIX.sub("", name)


# ---------------------------------------------------------------- build


MAP_LINE = re.compile(r"^ (?:\S+)?\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+(\S+\.(?:a\([^)]*\)|o|obj))\s*$")


def map_objects(path):
    """(start, end, "archive.a/member.o" or object path) for each placed input
    section in a GNU ld map file; [] when there is no map."""
    try:
        fh = open(path, encoding="utf-8", errors="replace")
    except OSError:
        return []
    rows = []
    with fh:
        for line in fh:
            m = MAP_LINE.match(line)
            if not m:
                continue
            a, size = int(m.group(1), 16), int(m.group(2), 16)
            if a and size:
                src = m.group(3)
                if src.endswith(")"):
                    lib, member = src[:-1].split("(", 1)
                    src = f"{lib}/{member}"
                rows.append((a, a + size, clean_path(src)))
    rows.sort()
    return rows


def region(name, nobits, addr, lma, esp):
    """Memory a section occupies at run time: flash, ram (ARM), or on ESP flash,
    iram, dram, rtc, psram. None for ESP placeholder sections that hold nothing."""
    if not esp:
        return "flash" if not nobits and addr == lma else "ram"
    if name.endswith("dummy") or "noload" in name or name.endswith("heap_start"):
        return None
    for prefix, r in ((".iram", "iram"), (".dram", "dram"), (".rtc", "rtc"), (".ext_ram", "psram"), (".flash", "flash")):
        if name.startswith(prefix):
            return r
    return "dram" if nobits else "flash"


def build(args):
    from elftools.elf.elffile import ELFFile

    f = ELFFile(open(args.elf, "rb"))

    # Load addresses tell which sections occupy flash (.data is copied from flash).
    segs = [(p["p_vaddr"], p["p_paddr"], p["p_memsz"], p["p_filesz"]) for p in f.iter_segments() if p["p_type"] == "PT_LOAD"]

    def lma(addr):
        for vaddr, paddr, memsz, _ in segs:
            if vaddr <= addr < vaddr + memsz:
                return paddr + addr - vaddr
        return addr

    alloc = [s for s in f.iter_sections() if s["sh_flags"] & 2 and s["sh_size"]]  # SHF_ALLOC
    esp = any(s.name.startswith((".iram0", ".flash.text")) for s in alloc)
    sections = []
    for s in alloc:
        nobits = s["sh_type"] == "SHT_NOBITS"
        r = region(s.name, nobits, s["sh_addr"], lma(s["sh_addr"]), esp)
        if r:
            sections.append((s.name, s["sh_addr"], s["sh_size"], 0 if nobits else 1, lma(s["sh_addr"]), r))
    sec_by_addr = sorted(sections, key=lambda x: x[1])

    def section_of(addr):
        for name, a, size, *_ in sec_by_addr:
            if a <= addr < a + size:
                return name
        return None

    # Symbols: one row per (address, size); other names at the same range are aliases.
    groups = collections.defaultdict(list)
    for s in f.get_section_by_name(".symtab").iter_symbols():
        t = s["st_info"]["type"]
        if s["st_size"] == 0 or t not in ("STT_FUNC", "STT_OBJECT") or s["st_shndx"] == "SHN_UNDEF":
            continue
        addr = s["st_value"] & ~1 if t == "STT_FUNC" else s["st_value"]
        groups[(addr, s["st_size"])].append((s.name, t, s["st_info"]["bind"]))

    syms = []
    for (addr, size), names in groups.items():
        names.sort(key=lambda n: (n[2] != "STB_GLOBAL", len(n[0]), n[0]))
        name, t, bind = names[0]
        syms.append(
            {
                "name": name,
                "norm": norm(name),
                "addr": addr,
                "size": size,
                "kind": "func" if t == "STT_FUNC" else "object",
                "bind": bind[4:].lower(),
                "section": section_of(addr),
                "aliases": [n[0] for n in names[1:]],
            }
        )
    syms.sort(key=lambda s: (s["addr"], -s["size"]))

    # Exclusive bytes: overlapping symbols only count bytes not already covered.
    gaps = []
    for name, a, size, *_ in sections:
        end = a
        inside = [s for s in syms if s["section"] == name]
        for s in inside:
            lo, hi = max(s["addr"], end), s["addr"] + s["size"]
            s["excl"] = max(0, min(hi, a + size) - lo)
            if s["addr"] > end:
                gaps.append((name, end, s["addr"] - end))
            end = max(end, hi)
        if end < a + size:
            gaps.append((name, end, a + size - end))
    for s in syms:
        s.setdefault("excl", 0)

    # Reference edges from relocations (needs -Wl,--emit-relocs).
    img = image(f)
    relocs, reloc_skipped = read_relocations(f, img)

    # Mask ROM (ESP: libgcc, parts of libc, Wi-Fi helpers) lies outside every
    # section; absolute symbols that something targets become zero-byte nodes.
    spans = sorted((s[1], s[1] + s[2]) for s in sections)
    sstarts = [a for a, _ in spans]

    def outside(x):
        i = bisect.bisect_right(sstarts, x) - 1
        return i < 0 or x >= spans[i][1]

    wanted = {t for _, t, _, _ in relocs if outside(t)}
    rom = {}
    for s in f.get_section_by_name(".symtab").iter_symbols():
        if s["st_shndx"] == "SHN_ABS" and s["st_value"] in wanted and s["st_info"]["type"] in ("STT_FUNC", "STT_NOTYPE") and s.name:
            rom.setdefault(s["st_value"], s.name)
    for addr, name in rom.items():
        syms.append({"name": name, "norm": norm(name), "addr": addr, "size": 1, "excl": 0, "kind": "abs",
                     "bind": "global", "section": None, "aliases": []})

    # Split gaps at referenced addresses: anonymous data (mostly C string
    # literals) becomes nodes, so it is credited to whoever references it.
    gaps.sort(key=lambda g: g[1])
    gstarts = [g[1] for g in gaps]
    cuts = collections.defaultdict(set)
    for _, target, _, _ in relocs:
        i = bisect.bisect_right(gstarts, target) - 1
        if i >= 0 and gaps[i][1] <= target < gaps[i][1] + gaps[i][2]:
            cuts[i].add(target)
    kept = []
    for i, (sec, a, size) in enumerate(gaps):
        c = sorted(cuts.get(i, ()))
        if not c:
            kept.append((sec, a, size))
            continue
        if c[0] > a:
            kept.append((sec, a, c[0] - a))
        for j, start in enumerate(c):
            end = c[j + 1] if j + 1 < len(c) else a + size
            syms.append(
                {
                    "name": f"[anon 0x{start:08x}]",
                    "norm": f"[anon {preview(img, start, end)}]",
                    "addr": start,
                    "size": end - start,
                    "excl": end - start,
                    "kind": "anon",
                    "bind": "local",
                    "section": sec,
                    "aliases": [],
                }
            )
    gaps = kept
    syms.sort(key=lambda s: (s["addr"], -s["size"]))

    # Source attribution from DWARF.
    files_by_addr = {}
    line_rows = []  # (lo, hi, file)
    inl = []
    if f.has_dwarf_info():
        dw = f.get_dwarf_info(relocate_dwarf_sections=False)
        files_by_addr, line_rows, inl = dwarf_attribution(dw)
    starts = [r[0] for r in line_rows]

    def line_majority(lo, hi):
        acc = collections.Counter()
        i = max(0, bisect.bisect_right(starts, lo) - 1)
        while i < len(line_rows) and line_rows[i][0] < hi:
            a, b, path, _ = line_rows[i]
            o = min(b, hi) - max(a, lo)
            if o > 0:
                acc[path] += o
            i += 1
        return acc.most_common(1)[0][0] if acc else None

    for s in syms:
        hit = files_by_addr.get(s["addr"])
        s["file"], s["line"] = hit if hit else (None, None)
        if s["kind"] == "func" and (s["file"] is None or s["file"].endswith(".h")):
            # A function declared in a header: take the file its code comes from.
            major = line_majority(s["addr"], s["addr"] + s["size"])
            if major and not major.endswith(".h"):
                s["file"], s["line"] = major, None

    # Code without debug info (precompiled ESP Wi-Fi/BT/PHY libraries, libc):
    # the linker map names the archive member each input section came from.
    placed = map_objects(args.elf + ".map")
    if placed:
        pstarts = [r[0] for r in placed]
        for s in syms:
            if s["file"] is None:
                i = bisect.bisect_right(pstarts, s["addr"]) - 1
                if i >= 0 and s["addr"] < placed[i][1]:
                    s["file"] = placed[i][2]

    line_bytes = collections.Counter()
    for a, b, path, _ in line_rows:
        line_bytes[path] += b - a

    flash_names = {s[0] for s in sections if s[3]}
    edges, idom, retained, roots, unreached = build_graph(f, syms, relocs, flash_names)
    lit = edges.pop("__lit__")
    owner = make_owner(syms)
    inline_rows = []
    for origin, ranges, incl, excl, call_file, call_line in inl:
        if ranges:
            inline_rows.append((origin, owner(ranges[0][0]), incl, excl, call_file, call_line))
    dupe_rows = find_dupes(syms, img, relocs)
    func_rows, loop_rows = scan_code(f, syms, img)
    site_rows = call_sites(syms, relocs, owner, img)
    # Anonymous data takes the file of its referencer, when there is only one file.
    ref_files = collections.defaultdict(set)
    for (src, dst), _ in edges.items():
        ref_files[dst].add(syms[src]["file"])
    for i, s in enumerate(syms):
        if s["kind"] == "anon" and len(ref_files[i]) == 1:
            s["file"] = next(iter(ref_files[i]))
    # Name anonymous data by what it is, so listings and diffs read well: a
    # jump table (words that all point into one function) or a literal only
    # one function loads. Strings keep their text as the name.
    referrers = collections.defaultdict(set)
    for src, dst in edges:
        referrers[dst].add(src)
    for i, s in enumerate(syms):
        if s["kind"] != "anon":
            continue
        label = None
        if s["size"] % 4 == 0 and s["size"] >= 8:
            words = [read_at(img, s["addr"] + k, 4) for k in range(0, s["size"], 4)]
            owners = {owner(w & ~1) if w is not None else None for w in words}
            if len(owners) == 1 and None not in owners and syms[next(iter(owners))]["kind"] == "func":
                label = f"jump table in {syms[next(iter(owners))]['name']}"
        if label is None and s["size"] <= 8 and len(referrers[i]) == 1 and syms[next(iter(referrers[i]))]["kind"] == "func":
            label = f"literal in {syms[next(iter(referrers[i]))]['name']}"
        if label:
            s["norm"] = f"[{label}]"

    # Write the database.
    if os.path.exists(args.db):
        os.remove(args.db)
    db = sqlite3.connect(args.db)
    db.executescript(
        """
        CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE sections(name TEXT, addr INTEGER, size INTEGER, flash INTEGER, lma INTEGER, region TEXT);
        CREATE TABLE symbols(id INTEGER PRIMARY KEY, name TEXT, norm TEXT, addr INTEGER, size INTEGER,
            excl INTEGER, kind TEXT, bind TEXT, section TEXT, file TEXT, line INTEGER, aliases TEXT);
        CREATE TABLE gaps(section TEXT, addr INTEGER, size INTEGER);
        CREATE TABLE line_bytes(file TEXT, bytes INTEGER);
        CREATE TABLE edges(src INTEGER, dst INTEGER, kind TEXT, n INTEGER);
        CREATE TABLE dom(id INTEGER PRIMARY KEY, idom INTEGER, retained INTEGER, root INTEGER, indeg INTEGER);
        CREATE TABLE inlines(origin TEXT, container INTEGER, incl INTEGER, excl INTEGER, call_file TEXT, call_line INTEGER);
        CREATE TABLE dupes(grp INTEGER, kind TEXT, id INTEGER, differing INTEGER);
        CREATE TABLE litrefs(src INTEGER, dst INTEGER, words INTEGER);
        CREATE TABLE code(id INTEGER PRIMARY KEY, insns INTEGER, branches INTEGER, loops INTEGER, frame INTEGER, icalls INTEGER);
        CREATE TABLE loops(id INTEGER, lo INTEGER, hi INTEGER);
        CREATE TABLE sites(place INTEGER, src INTEGER, dst INTEGER, via TEXT);
        CREATE TABLE line_ranges(lo INTEGER, hi INTEGER, file TEXT, line INTEGER);
        CREATE TABLE strings(file TEXT, kind TEXT, text TEXT);
        CREATE INDEX loop_id ON loops(id);
        CREATE INDEX site_dst ON sites(dst);
        CREATE INDEX line_lo ON line_ranges(lo);
        CREATE INDEX inl_origin ON inlines(origin);
        CREATE INDEX sym_norm ON symbols(norm);
        CREATE INDEX sym_name ON symbols(name);
        CREATE INDEX edge_src ON edges(src);
        CREATE INDEX edge_dst ON edges(dst);
        CREATE INDEX dom_idom ON dom(idom);
        """
    )
    flash_total = sum(s[2] for s in sections if s[3])
    meta = {"elf": os.path.abspath(args.elf), "flash_total": flash_total}
    for kv in args.meta or []:
        k, _, v = kv.partition("=")
        meta[k] = v
    db.executemany("INSERT INTO meta VALUES (?,?)", [(k, str(v)) for k, v in meta.items()])
    db.executemany("INSERT INTO sections VALUES (?,?,?,?,?,?)", sections)
    # Symbol ids are their index in syms, so graph rows can refer to them.
    db.executemany(
        "INSERT INTO symbols(id,name,norm,addr,size,excl,kind,bind,section,file,line,aliases) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        [
            (i, s["name"], s["norm"], s["addr"], s["size"], s["excl"], s["kind"], s["bind"], s["section"], s["file"], s["line"], json.dumps(s["aliases"]))
            for i, s in enumerate(syms)
        ],
    )
    db.executemany("INSERT INTO gaps VALUES (?,?,?)", gaps)
    db.executemany("INSERT INTO line_bytes VALUES (?,?)", line_bytes.items())
    db.executemany("INSERT INTO edges VALUES (?,?,?,?)", [(s, d, k, n) for (s, d), (k, n) in edges.items()])
    indeg = collections.Counter(d for (_, d) in edges)
    root_set = set(roots)
    db.executemany(
        "INSERT INTO dom VALUES (?,?,?,?,?)",
        [(i, idom[i] if idom[i] != len(syms) else None, retained[i], 1 if i in root_set else 0, indeg[i]) for i in range(len(syms))],
    )
    db.executemany("INSERT INTO inlines VALUES (?,?,?,?,?,?)", inline_rows)
    db.executemany("INSERT INTO dupes VALUES (?,?,?,?)", dupe_rows)
    db.executemany("INSERT INTO litrefs VALUES (?,?,?)", [(a, b, w) for (a, b), w in lit.items()])
    db.executemany("INSERT INTO code VALUES (?,?,?,?,?,?)", func_rows)
    db.executemany("INSERT INTO loops VALUES (?,?,?)", loop_rows)
    db.executemany("INSERT INTO sites VALUES (?,?,?,?)", site_rows)
    db.executemany("INSERT INTO line_ranges VALUES (?,?,?,?)", line_rows)
    if os.path.exists(args.elf + ".strings.tsv"):  # qstrs and messages per source file (build.sh)
        db.executemany("INSERT INTO strings VALUES (?,?,?)",
                       (l.rstrip("\n").split("\t", 2) for l in open(args.elf + ".strings.tsv", encoding="utf-8") if l.count("\t") >= 2))
    db.execute("INSERT INTO meta VALUES ('relocs', ?)", (str(len(relocs)),))
    db.execute("INSERT INTO meta VALUES ('relocs_skipped', ?)", (json.dumps(reloc_skipped),))
    db.commit()

    # Conservation check: symbols + gaps must equal the flash sections exactly.
    flash_secs = [s[0] for s in sections if s[3]]
    q = ",".join("?" * len(flash_secs))
    sym_b = db.execute(f"SELECT SUM(excl) FROM symbols WHERE section IN ({q})", flash_secs).fetchone()[0] or 0
    gap_b = db.execute(f"SELECT SUM(size) FROM gaps WHERE section IN ({q})", flash_secs).fetchone()[0] or 0
    with_file = db.execute(f"SELECT SUM(excl) FROM symbols WHERE section IN ({q}) AND file IS NOT NULL", flash_secs).fetchone()[0] or 0
    ok = sym_b + gap_b == flash_total
    print(f"{args.db}: {len(syms)} symbols, flash {flash_total} B = symbols {sym_b} + gaps {gap_b} ({'OK' if ok else 'MISMATCH'})")
    print(f"  symbols with a source file: {with_file} B ({100 * with_file / flash_total:.1f} % of flash)")
    nflash_roots = sum(1 for r in roots if syms[r]["section"] in flash_names)
    print(
        f"  graph: {len(relocs)} relocations -> {len(edges)} edges; skipped {reloc_skipped}; "
        f"roots {len(roots)} ({nflash_roots} in flash), of them unreached cycles {unreached}"
    )
    print(f"  inlined instances: {len(inline_rows)} ({sum(r[3] for r in inline_rows)} B exclusive); duplicate groups: {len({r[0] for r in dupe_rows if r[1] != 'constants'})}")
    return 0 if ok else 1


def make_owner(syms):
    starts = [s["addr"] for s in syms]

    def owner(addr):
        i = bisect.bisect_right(starts, addr) - 1
        for j in range(i, max(-1, i - 4), -1):
            if syms[j]["addr"] <= addr < syms[j]["addr"] + syms[j]["size"]:
                return j
        return None

    return owner


def call_sites(syms, relocs, owner, img):
    """(place, caller, callee, via) for each call site, self-calls included.
    Xtensa long calls (L32R of a literal, then CALLX) follow the literal word."""
    word = {p: t for p, t, k, _ in relocs if k == "ref"}
    rows = []
    for p, t, k, _ in relocs:
        via = "direct"
        if k == "lit":
            v = word.get(t, read_at(img, t, 4))
            if v is None:
                continue
            t, via = v, "literal"
        elif k != "call":
            continue
        a, b = owner(p), owner(t)
        if a is None or b is None or syms[a]["kind"] != "func" or syms[b]["kind"] not in ("func", "abs"):
            continue
        if syms[b]["addr"] != t:  # a branch into the middle of a function
            continue
        rows.append((p, a, b, via))
    return rows


def scan_code(f, syms, img):
    """Per function, decoded from the linked code: instructions, conditional
    branches, natural loops, stack frame bytes from the prologue, indirect
    calls. Returns (code rows, loop rows); a loop row is one address range of
    a loop body, so a call site is in a loop when some range holds it."""
    dec = {"EM_ARM": _scan_thumb, "EM_RISCV": _scan_riscv, "EM_XTENSA": _scan_xtensa}.get(f["e_machine"])
    if dec is None:
        return [], []
    # ARM mapping symbols: $d starts data (literal pools), $t/$a code again.
    marks = sorted((s["st_value"] & ~1, s.name[1]) for s in f.get_section_by_name(".symtab").iter_symbols()
                   if s.name[:2] in ("$d", "$t", "$a", "$x"))
    mstarts = [a for a, _ in marks]
    secs = list(img.values())
    rows, loops = [], []
    for i, s in enumerate(syms):
        if s["kind"] != "func" or s["size"] < 2:
            continue
        data = None
        for base, d in secs:
            if base <= s["addr"] and s["addr"] + s["size"] <= base + len(d):
                data = d[s["addr"] - base : s["addr"] - base + s["size"]]
                break
        if data is None:
            continue
        lo, hi = s["addr"], s["addr"] + s["size"]
        k = bisect.bisect_left(mstarts, lo)
        data_ranges = []
        while k < len(marks) and marks[k][0] < hi:
            if marks[k][1] == "d":
                end = marks[k + 1][0] if k + 1 < len(marks) else hi
                data_ranges.append((marks[k][0] - lo, min(end, hi) - lo))
            k += 1
        n, br, frame, ic, flow, hw = dec(data, lo, data_ranges)
        bodies = natural_loops(lo, hi, flow) + hw
        rows.append((i, n, br, len(bodies), frame, ic))
        for body in bodies:
            loops += [(i, a, b) for a, b in body]
    return rows, loops


def natural_loops(lo, hi, flow):
    """Loop bodies of one function as lists of (start, end) address ranges.
    flow: (pc, size, kind, target) for each control transfer, kind one of
    cond, jump, ret (also indirect jumps and tail calls: no known successor)."""
    leaders = {lo}
    for pc, size, kind, t in flow:
        leaders.add(pc + size)
        if t is not None and lo <= t < hi:
            leaders.add(t)
    starts = sorted(x for x in leaders if lo <= x < hi)
    if len(starts) < 2:
        return []
    index = {a: j for j, a in enumerate(starts)}
    ends = starts[1:] + [hi]
    by_end = {pc + size: (kind, t) for pc, size, kind, t in flow}
    succ = [[] for _ in starts]
    for j, e in enumerate(ends):
        kind, t = by_end.get(e, ("fall", None))
        if t is not None and t in index and kind in ("cond", "jump"):
            succ[j].append(index[t])
        if kind in ("cond", "fall") and j + 1 < len(starts):
            succ[j].append(j + 1)
    # Blocks reached only through a jump table (switch) have no predecessor
    # here; a virtual root V enters the function and each of them.
    has_pred = {w for ws in succ for w in ws}
    V = len(starts)
    succ.append([0] + [j for j in range(1, V) if j not in has_pred])
    # Dominators (Cooper, Harvey, Kennedy) from V.
    order, seen, stack = [], {V}, [(V, iter(succ[V]))]
    while stack:
        v, it = stack[-1]
        w = next(it, None)
        if w is None:
            order.append(v)
            stack.pop()
        elif w not in seen:
            seen.add(w)
            stack.append((w, iter(succ[w])))
    po = {v: j for j, v in enumerate(order)}
    preds = [[] for _ in succ]
    for v in seen:
        for w in succ[v]:
            preds[w].append(v)
    idom = {V: V}
    changed = True
    while changed:
        changed = False
        for v in reversed(order):
            if v == V:
                continue
            ps = [p for p in preds[v] if p in idom]
            new = ps[0]
            for p in ps[1:]:
                a, b = p, new
                while a != b:
                    while po[a] < po[b]:
                        a = idom[a]
                    while po[b] < po[a]:
                        b = idom[b]
                new = a
            if idom.get(v) != new:
                idom[v] = new
                changed = True

    def dominates(h, v):
        while True:
            if v == h:
                return True
            if v == V:
                return False
            v = idom[v]

    bodies = {}
    for u in seen:
        for h in succ[u]:
            if u != V and dominates(h, u):
                body = bodies.setdefault(h, {h})
                work = [u]
                while work:
                    x = work.pop()
                    if x not in body and x != V:
                        body.add(x)
                        work.extend(preds[x])
    out = []
    for h, body in bodies.items():
        ranges = []
        for j in sorted(body):
            if ranges and ranges[-1][1] == starts[j]:
                ranges[-1] = (ranges[-1][0], ends[j])
            else:
                ranges.append((starts[j], ends[j]))
        out.append(ranges)
    return out


def _skip(i, data_ranges):
    for a, b in data_ranges:
        if a <= i < b:
            return b
    return i


_ALL = 0xFFFF  # every register


def _thumb16_writes(h):
    """Registers a 16-bit Thumb instruction writes, as a bit mask; all for a branch or a call."""
    t = h >> 11
    if t <= 3:  # shift by an immediate; add, sub with a register or imm3
        return 1 << (h & 7)
    if t <= 7:  # mov, cmp, add, sub with imm8
        return 0 if t == 5 else 1 << (h >> 8 & 7)
    if h >> 10 == 0x10:  # data processing; tst, cmp, cmn write nothing
        return 0 if (h >> 6 & 0xF) in (8, 10, 11) else 1 << (h & 7)
    if h >> 10 == 0x11:  # add, cmp, mov with high registers; bx, blx and a write to pc branch
        op, rd = h >> 8 & 3, (h >> 4 & 8) | (h & 7)
        return 0 if op == 1 else _ALL if op == 3 or rd == 15 else 1 << rd
    if t == 9:  # ldr rt, [pc, #imm]
        return 1 << (h >> 8 & 7)
    if h >> 12 == 5:  # load or store with a register offset
        return 1 << (h & 7) if (h >> 9 & 7) >= 3 else 0
    if h >> 13 == 3 or h >> 12 == 8:  # load or store with an immediate offset
        return 1 << (h & 7) if h >> 11 & 1 else 0
    if h >> 12 == 9:  # load or store relative to sp
        return 1 << (h >> 8 & 7) if h >> 11 & 1 else 0
    if h >> 12 == 0xA:  # adr, add rd, sp, #imm
        return 1 << (h >> 8 & 7)
    if h & 0xFE00 == 0xBC00:  # pop: its list; with pc, a return
        return _ALL if h & 0x100 else h & 0xFF
    if h >> 12 == 0xB:  # sxth, sxtb, uxth, uxtb, rev write rd; cbz, cbnz branch; the rest write none
        return 1 << (h & 7) if (h & 0xFF00) in (0xB200, 0xBA00) else _ALL if h & 0xF500 == 0xB100 else 0
    if h >> 12 == 0xC:  # stm, ldm: the base register, and for ldm the list
        return 1 << (h >> 8 & 7) | (h & 0xFF if h >> 11 & 1 else 0)
    return _ALL  # branches, svc, udf


def _scan_thumb(d, base, data_ranges):
    n = br = frame = ic = 0
    flow = []
    i, L = 0, len(d)
    end = base + L
    # Registers last set by a pop or a literal load, in straight-line code: bx through one of
    # them returns or jumps to a fixed address; bx through any other is a call through a pointer.
    # Another path reaches a branch target, so the marks are cleared there.
    fixed = it = 0  # it: instructions left in an IT block
    targets = set()  # where the branches seen so far land
    while i + 2 <= L:
        j = _skip(i, data_ranges)
        if j != i:
            i = j
            fixed = it = 0
            continue
        h = d[i] | d[i + 1] << 8
        pc = base + i
        if pc in targets:
            fixed = 0
        n += 1
        if h >> 11 in (0x1D, 0x1E, 0x1F) and i + 4 <= L:
            h2 = d[i + 2] | d[i + 3] << 8
            if h & 0xF800 == 0xF000 and h2 & 0xD000 == 0x8000 and (h >> 6) & 0xF < 0xE:  # B<c>.W
                off = ((h >> 10) & 1) << 20 | ((h2 >> 11) & 1) << 19 | ((h2 >> 13) & 1) << 18 | (h & 0x3F) << 12 | (h2 & 0x7FF) << 1
                br += 1
                flow.append((pc, 4, "cond", pc + 4 + _sext(off, 21)))
                targets.add(flow[-1][3])
            elif h & 0xF800 == 0xF000 and h2 & 0xD000 == 0x9000:  # B.W
                s = (h >> 10) & 1
                off = (s << 24) | ((1 - (((h2 >> 13) & 1) ^ s)) << 23) | ((1 - (((h2 >> 11) & 1) ^ s)) << 22) | ((h & 0x3FF) << 12) | ((h2 & 0x7FF) << 1)
                t = pc + 4 + _sext(off, 25)
                flow.append((pc, 4, "jump" if base <= t < end else "ret", t))
                targets.add(t)
            elif h == 0xE92D and i < 8:  # push.w
                frame += 4 * bin(h2 & 0x5FFF).count("1")
            elif h == 0xE8BD and h2 & 0x8000:  # pop.w {..., pc}
                flow.append((pc, 4, "ret", None))
            elif h & 0xFFF0 == 0xE8D0 and h2 & 0xFFE0 == 0xF000:  # tbb, tbh
                flow.append((pc, 4, "ret", None))
            elif h & 0xFBFF == 0xF2AD and (h2 >> 8) & 0xF == 0xD and i < 16:  # subw sp, sp, #imm12
                frame += ((h >> 10) & 1) << 11 | ((h2 >> 12) & 7) << 8 | (h2 & 0xFF)
            # ldr.w rt, [pc, #imm] loads a fixed address; take any other as writing every register.
            literal = h & 0xFF7F == 0xF85F and h2 >> 12 != 15 and not it
            fixed = fixed | 1 << (h2 >> 12) if literal else 0
            it = max(it - 1, 0)
            i += 4
            continue
        if h & 0xF000 == 0xD000 and (h >> 8) & 0xF < 0xE:  # B<c>
            br += 1
            flow.append((pc, 2, "cond", pc + 4 + (_sext(h & 0xFF, 8) << 1)))
            targets.add(flow[-1][3])
        elif h & 0xF800 == 0xE000:  # B
            t = pc + 4 + (_sext(h & 0x7FF, 11) << 1)
            flow.append((pc, 2, "jump" if base <= t < end else "ret", t))
            targets.add(t)
        elif h & 0xF500 == 0xB100:  # CBZ, CBNZ
            br += 1
            flow.append((pc, 2, "cond", pc + 4 + (((h >> 9) & 1) << 6 | ((h >> 3) & 0x1F) << 1)))
            targets.add(flow[-1][3])
        elif h & 0xFE00 == 0xB400 and i < 8:  # push
            frame += 4 * (bin(h & 0xFF).count("1") + ((h >> 8) & 1))
        elif h & 0xFF00 == 0xBD00:  # pop {..., pc}
            flow.append((pc, 2, "ret", None))
        elif h & 0xFF80 == 0xB080 and i < 16:  # sub sp, #imm
            frame += (h & 0x7F) * 4
        elif h & 0xFF87 == 0x4780:  # blx rm
            ic += 1
        elif h & 0xFF87 == 0x4700 or h & 0xFF87 == 0x4687:  # bx rm, mov pc, rm
            rm = (h >> 3) & 0xF
            if h & 0xFF87 == 0x4700 and rm != 14 and not fixed >> rm & 1:  # a tail call through a pointer
                ic += 1
            flow.append((pc, 2, "ret", None))
        writes = _thumb16_writes(h)
        if it:  # in an IT block the instruction may not run: what it writes is unknown
            it -= 1
            fixed &= ~writes
        elif h & 0xFF00 == 0xBC00 or h >> 11 == 9:  # pop without pc, ldr rt, [pc, #imm]
            fixed |= writes
        elif h & 0xFF00 == 0x4600 and writes != _ALL:  # mov rd, rm: rd holds what rm held
            fixed = fixed & ~writes | (writes if fixed >> (h >> 3 & 0xF) & 1 else 0)
        else:
            fixed &= ~writes
        if h & 0xFF00 == 0xBF00 and h & 0xF:  # it: one to four conditional instructions follow
            it = 5 - (h & -h).bit_length()
        i += 2
    return n, br, frame, ic, flow, []


def _scan_riscv(d, base, data_ranges):
    n = br = frame = ic = 0
    flow = []
    i, L = 0, len(d)
    end = base + L
    auipc = None  # register set by the previous AUIPC: a following JALR is a direct far call
    while i + 2 <= L:
        h = d[i] | d[i + 1] << 8
        pc = base + i
        n += 1
        if h & 3 == 3:
            if i + 4 > L:
                break
            w = h | (d[i + 2] | d[i + 3] << 8) << 16
            op, rd, rs1 = w & 0x7F, (w >> 7) & 31, (w >> 15) & 31
            if op == 0x63:  # branch
                off = ((w >> 31) & 1) << 12 | ((w >> 7) & 1) << 11 | ((w >> 25) & 0x3F) << 5 | ((w >> 8) & 0xF) << 1
                br += 1
                flow.append((pc, 4, "cond", pc + _sext(off, 13)))
            elif op == 0x6F and rd == 0:  # j
                off = ((w >> 31) & 1) << 20 | ((w >> 12) & 0xFF) << 12 | ((w >> 20) & 1) << 11 | ((w >> 21) & 0x3FF) << 1
                t = pc + _sext(off, 21)
                flow.append((pc, 4, "jump" if base <= t < end else "ret", t))
            elif op == 0x67 and rd == 0:  # ret, jr, far tail call
                flow.append((pc, 4, "ret", None))
            elif op == 0x67 and rs1 != auipc:  # jalr through a pointer
                ic += 1
            elif op == 0x13 and rd == 2 and rs1 == 2 and (w >> 12) & 7 == 0 and i < 16:  # addi sp, sp, -N
                v = _sext(w >> 20, 12)
                frame += -v if v < 0 else 0
            auipc = rd if op == 0x17 else None
            i += 4
            continue
        auipc = None
        q, f3 = h & 3, (h >> 13) & 7
        if q == 1 and f3 in (6, 7):  # c.beqz, c.bnez
            off = ((h >> 12) & 1) << 8 | ((h >> 5) & 3) << 6 | ((h >> 2) & 1) << 5 | ((h >> 10) & 3) << 3 | ((h >> 3) & 3) << 1
            br += 1
            flow.append((pc, 2, "cond", pc + _sext(off, 9)))
        elif q == 1 and f3 == 5:  # c.j
            off = ((h >> 12) & 1) << 11 | ((h >> 8) & 1) << 10 | ((h >> 9) & 3) << 8 | ((h >> 6) & 1) << 7 | ((h >> 7) & 1) << 6 | ((h >> 2) & 1) << 5 | ((h >> 11) & 1) << 4 | ((h >> 3) & 7) << 1
            t = pc + _sext(off, 12)
            flow.append((pc, 2, "jump" if base <= t < end else "ret", t))
        elif q == 1 and f3 == 3 and (h >> 7) & 31 == 2 and i < 16:  # c.addi16sp
            v = _sext(((h >> 12) & 1) << 9 | ((h >> 3) & 3) << 7 | ((h >> 5) & 1) << 6 | ((h >> 2) & 1) << 5 | ((h >> 6) & 1) << 4, 10)
            frame += -v if v < 0 else 0
        elif q == 2 and f3 == 4 and (h >> 2) & 31 == 0 and (h >> 7) & 31:
            if (h >> 12) & 1:  # c.jalr
                ic += 1
            else:  # c.jr, ret
                flow.append((pc, 2, "ret", None))
        i += 2
    return n, br, frame, ic, flow, []


def _xtensa_ends_block(w, narrow):
    """Unconditional transfer (j, jx, ret, retw and the narrow forms): the
    assembler may pad what follows with zero bytes to align the next block."""
    if narrow:
        return w in (0xF00D, 0xF01D)
    op0 = w & 0xF
    if op0 == 6 and (w >> 4) & 3 == 0:  # j
        return True
    return op0 == 0 and (w >> 12) & 0xFFF == 0 and (w >> 4) & 0xF in (8, 9, 0xA) and ((w >> 4) & 0xF == 0xA or (w >> 8) & 0xF == 0)


def _xtensa_skip_pad(read, addr):
    """Next instruction address after zero padding up to a 4-byte boundary."""
    while addr & 3 and read(addr) == 0:
        addr += 1
    return addr


def _scan_xtensa(d, base, data_ranges):
    n = br = frame = ic = 0
    flow, hw = [], []
    i, L = 0, len(d)
    end = base + L
    l32r = {}  # register -> instruction number of the L32R that loaded it
    while i < L:
        b0 = d[i]
        op0 = b0 & 0xF
        pc = base + i
        n += 1
        if 8 <= op0 <= 13:  # narrow forms
            if i + 2 > L:
                break
            h = b0 | d[i + 1] << 8
            if op0 == 0xC and b0 >> 7:  # beqz.n, bnez.n: forward only
                br += 1
                flow.append((pc, 2, "cond", pc + 4 + (((h >> 4) & 3) << 4 | (h >> 12))))
            elif h in (0xF00D, 0xF01D):  # ret.n, retw.n
                flow.append((pc, 2, "ret", None))
            i += 2
            if h in (0xF00D, 0xF01D):
                i = _xtensa_skip_pad(lambda a: d[a - base] if a - base < L else 1, base + i) - base
            continue
        if i + 3 > L:
            break
        w = b0 | d[i + 1] << 8 | d[i + 2] << 16
        nn, m, r = (w >> 4) & 3, (w >> 6) & 3, (w >> 12) & 0xF
        t = None
        if op0 == 6:
            if nn == 0:  # j
                tj = pc + 4 + _sext(w >> 6, 18)
                flow.append((pc, 3, "jump" if base <= tj < end else "ret", tj))
            elif nn == 1:  # beqz, bnez, bltz, bgez
                t = pc + 4 + _sext(w >> 12, 12)
            elif nn == 2:  # beqi, bnei, blti, bgei
                t = pc + 4 + _sext(w >> 16, 8)
            elif m == 0:  # entry
                if i == 0:
                    frame = ((w >> 12) & 0xFFF) * 8
            elif m == 1 and r in (8, 9, 10):  # loop, loopnez, loopgtz: hardware loop body
                hw.append([(pc + 3, pc + 4 + ((w >> 16) & 0xFF))])
            elif (m == 1 and r in (0, 1)) or m in (2, 3):  # bf, bt, bltui, bgeui
                t = pc + 4 + _sext(w >> 16, 8)
        elif op0 == 7:  # beq, bne, blt, bge, bany, bbc, bbs, ...
            t = pc + 4 + _sext(w >> 16, 8)
        elif op0 == 1:  # l32r
            l32r[(w >> 4) & 0xF] = n
        elif op0 == 0 and (w >> 12) & 0xFFF == 0 and (w >> 4) & 0xF in (8, 9) and (w >> 8) & 0xF == 0:  # ret, retw
            flow.append((pc, 3, "ret", None))
        elif op0 == 0 and (w >> 12) & 0xFFF == 0 and (w >> 4) & 0xF == 0xA:  # jx
            flow.append((pc, 3, "ret", None))
        elif op0 == 0 and m == 3 and (w >> 12) & 0xFFF == 0:  # callx0..12
            if n - l32r.get((w >> 8) & 0xF, -99) > 4:  # not a long call through a literal just loaded
                ic += 1
        if t is not None:
            br += 1
            flow.append((pc, 3, "cond", t))
        i += 3
        if _xtensa_ends_block(w, False):
            i = _xtensa_skip_pad(lambda a: d[a - base] if a - base < L else 1, base + i) - base
    return n, br, frame, ic, flow, hw


def find_dupes(syms, img, relocs):
    """Groups of functions whose bytes match once relocated words (call targets,
    addresses) are masked, near-matches of the same size, and repeated strings.
    Masked matches that point at different targets cannot be merged; they are
    grouped as "constants" and carry no saving."""
    masked_places = set()
    reloc_target = {}
    for place, target, kind, width in relocs:
        masked_places.update(range(place, place + width))
        reloc_target[place] = (target, kind)

    def targets(s):
        # What each masked place points at. A target inside the function itself
        # is kept relative to its start. An Xtensa L32R points at the function's
        # own literal word, so compare what that word holds instead.
        start, end = s["addr"], s["addr"] + s["size"]
        out = []
        for p in range(start, end):
            if p not in reloc_target:
                continue
            t, kind = reloc_target[p]
            if kind == "lit":
                word = read_at(img, t, 4)
                t = reloc_target[t][0] if t in reloc_target else ("word", t if word is None else word)
            out.append((p - start, ("in", t - start) if isinstance(t, int) and start <= t < end else t))
        return tuple(out)

    def body(s):
        for base, data in img.values():
            if base <= s["addr"] and s["addr"] + s["size"] <= base + len(data):
                b = bytearray(data[s["addr"] - base : s["addr"] - base + s["size"]])
                for k in range(len(b)):
                    if s["addr"] + k in masked_places:
                        b[k] = 0
                return bytes(b)
        return None

    rows = []
    grp = 0
    by_hash = collections.defaultdict(list)
    by_size = collections.defaultdict(list)
    for i, s in enumerate(syms):
        if s["kind"] == "func" and s["size"] >= 12:
            b = body(s)
            if b is not None:
                by_hash[b].append(i)
                by_size[s["size"]].append((i, b))
        elif s["kind"] == "anon":
            b = body(s)
            if b is not None:
                by_hash[b"str:" + b].append(i)
    exact = set()
    for b, ids in by_hash.items():
        if len(ids) < 2:
            continue
        if b.startswith(b"str:"):
            grp += 1
            rows.extend((grp, "string", i, 0) for i in ids)
            exact.update(ids)
            continue
        same = collections.defaultdict(list)
        for i in ids:
            same[targets(syms[i])].append(i)
        for members in same.values():
            if len(members) > 1:
                grp += 1
                rows.extend((grp, "masked-identical", i, 0) for i in members)
        if len(same) > 1:
            grp += 1
            rows.extend((grp, "constants", i, 0) for i in ids)
        exact.update(ids)
    # Near-duplicates: same size, at most 10 % of bytes differ after masking.
    for size, items in by_size.items():
        if size < 24 or len(items) > 300:
            continue
        items = [x for x in items if x[0] not in exact]
        used = set()
        for a in range(len(items)):
            if items[a][0] in used:
                continue
            members = []
            for b in range(a + 1, len(items)):
                if items[b][0] in used:
                    continue
                diff = sum(1 for x, y in zip(items[a][1], items[b][1]) if x != y)
                if diff <= size // 10:
                    members.append((items[b][0], diff))
            if members:
                grp += 1
                rows.append((grp, "near", items[a][0], 0))
                rows.extend((grp, "near", i, d) for i, d in members)
                used.add(items[a][0])
                used.update(i for i, _ in members)
    # Similar functions of different sizes in the same source file: align their
    # 2-byte instruction streams. 'differing' holds the shared bytes here.
    import difflib

    by_file = collections.defaultdict(list)
    for i, s in enumerate(syms):
        if s["kind"] == "func" and s["size"] >= 40 and s.get("file") and i not in exact:
            b = body(s)
            if b is not None:
                by_file[s["file"]].append((i, [b[k : k + 2] for k in range(0, len(b) - 1, 2)]))
    for fl, items in by_file.items():
        if len(items) > 80:
            continue
        for a in range(len(items)):
            for b in range(a + 1, len(items)):
                ia, ta = items[a]
                ib, tb = items[b]
                if min(len(ta), len(tb)) / max(len(ta), len(tb)) < 0.5:
                    continue
                sm = difflib.SequenceMatcher(None, ta, tb, autojunk=False)
                if sm.real_quick_ratio() < 0.6 or sm.quick_ratio() < 0.6:
                    continue
                shared = 2 * sum(m.size for m in sm.get_matching_blocks())
                if shared >= 0.6 * 2 * min(len(ta), len(tb)) and shared >= 32:
                    grp += 1
                    rows.append((grp, "similar", ia, shared))
                    rows.append((grp, "similar", ib, shared))
    return rows


def image(f):
    """Section name -> (address, bytes) for allocated sections with contents."""
    out = {}
    for s in f.iter_sections():
        if s["sh_flags"] & 2 and s["sh_type"] != "SHT_NOBITS" and s["sh_size"]:
            out[s.name] = (s["sh_addr"], s.data())
    return out


def read_at(img, addr, n):
    for base, data in img.values():
        if base <= addr and addr + n <= base + len(data):
            return int.from_bytes(data[addr - base : addr - base + n], "little")
    return None


def preview(img, lo, hi):
    for base, data in img.values():
        if base <= lo < base + len(data):
            raw = data[lo - base : min(hi, lo + 24) - base].split(b"\0")[0]
            txt = raw.decode("latin-1")
            if raw and all(32 <= c < 127 or c in (9, 10, 13) for c in raw):
                return repr(txt)[1:-1]
            return f"{hi - lo} B data"
    return "?"


def _sext(v, bits):
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


def _thumb_target(t, img, place):
    """Branch target of a Thumb BL/B relocation, decoded from the linked
    instruction, and the instruction width; None for other types."""
    hi = read_at(img, place, 2)
    if hi is None:
        return None
    if t in (10, 30):  # R_ARM_THM_CALL (BL, BLX), R_ARM_THM_JUMP24 (B.W)
        lo = read_at(img, place + 2, 2)
        # A call of an undefined weak function is linked as NOPs; decoded as a BL
        # they would point at some unrelated function.
        if lo is None or hi & 0xF800 != 0xF000 or lo & 0xC000 != 0xC000 and lo & 0xD000 != 0x9000:
            return None
        s = (hi >> 10) & 1
        j1, j2 = (lo >> 13) & 1, (lo >> 11) & 1
        off = (s << 24) | ((1 - (j1 ^ s)) << 23) | ((1 - (j2 ^ s)) << 22) | ((hi & 0x3FF) << 12) | ((lo & 0x7FF) << 1)
        return place + 4 + _sext(off, 25), 4
    if t == 51:  # R_ARM_THM_JUMP19 (conditional B.W)
        lo = read_at(img, place + 2, 2)
        off = ((hi >> 10) & 1) << 20 | ((lo >> 11) & 1) << 19 | ((lo >> 13) & 1) << 18 | (hi & 0x3F) << 12 | (lo & 0x7FF) << 1
        return place + 4 + _sext(off, 21), 4
    if t == 102:  # R_ARM_THM_JUMP11 (16-bit B)
        return place + 4 + _sext((hi & 0x7FF) << 1, 12), 2
    if t == 103:  # R_ARM_THM_JUMP8 (16-bit conditional B)
        return place + 4 + _sext((hi & 0xFF) << 1, 9), 2
    return None


# RELA relocations (RISC-V, Xtensa): the target is symbol + addend. Each type
# maps to (kind, bytes masked in dupes). kind: "call" (calls, tail calls and
# branches), "ref" (an address word in data or a literal pool), "insn" (an
# address built in instructions, no pool word), "lit" (Xtensa L32R to a
# literal word; a word holding an address carries its own R_XTENSA_32).
RELA_TYPES = {
    "EM_RISCV": {1: ("ref", 4), 16: ("call", 4), 17: ("call", 4), 18: ("call", 4), 19: ("call", 4),
                 23: ("insn", 4), 26: ("insn", 4), 27: ("insn", 4), 28: ("insn", 4),
                 44: ("call", 2), 45: ("call", 2)},
    "EM_XTENSA": {1: ("ref", 4), 20: ("slot0", 3)},
}
RELA_QUIET = {"EM_RISCV": {0, 24, 25, 51}, "EM_XTENSA": {0, 11, 12}}  # hints, relaxation, PC-relative low parts


def _xtensa_target(img, place):
    """(target, kind) of an L32R (literal word), CALLn or J at place; None for
    branches and the rest, which stay inside the function."""
    w = read_at(img, place, 3)
    if w is None:
        return None
    op0 = w & 0xF
    if op0 == 1:  # L32R: imm16 is a negative word offset from (pc + 3) & ~3
        return ((place + 3) & ~3) + (((w >> 8) - 0x10000) << 2), "lit"
    if op0 == 5:  # CALL0/4/8/12
        return (place & ~3) + (_sext(w >> 6, 18) << 2) + 4, "call"
    if op0 == 6 and (w >> 4) & 3 == 0:  # J (a tail call when it leaves the function)
        return place + 4 + _sext(w >> 6, 18), "call"
    return None


def _symbol_values(f, index):
    """st_value of every symbol in a 32-bit little-endian symbol table, read
    in one pass (pyelftools parses symbols one by one, far too slowly here).
    Kept on the open ELF: diff builds two databases in one process."""
    cache = f.__dict__.setdefault("_csnug_symvals", {})
    if index not in cache:
        data = f.get_section(index).data()
        cache[index] = [v for _, v, _, _, _, _ in struct.iter_unpack("<IIIBBH", data)]
    return cache[index]


def read_rela(f, sec, out, skipped, img):
    mach = f["e_machine"]
    table, quiet = RELA_TYPES.get(mach, {}), RELA_QUIET.get(mach, set())
    vals = _symbol_values(f, sec["sh_link"])
    pending = []
    for r in sec.iter_relocations():
        t = r["r_info_type"]
        if t not in table:
            if t not in quiet:
                skipped[t] += 1
            continue
        kind, width = table[t]
        place, target = r["r_offset"], vals[r["r_info_sym"]] + r["r_addend"]
        if kind == "ref":  # an absolute word: the linked value is the address
            v = read_at(img, place, 4)
            target = v if v is not None else target
        if kind == "slot0":
            pending.append((place, target))
        else:
            out.append((place, target, kind, width))
    return pending


def read_relocations(f, img):
    """(place, target address, kind, width) for each relocation inside a flash
    or RAM image section. ARM (REL): the target comes from the linked image,
    for absolute words the stored value, for Thumb branches the decoded target;
    tail calls (B, B.W) count as calls. RISC-V and Xtensa (RELA): see RELA_TYPES."""
    from elftools.elf.relocation import RelocationSection

    out = []
    skipped = collections.Counter()
    slot0 = []
    for sec in f.iter_sections():
        if not isinstance(sec, RelocationSection):
            continue
        tgt = f.get_section(sec["sh_info"])
        if tgt.name not in img:
            continue
        if sec.is_RELA():
            slot0 += read_rela(f, sec, out, skipped, img)
            continue
        for r in sec.iter_relocations():
            t = r["r_info_type"]
            place = r["r_offset"]
            if t in (2, 38):  # R_ARM_ABS32, R_ARM_TARGET1 (.init_array): the linked word is the address
                v = read_at(img, place, 4)
                if v is not None:
                    out.append((place, v & ~1, "ref", 4))
                continue
            if t == 3:  # R_ARM_REL32: the word is the address minus its place
                v = read_at(img, place, 4)
                if v is not None:
                    out.append((place, (place + _sext(v, 32)) & 0xFFFFFFFE, "ref", 4))
                continue
            b = _thumb_target(t, img, place)
            if b is not None:
                out.append((place, b[0], "call", b[1]))
            elif t in (10, 30):
                skipped["weak-nop"] += 1
            elif t not in (0, 42):  # 42: R_ARM_PREL31, exception index entries
                skipped[t] += 1
    # ARM long-branch veneers (calls between flash and RAM code, as on RP2040
    # and RP2350): the linker writes them without relocations and ends each
    # with the target's address, so the veneer -> target edge comes from there.
    if f["e_machine"] == "EM_ARM" and f.get_section_by_name(".symtab"):
        for s in f.get_section_by_name(".symtab").iter_symbols():
            if s.name.endswith("_veneer") and s["st_info"]["type"] == "STT_FUNC" and s["st_size"] >= 8:
                a = s["st_value"] & ~1
                v = read_at(img, a + s["st_size"] - 4, 4)
                if v is not None:
                    out.append((a, v & ~1, "call", 4))
    # Xtensa: relaxation rewrites L32R + CALLX into CALL without emitting a
    # relocation for it, and moves literals, so calls and literal loads come
    # from decoding every function body instead of from slot-0 relocations.
    if f["e_machine"] == "EM_XTENSA":
        seen = set()
        for s in f.get_section_by_name(".symtab").iter_symbols():
            if s["st_info"]["type"] != "STT_FUNC" or not s["st_size"] or s["st_value"] in seen:
                continue
            seen.add(s["st_value"])
            p, end = s["st_value"], s["st_value"] + s["st_size"]
            while p < end:
                b = read_at(img, p, 1)
                if b is None:
                    break
                op0 = b & 0xF
                if op0 in (1, 5, 6):
                    d = _xtensa_target(img, p)
                    if d:
                        out.append((p, d[0], d[1], 3))
                narrow = 8 <= op0 <= 13  # narrow (density) forms are 2 bytes
                w = read_at(img, p, 2 if narrow else 3)
                p += 2 if narrow else 3
                if w is not None and _xtensa_ends_block(w, narrow):
                    p = _xtensa_skip_pad(lambda a: read_at(img, a, 1), p)
        skipped["xtensa slot-0 relocs (decoded instead)"] = len(slot0)
    # Literal words whose R_XTENSA_32 the linker dropped when it merged
    # literals: a value inside an allocated section is taken as an address.
    if slot0:
        ranges = sorted((s["sh_addr"], s["sh_addr"] + s["sh_size"]) for s in f.iter_sections() if s["sh_flags"] & 2 and s["sh_size"])
        rstarts = [a for a, _ in ranges]
        words = {p for p, _, k, _ in out if k == "ref"}
        for t in sorted({t for _, t, k, _ in out if k == "lit"} - words):
            v = read_at(img, t, 4)
            i = bisect.bisect_right(rstarts, v) - 1 if v is not None else -1
            if i >= 0 and v < ranges[i][1]:
                out.append((t, v, "ref", 4))
                skipped["xtensa literal read as address (no reloc)"] += 1
    return out, dict(skipped)


def build_graph(f, syms, relocs, flash_names):
    """Edges between symbols, roots, dominator tree (Cooper, Harvey, Kennedy)
    and retained flash size for each symbol."""
    n = len(syms)
    starts = [s["addr"] for s in syms]

    def owner(addr):
        i = bisect.bisect_right(starts, addr) - 1
        for j in range(i, max(-1, i - 4), -1):
            if syms[j]["addr"] <= addr < syms[j]["addr"] + syms[j]["size"]:
                return j
        return None

    edges = {}
    lit = collections.Counter()  # (function, target) -> address words in its literal pool
    for place, target, kind, _ in relocs:
        a, b = owner(place), owner(target)
        if a is None or b is None or a == b:
            continue
        k, c = edges.get((a, b), (kind, 0))
        edges[(a, b)] = ("call" if "call" in (k, kind) else "ref", c + 1)
        if kind == "ref" and syms[a]["kind"] == "func":  # ARM: a word in the function's pool
            lit[(a, b)] += 1
    # A shared address word (Xtensa literal, a const pointer) would dominate
    # its target and "retain" it; the functions that load it keep the target,
    # so they get the edge and the word stays a leaf.
    out = collections.defaultdict(list)
    for a, b in edges:
        out[a].append(b)
    contract = {a: bs[0] for a, bs in out.items() if syms[a]["kind"] == "anon" and syms[a]["size"] == 4 and len(bs) == 1}
    for (a, b), (k, c) in list(edges.items()):
        t = contract.get(b)
        if t is not None and a != t:
            k0, c0 = edges.get((a, t), ("ref", 0))
            edges[(a, t)] = ("call" if "call" in (k0, k) else "ref", c0 + c)
    loaded = {b for _, b in edges}
    for a, t in contract.items():
        if a in loaded:  # its loaders hold the target now
            del edges[(a, t)]

    succ = [[] for _ in range(n + 1)]
    preds = [[] for _ in range(n + 1)]
    for a, b in edges:
        succ[a].append(b)
        preds[b].append(a)
    indeg = [len(p) for p in preds]
    R = n
    roots = set(i for i in range(n) if indeg[i] == 0)
    entry = owner(f.header["e_entry"] & ~1)
    if entry is not None:
        roots.add(entry)
    flash_start = min((s["addr"] for s in syms if s["section"] in flash_names), default=None)
    vec = owner(flash_start) if flash_start is not None else None
    if vec is not None:
        roots.add(vec)

    def dfs():
        order, seen = [], [False] * (n + 1)
        seen[R] = True
        stack = [(R, iter(sorted(roots)))]
        while stack:
            node, it = stack[-1]
            nxt = next(it, None)
            if nxt is None:
                order.append(node)
                stack.pop()
            elif not seen[nxt]:
                seen[nxt] = True
                stack.append((nxt, iter(succ[nxt])))
        return order, seen

    # Cycles nobody references from outside (kept for other reasons) become roots too.
    unreached = 0
    while True:
        order, seen = dfs()
        missing = [i for i in range(n) if not seen[i]]
        if not missing:
            break
        roots.add(missing[0])
        unreached += 1
    for r in roots:
        preds[r].append(R)

    po = {node: i for i, node in enumerate(order)}
    idom = [None] * (n + 1)
    idom[R] = R

    def intersect(a, b):
        while a != b:
            while po[a] < po[b]:
                a = idom[a]
            while po[b] < po[a]:
                b = idom[b]
        return a

    rpo = [x for x in reversed(order) if x != R]
    changed = True
    while changed:
        changed = False
        for b in rpo:
            ps = [p for p in preds[b] if idom[p] is not None]
            new = ps[0]
            for p in ps[1:]:
                new = intersect(p, new)
            if idom[b] != new:
                idom[b] = new
                changed = True

    size = [s["excl"] if s["section"] in flash_names else 0 for s in syms] + [0]
    retained = size[:]
    for node in order:  # postorder: children before their dominator
        if node != R:
            retained[idom[node]] += retained[node]
    edges["__lit__"] = lit
    return edges, idom, retained[:n], sorted(roots), unreached


def dwarf_attribution(dw):
    """Map symbol start addresses to (file, line) from subprogram and variable DIEs,
    and collect line-table address ranges per file."""
    by_addr = {}
    rows = []
    cus = list(dw.iter_CUs())
    # File tables per CU. Under LTO a concrete DIE points (DW_AT_abstract_origin)
    # into another CU, whose own file table decodes DW_AT_decl_file.
    paths_by_cu = {}
    lps = {}
    for cu in cus:
        lp = dw.line_program_for_CU(cu)
        lps[cu.cu_offset] = lp
        comp_dir = attr_str(cu.get_top_DIE(), "DW_AT_comp_dir") or ""
        paths_by_cu[cu.cu_offset] = file_paths(lp, comp_dir) if lp else {}

    def decl(die):
        seen = 0
        while die is not None and seen < 4:
            a = die.attributes
            if "DW_AT_decl_file" in a:
                line = a["DW_AT_decl_line"].value if "DW_AT_decl_line" in a else None
                return paths_by_cu[die.cu.cu_offset].get(a["DW_AT_decl_file"].value), line
            ref = a.get("DW_AT_abstract_origin") or a.get("DW_AT_specification")
            die = die.get_DIE_from_attribute(ref.name) if ref else None
            seen += 1
        return None, None

    rl = dw.range_lists()

    def name_of(die):
        for _ in range(4):
            if die is None:
                return None
            if "DW_AT_name" in die.attributes:
                return attr_str(die, "DW_AT_name")
            ref = die.attributes.get("DW_AT_abstract_origin") or die.attributes.get("DW_AT_specification")
            die = die.get_DIE_from_attribute(ref.name) if ref else None
        return None

    def ranges_of(die, base):
        a = die.attributes
        if "DW_AT_low_pc" in a and "DW_AT_high_pc" in a:
            lo = a["DW_AT_low_pc"].value
            hp = a["DW_AT_high_pc"]
            hi = hp.value if hp.form == "DW_FORM_addr" else lo + hp.value
            return [(lo & ~1, hi & ~1)]
        if "DW_AT_ranges" in a and rl is not None:
            out = []
            try:
                entries = rl.get_range_list_at_offset(a["DW_AT_ranges"].value, cu=die.cu)
            except Exception:
                return []
            b = base
            for e in entries:
                if hasattr(e, "base_address"):
                    b = e.base_address
                elif hasattr(e, "begin_offset"):
                    lo = e.begin_offset if getattr(e, "is_absolute", False) else b + e.begin_offset
                    hi = e.end_offset if getattr(e, "is_absolute", False) else b + e.end_offset
                    if hi > lo:
                        out.append((lo & ~1, hi & ~1))
            return out
        return []

    def nested_inlines(die):
        for c in die.iter_children():
            if c.tag == "DW_TAG_inlined_subroutine":
                yield c
            else:
                yield from nested_inlines(c)

    def span(ranges):
        return sum(hi - lo for lo, hi in ranges)

    inl = []
    for cu in cus:
        lp = lps[cu.cu_offset]
        paths = paths_by_cu[cu.cu_offset]
        top = cu.get_top_DIE()
        base = top.attributes["DW_AT_low_pc"].value if "DW_AT_low_pc" in top.attributes else 0
        for die in cu.iter_DIEs():
            a = die.attributes
            if die.tag == "DW_TAG_inlined_subroutine":
                r = ranges_of(die, base)
                incl = span(r)
                inner = sum(span(ranges_of(c, base)) for c in nested_inlines(die))
                cf = paths.get(a["DW_AT_call_file"].value) if "DW_AT_call_file" in a else None
                cl = a["DW_AT_call_line"].value if "DW_AT_call_line" in a else None
                origin = a.get("DW_AT_abstract_origin")
                name = name_of(die.get_DIE_from_attribute("DW_AT_abstract_origin")) if origin else None
                inl.append((name or "?", r, incl, max(0, incl - inner), cf, cl))
            elif die.tag == "DW_TAG_subprogram" and "DW_AT_low_pc" in a:
                by_addr.setdefault(a["DW_AT_low_pc"].value & ~1, decl(die))
            elif die.tag == "DW_TAG_variable" and "DW_AT_location" in a:
                loc = a["DW_AT_location"]
                v = loc.value
                if loc.form == "DW_FORM_exprloc" and isinstance(v, list) and len(v) == 5 and v[0] == 0x03:
                    by_addr.setdefault(int.from_bytes(bytes(v[1:5]), "little"), decl(die))
        if lp:
            prev = None
            for e in lp.get_entries():
                st = e.state
                if st is None:
                    continue
                if prev is not None and not prev.end_sequence and st.address > prev.address:
                    path = paths.get(prev.file)
                    if path:
                        rows.append((prev.address, st.address, path, prev.line))
                prev = st
    rows.sort()
    return by_addr, rows, inl


def attr_str(die, name):
    a = die.attributes.get(name)
    if a is None:
        return None
    v = a.value
    return v.decode(errors="replace") if isinstance(v, bytes) else str(v)


def file_paths(lp, comp_dir):
    """File index -> repo-relative path for a line program (DWARF 4 and 5)."""
    v5 = lp.header["version"] >= 5
    dirs = [d.decode(errors="replace") if isinstance(d, bytes) else d.name.decode(errors="replace") for d in lp.header["include_directory"]]
    out = {}
    for i, fe in enumerate(lp.header["file_entry"]):
        idx = i if v5 else i + 1
        name = fe.name.decode(errors="replace")
        di = fe.dir_index
        d = dirs[di] if v5 and di < len(dirs) else (dirs[di - 1] if not v5 and 0 < di <= len(dirs) else "")
        p = name if os.path.isabs(name) else os.path.join(d, name)
        if not os.path.isabs(p):
            p = os.path.join(comp_dir, p)
        out[idx] = clean_path(os.path.normpath(p))
    return out


BUILD_DIR = re.compile(r"^ports/[^/]+/build[^/]*/")


def clean_path(p):
    """Stable paths across builds: build dirs become <build>/, toolchain files <toolchain>/."""
    if p.startswith("./"):
        p = p[2:]
    p = BUILD_DIR.sub("<build>/", p)
    p = re.sub(r"^build[^/]*/", "<build>/", p)  # objects named in a map, relative to the port
    if os.path.isabs(p):
        # ESP-IDF and its components are built by CMake with absolute paths.
        m = re.search(r"/ports/([^/]+)/(build[^/]*/)?", p)
        if m:
            rest = p[m.end():]
            if m.group(2):
                return "<build>/" + rest
            return rest if rest.startswith("esp-idf/") else f"ports/{m.group(1)}/{rest}"
        parts = p.split("/")
        for marker in ("libgcc", "newlib", "include"):
            if marker in parts:
                return "<toolchain>/" + "/".join(parts[parts.index(marker):])
        return "<toolchain>/" + "/".join(parts[-2:])
    return p


# ---------------------------------------------------------------- queries


def open_db(path):
    if not os.path.exists(path):
        sys.exit(f"no database {path}. csnug db SPEC builds one and prints its path; csnug ls lists cached builds.")
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    return db


def emit(args, rows, fmt, total=None):
    if args.json:
        print(json.dumps(rows, separators=(",", ":")))
    else:
        for r in rows:
            print(fmt(r))
        more(len(rows), total)


def more(shown, total, indent=""):
    """Says that a listing was cut and how to see the rest (text output only)."""
    if total is not None and total > shown:
        print(f"{indent}[{shown} of {total} shown; -n {total} shows all]")


def find(db, name):
    """Symbol ids for a name: exact name, normalized name, then substring.
    Exits with status 1 when nothing matches, naming the closest symbols."""
    rows = db.execute("SELECT id FROM symbols WHERE name = ? OR norm = ? ORDER BY size DESC", (name, norm(name))).fetchall()
    if not rows:
        rows = db.execute("SELECT id, name FROM symbols WHERE name LIKE ? ORDER BY size DESC LIMIT 12", (f"%{name}%",)).fetchall()
        if len(rows) > 1:
            names = ", ".join(r[1] for r in rows[:8]) + (" ..." if len(rows) > 8 else "")
            print(f"[{name!r} is not a symbol; {len(rows)} contain it, using the largest: {names}]", file=sys.stderr)
        elif not rows:
            names = [r[0] for r in db.execute("SELECT DISTINCT name FROM symbols WHERE kind != 'anon'")]
            close = difflib.get_close_matches(name, names, n=5, cutoff=0.6)
            sys.exit(f"no symbol named {name!r} in this build"
                     + (f"; close: {', '.join(close)}" if close else "")
                     + ". A static function may be inlined into its callers; `top --file FILE` lists a file's symbols.")
    return [r[0] for r in rows]


def label(db, i):
    if i is None:
        return "[root]"
    r = db.execute("SELECT name, norm, kind FROM symbols WHERE id = ?", (i,)).fetchone()
    if r[2] != "anon":
        return r[0]
    return f"{r[0]} {r[1][6:-1]}" if r[1].startswith("[anon ") else f"{r[1][:-1]} {r[0][6:-1]}]"


def refs(args):
    db = open_db(args.db)
    out = []
    for i in find(db, args.name):
        callers = [
            {"name": label(db, s), "kind": k, "n": n, "size": z}
            for s, k, n, z in db.execute("SELECT e.src, e.kind, e.n, s.excl FROM edges e JOIN symbols s ON s.id = e.src WHERE e.dst = ? ORDER BY s.excl DESC", (i,))
        ]
        callees = [
            {"name": label(db, d), "kind": k, "n": n, "size": z}
            for d, k, n, z in db.execute("SELECT e.dst, e.kind, e.n, s.excl FROM edges e JOIN symbols s ON s.id = e.dst WHERE e.src = ? ORDER BY s.excl DESC", (i,))
        ]
        out.append({"name": label(db, i), "referenced_by": callers, "references": callees})
    if args.json:
        print(json.dumps(out, separators=(",", ":")))
        return
    for o in out:
        print(o["name"])
        print(f"  referenced by {len(o['referenced_by'])}:")
        for c in o["referenced_by"][: args.n]:
            print(f"    {c['kind']:4s} x{c['n']:<3d} {c['size']:6d}  {c['name']}")
        more(min(args.n, len(o["referenced_by"])), len(o["referenced_by"]), "    ")
        print(f"  references {len(o['references'])}:")
        for c in o["references"][: args.n]:
            print(f"    {c['kind']:4s} x{c['n']:<3d} {c['size']:6d}  {c['name']}")
        more(min(args.n, len(o["references"])), len(o["references"]), "    ")


def root_path(db, i):
    """Labels on the shortest reference chain from a root to symbol i."""
    prev = {i: None}
    frontier = [i]
    root = None
    while frontier and root is None:
        nxt = []
        for x in frontier:
            if db.execute("SELECT root FROM dom WHERE id = ?", (x,)).fetchone()[0]:
                root = x
                break
            for (s,) in db.execute("SELECT src FROM edges WHERE dst = ?", (x,)):
                if s not in prev:
                    prev[s] = x
                    nxt.append(s)
        frontier = nxt
    chain = []
    x = root
    while x is not None:
        chain.append(label(db, x))
        x = prev[x]
    return chain


def why(args):
    """Shortest reference chain from a root to the symbol, and its dominators."""
    db = open_db(args.db)
    out = []
    for i in find(db, args.name)[:1]:
        chain = root_path(db, i)
        doms = []
        x = db.execute("SELECT idom FROM dom WHERE id = ?", (i,)).fetchone()[0]
        while x is not None and len(doms) < 8:
            doms.append(label(db, x))
            x = db.execute("SELECT idom FROM dom WHERE id = ?", (x,)).fetchone()[0]
        nref = db.execute("SELECT COUNT(*) FROM edges WHERE dst = ?", (i,)).fetchone()[0]
        out.append({"name": label(db, i), "path_from_root": chain, "referenced_by": nref, "dominators": doms})
    if args.json:
        print(json.dumps(out, separators=(",", ":")))
        return
    for o in out:
        print(f"{o['name']}: referenced by {o['referenced_by']}")
        print("  path: " + " -> ".join(o["path_from_root"]))
        print("  dominated by: " + (" <- ".join(o["dominators"]) if o["dominators"] else "[root] only (kept alive by several paths)"))


def dominated(args):
    """What disappears with the symbol: its retained size and the symbols it dominates."""
    db = open_db(args.db)
    out = []
    for i in find(db, args.name)[:1]:
        ret = db.execute("SELECT retained FROM dom WHERE id = ?", (i,)).fetchone()[0]
        members = []
        stack = [i]
        while stack:
            x = stack.pop()
            members.append(x)
            stack.extend(c for (c,) in db.execute("SELECT id FROM dom WHERE idom = ?", (x,)))
        rows = [
            {"name": label(db, m), "size": z, "file": fl}
            for m, z, fl in (db.execute("SELECT id, excl, file FROM symbols WHERE id = ?", (m,)).fetchone() for m in members)
        ]
        rows.sort(key=lambda r: -r["size"])
        out.append({"name": label(db, i), "retained": ret, "count": len(rows), "members": rows})
    if args.json:
        print(json.dumps(out, separators=(",", ":")))
        return
    for o in out:
        print(f"{o['name']}: retained {o['retained']} B in {o['count']} symbols")
        for r in o["members"][: args.n]:
            print(f"  {r['size']:6d}  {r['name']}  [{r['file'] or '?'}]")
        more(min(args.n, o["count"]), o["count"], "  ")


DATA = os.path.expanduser(os.environ.get("CSNUG_DATA", "~/.local/share/circsnug"))
LOG = os.environ.get("CSNUG_LOG", os.path.join(DATA, "calibration.jsonl"))
# Measured results that ship with the tool; a user's own log adds to them.
SEED_LOG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "calibration.jsonl")
METHODS = ("retained", "config", "inline", "dupe", "refcost", "message", "flags", "manual")


LEDGER = os.environ.get("CSNUG_LEDGER", os.path.join(DATA, "leads.jsonl"))
STATUSES = ("open", "measured", "rejected", "done", "wontfix")
CLOSED = {"rejected", "done", "wontfix"}


def lead_id(method, key):
    """Stable id of a lead across builds: method and what it is about."""
    return method[0] + hashlib.sha1(f"{method}|{key}".encode()).hexdigest()[:6]


def ledger():
    """Latest record per lead id (leads.jsonl, append-only)."""
    state = {}
    if os.path.exists(LEDGER):
        for line in open(LEDGER, encoding="utf-8"):
            if line.strip():
                r = json.loads(line)
                state.setdefault(r["id"], {}).update(r)
    return state


def append_ledger(rec):
    rec = {"date": __import__("datetime").date.today().isoformat(), **rec}
    os.makedirs(os.path.dirname(LEDGER), exist_ok=True)
    with open(LEDGER, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")


def mark(args):
    rec = {"id": args.id, "status": args.status}
    for k in ("note", "pr", "what"):
        if getattr(args, k):
            rec[k] = getattr(args, k)
    append_ledger(rec)
    print(f"{args.id}: {args.status} -> {LEDGER}")


def ledger_cmd(args):
    for lid, r in sorted(ledger().items(), key=lambda kv: kv[1].get("date", "")):
        if args.all or r.get("status") != "open":
            res = f"{r['actual']:5d} B of {r.get('predicted', '?')}" if "actual" in r else ""
            print(f"{lid}  {r.get('status', '?'):8s} {r.get('date', '')}  {res:16s} {r.get('what') or r.get('change') or ''}"
                  + (f"  PR #{r['pr']}" if r.get("pr") else "") + (f"  ({r['note']})" if r.get("note") else ""))


def log_records():
    """Calibration records: the shipped seed, then the user's log (duplicates once)."""
    seen, out = set(), []
    for path in (SEED_LOG, LOG):
        if os.path.exists(path):
            for line in open(path, encoding="utf-8"):
                if line.strip() and line.strip() not in seen:
                    seen.add(line.strip())
                    out.append(json.loads(line))
    return out


def append_log(rec):
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    with open(LOG, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")


def measure(args):
    """Actual flash change between two databases, logged next to the prediction."""
    a, b = open_db(args.old), open_db(args.new)

    def meta(db):
        return {k: v for k, v in db.execute("SELECT key, value FROM meta")}

    ma, mb = meta(a), meta(b)
    actual = int(ma["flash_total"]) - int(mb["flash_total"])  # bytes saved, positive is smaller
    rec = {
        "date": __import__("datetime").date.today().isoformat(),
        "board": mb.get("board", "?"),
        "lang": mb.get("lang", "?"),
        "change": args.change,
        "method": args.method,
        "predicted": args.predicted,
        "actual": actual,
        "note": args.note or "",
    }
    if args.lead:
        rec["lead"] = args.lead
    if not args.dry_run:
        append_log(rec)
        if args.lead:
            append_ledger({"id": args.lead, "status": "measured" if actual > 8 else "rejected", "predicted": args.predicted,
                           "actual": actual, "change": args.change, "board": rec["board"], "lang": rec["lang"]})
    ratio = f", actual/predicted {actual / args.predicted:.2f}" if args.predicted else ""
    print(f"saved {actual} B (predicted {args.predicted}{ratio}) -> {'not logged' if args.dry_run else LOG}")


def log_cmd(args):
    if args.action == "add":
        append_log(
            {
                "date": __import__("datetime").date.today().isoformat(),
                "board": args.board,
                "lang": args.lang,
                "change": args.change,
                "method": args.method,
                "predicted": args.predicted,
                "actual": args.actual,
                "note": args.note or "",
            }
        )
        print(f"logged -> {LOG}")
        return
    recs = log_records()
    if args.json:
        print(json.dumps(recs, separators=(",", ":"), ensure_ascii=False))
        return
    for r in recs:
        print(f"{r['date']} {r['method']:9s} predicted {r['predicted']:6} actual {r['actual']:6}  {r['board']}/{r['lang']}  {r['change']}  {r['note']}")
    print("\nper method: actual/predicted (1.0 = exact; below 1 means the estimate was too optimistic)")
    by = collections.defaultdict(list)
    for r in recs:
        if r["predicted"]:
            by[r["method"]].append(r["actual"] / r["predicted"])
    for m, rs in by.items():
        rs.sort()
        print(f"  {m:9s} n={len(rs)}  median {rs[len(rs) // 2]:.2f}  range {rs[0]:.2f} .. {rs[-1]:.2f}")


def calibration():
    """Median actual/predicted per method from the calibration log."""
    by = collections.defaultdict(list)
    for r in log_records():
        if r.get("predicted"):
            by[r["method"]].append(r["actual"] / r["predicted"])
    return {m: sorted(v)[len(v) // 2] for m, v in by.items()}


def _collect(fn, db, **kw):
    """Rows a query command prints with --json."""
    import contextlib
    import io

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        fn(argparse.Namespace(db=db, json=True, **kw))
    return json.loads(buf.getvalue() or "[]")


def insights(args):
    """One ranked list from every analysis. Flash leads carry the analysis'
    own estimate and an expected value scaled by how that method did before
    (calibration log), so 'inline' leads sink and 'dupe' leads hold."""
    db = args.db
    cal = calibration()
    leads = []
    con = open_db(db)
    norms = dict(con.execute("SELECT id, norm FROM symbols"))

    def add(method, est, what, cmd, ids=(), key=None):
        f = cal.get(method, 1.0)
        # A stable id across builds: method and the normalized names involved.
        lid = lead_id(method, key or "|".join(sorted({norms[i] for i in ids})) or what)
        # A method that undershot before (factor > 1) is not promised more than its estimate.
        leads.append({"id": lid, "method": method, "estimate": est, "expected": round(est * min(f, 1.0)), "factor": round(f, 2), "what": what,
                      "next": f"csnug lead SPEC {lid}", "query": cmd, "ids": list(ids)})

    for d in _collect(dupes, db, min_size=12, n=60):
        if d["kind"] == "constants":
            continue
        names = ", ".join(m["name"] for m in d["members"][:3]) + (f" +{d['count'] - 3}" if d["count"] > 3 else "")
        kind = {"string": "repeated data", "masked-identical": "identical functions", "near": "near-identical functions",
                "similar": "similar functions"}.get(d["kind"], d["kind"])
        add("dupe", d["potential"], f"{kind}: {d['count']} x {d['size']} B: {names}", f"card {d['members'][0]['name']}",
            [m["id"] for m in d["members"]])
    for r in _collect(inlines, db, name=None, min_copies=2, n=40):
        if r["estimate"] > 0:
            ids = [c for (c,) in con.execute("SELECT DISTINCT container FROM inlines WHERE origin = ?", (r["origin"],))]
            add("inline", r["estimate"], f"{r['origin']} inlined {r['copies']}x in {r['containers']} functions", f"inlines --name {r['origin']}", ids, key=r["origin"])
    for r in _collect(refcost, db, by="name", min_targets=8, n=15):
        add("refcost", r["pool_bytes"], f"{r['words']} pool words to {r['targets']} objects like {r['group']}", "refcost", r["ids"], key=r["group"])
    seen, out_leads, hidden = set(), [], 0
    book = ledger()
    for lead in sorted(leads, key=lambda r: -r["expected"]):
        if lead["what"] in seen or lead["id"] in seen:  # one pair can be both "near" and "similar"
            continue
        seen.update((lead["what"], lead["id"]))
        rec = book.get(lead["id"])
        if rec:
            lead["status"] = rec.get("status")
            if "actual" in rec:
                lead["actual"] = rec["actual"]
            if rec.get("status") in CLOSED and not getattr(args, "all", False):
                hidden += 1
                continue
        out_leads.append(lead)
    ram_rows = [r for r in _collect(ram, db, mem="ram", by="symbol", section=None, n=12)["rows"] if r["size"] >= 512]
    sm = _collect(smells, db, only="slow,frames", all=False, n=200)
    slow = [r for r in sm.get("slow", []) if r["in_loop"]][:8]
    frames = [r for r in sm.get("frames", []) if r["frame"] >= 1024][:8]
    out = {"flash": out_leads[: args.n], "hidden_closed": hidden, "ram": ram_rows, "slow_in_loops": slow, "big_frames": frames, "calibration": cal}
    if args.json:
        print(json.dumps(out, separators=(",", ":")))
        return
    print("Flash leads (expected = estimate x median actual/predicted of the method so far, at most 1;\n"
          "details of one: csnug lead SPEC ID):")
    for r in out["flash"]:
        done = f" [{r['status']} {r['actual']} B]" if "actual" in r else (f" [{r['status']}]" if r.get("status") else "")
        print(f"  {r['id']}  {r['expected']:6d} exp {r['estimate']:6d} est  {r['method']:7s} {r['what'][:100]}{done}")
    if hidden:
        print(f"  ({hidden} rejected or done leads hidden: --all shows them, `ledger` lists them)")
    if ram_rows:
        print("\nLargest static RAM objects (512 B and up):")
        for r in ram_rows:
            print(f"  {r['size']:6d} B  {r['section']:10s} {r['name']}  [{r['file'] or '?'}]")
    if slow:
        print("\nLibrary arithmetic inside loops (smells --only slow):")
        for r in slow:
            print(f"  {r['calls']:3d}x {r['what']:16s} {r['function']}  {r['line']}")
    if frames:
        print("\nStack frames of 1 KB and more (smells --only frames):")
        for r in frames:
            print(f"  {r['frame']:6d} B  {r['name']}  [{r['file'] or '?'}]")


CALL_COST = 4  # bytes for a BL at each call site (argument setup is usually there anyway)


def inlines(args):
    """Functions inlined in several places. 'estimate' is what noinline might save:
    all inlined copies, minus one out-of-line copy (unless one exists already),
    minus a call per site. It is an estimate; verify with a build."""
    db = open_db(args.db)
    if args.name:
        rows = [
            {"container": label(db, c), "bytes": e, "incl": i, "call": f"{cf}:{cl}"}
            for c, e, i, cf, cl in db.execute(
                "SELECT container, excl, incl, call_file, call_line FROM inlines WHERE origin = ? ORDER BY excl DESC", (args.name,)
            )
        ]
        emit(args, rows, lambda r: f"  {r['bytes']:5d} B (incl. nested {r['incl']:5d})  in {r['container']}  from {r['call']}")
        return
    agg = []
    for origin, copies, containers, total, mx in db.execute(
        "SELECT origin, COUNT(*), COUNT(DISTINCT container), SUM(excl), MAX(excl) FROM inlines GROUP BY origin HAVING COUNT(*) >= ?",
        (args.min_copies,),
    ):
        outofline = db.execute("SELECT COALESCE(MAX(size), 0) FROM symbols WHERE norm = ? AND kind = 'func'", (origin,)).fetchone()[0]
        est = total - (0 if outofline else mx) - CALL_COST * copies
        if containers == 1 and not outofline:
            # All copies sit in one function (often nested inlining): taking
            # it out of line adds a body and saves nothing (supervisor_flash_init: 88 est, 0 actual).
            est = 0
        agg.append({"origin": origin, "copies": copies, "containers": containers, "bytes": total, "largest": mx, "out_of_line": outofline, "estimate": est})
    agg.sort(key=lambda r: -r["estimate"])
    emit(
        args,
        agg[: args.n],
        lambda r: f"{r['estimate']:6d} est  {r['bytes']:6d} B in {r['copies']:3d} copies ({r['containers']} functions), largest {r['largest']:4d}"
        f"{', out-of-line ' + str(r['out_of_line']) if r['out_of_line'] else ''}  {r['origin']}",
    )


def refcost(args):
    """Literal-pool words (4-byte addresses stored in code) per group of targets.
    Digits in names collapse into '#', so translation12 and translation345 are one
    group. Many words to many small objects hint at a cheaper reference scheme,
    such as an index instead of a pointer."""
    db = open_db(args.db)
    groups = collections.defaultdict(lambda: {"words": 0, "targets": set(), "funcs": set(), "target_bytes": 0})
    for src, dst, words, name, norm_, excl, f_ in db.execute(
        "SELECT l.src, l.dst, l.words, s.name, s.norm, s.excl, s.file FROM litrefs l JOIN symbols s ON s.id = l.dst"
    ):
        key = (re.sub(r"\d+", "#", norm_) if args.by == "name" else (f_ or "[unknown]"))
        g = groups[key]
        g["words"] += words
        if dst not in g["targets"]:
            g["target_bytes"] += excl
        g["targets"].add(dst)
        g["funcs"].add(src)
    rows = [
        {"group": k, "pool_bytes": 4 * g["words"], "words": g["words"], "targets": len(g["targets"]), "functions": len(g["funcs"]), "target_bytes": g["target_bytes"],
         "ids": sorted(g["targets"])}
        for k, g in groups.items()
        if len(g["targets"]) >= args.min_targets
    ]
    rows.sort(key=lambda r: -r["pool_bytes"])
    emit(
        args,
        rows[: args.n],
        lambda r: f"{r['pool_bytes']:6d} B in {r['words']:4d} pool words  -> {r['targets']:4d} targets ({r['target_bytes']} B) from {r['functions']:4d} functions  {r['group']}",
    )


def dupes(args):
    db = open_db(args.db)
    groups = collections.defaultdict(list)
    for g, kind, i, d in db.execute("SELECT grp, kind, id, differing FROM dupes"):
        groups[(g, kind)].append((i, d))
    out = []
    for (g, kind), members in groups.items():
        sizes = [db.execute("SELECT excl FROM symbols WHERE id = ?", (i,)).fetchone()[0] for i, _ in members]
        if max(sizes) < args.min_size:
            continue
        # 'similar' pairs: shared bytes is the upper bound of what one copy could save.
        if kind == "similar":
            saving = members[0][1]
        elif kind == "constants":
            saving = 0  # same code, but each copy points somewhere else
        else:
            saving = sum(sizes) - max(sizes)
        if kind == "similar":
            members = [(i, 0) for i, _ in members]
        out.append({"group": g, "kind": kind, "size": max(sizes), "count": len(members), "potential": saving,
                    "members": [{"name": label(db, i), "id": i, "differing_bytes": d} for i, d in members]})
    out.sort(key=lambda r: -r["potential"])
    if args.json:
        print(json.dumps(out[: args.n], separators=(",", ":")))
        return
    for o in out[: args.n]:
        names = ", ".join(m["name"] + (f" (~{m['differing_bytes']} B differ)" if m["differing_bytes"] else "") for m in o["members"][:6])
        more = f" +{o['count'] - 6} more" if o["count"] > 6 else ""
        print(f"{o['potential']:5d}  {o['kind']:16s} {o['count']} x {o['size']} B: {names}{more}")


def top(args):
    db = open_db(args.db)
    if args.retained:
        q = "SELECT s.id, s.name, d.retained AS size, s.kind, s.section, s.file, s.line FROM symbols s JOIN dom d ON d.id = s.id WHERE d.root = 0"
    else:
        q = "SELECT id, name, size, kind, section, file, line FROM symbols s WHERE 1"
    p = []
    if args.kind:
        q += " AND s.kind = ?"
        p.append(args.kind)
    if args.section:
        q += " AND s.section = ?"
        p.append(args.section)
    if args.file:
        q += " AND s.file LIKE ?"
        p.append(f"%{args.file}%")
    total = db.execute(f"SELECT COUNT(*) FROM ({q})", p).fetchone()[0]
    q += " ORDER BY size DESC LIMIT ?"
    p.append(args.n)
    rows = [dict(r) for r in db.execute(q, p)]
    for r in rows:
        if r["kind"] == "anon":
            r["name"] = label(db, r["id"])
        del r["id"]
    emit(args, rows, lambda r: f"{r['size']:7d}  {r['kind']:6s} {r['section'] or '?':8s} {r['name']}  [{r['file'] or '?'}{':' + str(r['line']) if r['line'] else ''}]", total)


def card(args):
    db = open_db(args.db)
    rows = db.execute("SELECT * FROM symbols WHERE name = ? OR norm = ? ORDER BY size DESC", (args.name, norm(args.name))).fetchall()
    if not rows:
        rows = db.execute("SELECT * FROM symbols WHERE name LIKE ? ORDER BY size DESC LIMIT 10", (f"%{args.name}%",)).fetchall()
    if not rows:
        find(db, args.name)  # exits, naming close symbols
    out = []
    for r in rows:
        d = dict(r)
        d["aliases"] = json.loads(d["aliases"])
        d["clones"] = [x[0] for x in db.execute("SELECT name FROM symbols WHERE norm = ? AND name != ?", (d["norm"], d["name"]))]
        g = db.execute("SELECT idom, retained, root, indeg FROM dom WHERE id = ?", (d["id"],)).fetchone()
        if g:
            d["retained"], d["root"], d["referenced_by"] = g["retained"], bool(g["root"]), g["indeg"]
            d["idom"] = label(db, g["idom"])
            d["references"] = db.execute("SELECT COUNT(*) FROM edges WHERE src = ?", (d["id"],)).fetchone()[0]
        out.append(d)
    emit(
        args,
        out,
        lambda d: f"{d['name']}\n  size {d['size']} B (exclusive {d['excl']}), {d['kind']}, {d['bind']}, {d['section']} @ 0x{d['addr']:08x}\n"
        f"  source {d['file'] or '?'}{':' + str(d['line']) if d['line'] else ''}\n"
        + (f"  retained {d['retained']} B; referenced by {d['referenced_by']}, references {d['references']}; "
           f"{'root' if d['root'] else 'immediate dominator ' + d['idom']}\n" if "retained" in d else "")
        + (f"  aliases {', '.join(d['aliases'])}\n" if d["aliases"] else "")
        + (f"  clones {', '.join(d['clones'])}\n" if d["clones"] else ""),
    )


def files(args):
    db = open_db(args.db)
    flash = [r[0] for r in db.execute("SELECT name FROM sections WHERE flash = 1")]
    acc = collections.Counter()
    if args.lines:
        for f_, b in db.execute("SELECT file, bytes FROM line_bytes"):
            acc[group_key(f_, args.by)] += b
    else:
        q = ",".join("?" * len(flash))
        for f_, b in db.execute(f"SELECT file, excl FROM symbols WHERE section IN ({q})", flash):
            acc[group_key(f_, args.by)] += b
        acc["[gaps]"] += db.execute(f"SELECT COALESCE(SUM(size),0) FROM gaps WHERE section IN ({q})", flash).fetchone()[0]
    rows = [{"name": k, "bytes": v} for k, v in acc.most_common(args.n)]
    emit(args, rows, lambda r: f"{r['bytes']:7d}  {r['name']}")


def group_key(path, by):
    if path is None:
        return "[unknown]"
    if by == "dir":
        return os.path.dirname(path) or "."
    return path


MEMS = ("flash", "ram", "iram", "dram", "rtc", "psram")


def mem_sections(db, mem):
    """Section names in the flash image (contents stored there, .data and ESP
    IRAM code included), in any RAM, or in one ESP region (iram, dram, ...)."""
    if mem == "flash":
        return [r[0] for r in db.execute("SELECT name FROM sections WHERE flash = 1")]
    if mem == "ram":
        return [r[0] for r in db.execute("SELECT name FROM sections WHERE region != 'flash'")]
    return [r[0] for r in db.execute("SELECT name FROM sections WHERE region = ?", (mem,))]


def regions(db):
    """Memory kinds present in this build, flash first."""
    present = {r[0] for r in db.execute("SELECT DISTINCT region FROM sections")}
    return ["flash"] + ([m for m in MEMS[2:] if m in present] if present & set(MEMS[2:]) else ["ram"])


def mem_total(db, mem):
    secs = mem_sections(db, mem)
    q = ",".join("?" * len(secs))
    return db.execute(f"SELECT COALESCE(SUM(size),0) FROM sections WHERE name IN ({q})", secs).fetchone()[0]


def load_sizes(db, by, mem="flash"):
    secs = mem_sections(db, mem)
    q = ",".join("?" * len(secs))
    acc = collections.Counter()
    members = collections.defaultdict(list)
    for name, n, f_, size in db.execute(f"SELECT name, norm, file, excl FROM symbols WHERE section IN ({q})", secs):
        key = n if by == "symbol" else group_key(f_, by)
        acc[key] += size
        members[key].append(name)
    acc["[gaps]"] += db.execute(f"SELECT COALESCE(SUM(size),0) FROM gaps WHERE section IN ({q})", secs).fetchone()[0]
    return acc, members


def diff_rows(a, b, by, mem, threshold):
    sa, ma = load_sizes(a, by, mem)
    sb, mb = load_sizes(b, by, mem)
    rows = []
    for k in set(sa) | set(sb):
        d = sb.get(k, 0) - sa.get(k, 0)
        if d:
            rows.append(
                {
                    "name": k,
                    "old": sa.get(k, 0),
                    "new": sb.get(k, 0),
                    "delta": d,
                    "status": "added" if k not in sa else "removed" if k not in sb else "changed",
                    "noise": abs(d) <= threshold,
                    "renamed": sorted(set(mb.get(k, [])) ^ set(ma.get(k, []))) if by == "symbol" else [],
                }
            )
    rows.sort(key=lambda r: -abs(r["delta"]))
    return rows


def ram(args):
    """RAM use: sections, then symbols or files. .data also costs its size in flash."""
    db = open_db(args.db)
    secs = mem_sections(db, args.mem)
    sec_rows = [dict(r) for r in db.execute("SELECT name, size, flash, region FROM sections ORDER BY addr")]
    sec_rows = [r for r in sec_rows if r["name"] in secs]
    if args.by == "symbol":
        q = ",".join("?" * len(secs))
        sql = f"SELECT id, name, excl AS size, kind, section, file, line FROM symbols WHERE section IN ({q})"
        p = list(secs)
        if args.section:
            sql += " AND section = ?"
            p.append(args.section)
        rows = [dict(r) for r in db.execute(sql + " ORDER BY excl DESC LIMIT ?", p + [args.n])]
    else:
        acc, _ = load_sizes(db, args.by, args.mem)
        rows = [{"name": k, "size": v} for k, v in acc.most_common(args.n)]
    if args.json:
        print(json.dumps({"sections": sec_rows, "rows": rows}, separators=(",", ":")))
        return
    for s in sec_rows:
        print(f"{s['size']:7d}  {s['region']:5s} {s['name']}" + ("  (contents also in flash)" if s["flash"] else ""))
    print(f"{sum(s['size'] for s in sec_rows):7d}  total")
    print()
    for r in rows:
        if args.by == "symbol":
            print(f"{r['size']:7d}  {r['section']:10s} {r['name']}  [{r['file'] or '?'}{':' + str(r['line']) if r['line'] else ''}]")
        else:
            print(f"{r['size']:7d}  {r['name']}")


SLOW_CALLS = [
    ("double", r"^__(aeabi_d(add|sub|rsub|mul|div|cmp\w*|2\w+)|(add|sub|mul|div)df3|(eq|ne|lt|le|gt|ge|un)df2|fix\w*df\w*|float\w*df|extendsfdf2|truncdfsf2)$"),
    ("float", r"^__(aeabi_f(add|sub|rsub|mul|div|cmp\w*|2\w+)|(add|sub|mul|div)sf3|(eq|ne|lt|le|gt|ge|un)sf2|fix\w*sf\w*|float\w*sf)$"),
    ("64-bit div", r"^__(aeabi_[lu]l?divmod|u?divdi3|u?moddi3|udivmoddi4)$"),
    ("64-bit mul/shift", r"^__(aeabi_l(mul|asr|lsl|lsr)|muldi3|ashldi3|ashrdi3|lshrdi3)$"),
    ("32-bit div", r"^__(aeabi_u?idiv(mod)?|u?divsi3|u?modsi3)$"),
]


def component(path):
    """Group name of a source path: ESP-IDF component, archive or top directory."""
    if not path:
        return "[unknown]"
    m = re.match(r"esp-idf/components/([^/]+)/", path)
    if m:
        return m.group(1)
    m = re.match(r"(?:.*/)?(lib[^/]+\.a)[/(]", path)
    if m:
        return m.group(1)
    return path.split("/")[0] if "/" in path else path


def xtensa_callx_check(db):
    """For Xtensa: a test whether the L32R at an address feeds a CALLX of the
    same register within a few instructions (a call), rather than passing a
    function's address on (a callback being registered). None elsewhere."""
    path = dict(db.execute("SELECT key, value FROM meta")).get("elf")
    if not path or not os.path.exists(path):  # the cache moved: the ELF sits next to the database
        here = db.execute("PRAGMA database_list").fetchone()[2]
        path = os.path.join(os.path.dirname(here), "fw.elf") if here else None
    if not path or not os.path.exists(path):
        return None
    from elftools.elf.elffile import ELFFile

    f = ELFFile(open(path, "rb"))
    if f["e_machine"] != "EM_XTENSA":
        return None
    img = image(f)

    def check(place):
        w = read_at(img, place, 3)
        if w is None or w & 0xF != 1:
            return False
        reg, p = (w >> 4) & 0xF, place + 3
        for _ in range(8):
            b0 = read_at(img, p, 1)
            if b0 is None:
                return False
            if 8 <= b0 & 0xF <= 13:  # narrow instruction
                p += 2
                continue
            w = read_at(img, p, 3)
            if w & 0xFF in (0xC0, 0xD0, 0xE0, 0xF0) and w >> 12 == 0:  # CALLXn: the first call decides
                return (w >> 8) & 0xF == reg
            if w & 0xF == 5:  # CALLn: the address goes to a function as an argument
                return False
            if w & 0xF == 1 and (w >> 4) & 0xF == reg:  # the register gets another literal first
                return False
            p += 3
        return False

    return check


def qstr_source(port_dir, name):
    """Source path of a genhdr/qstr/*.qstr file name: makeqstrdefs writes '/'
    as '__' and '..' as '@@', so '__init__.c' is ambiguous; the file system decides."""
    toks = name[: -len(".qstr")].replace("@@", "..").split("__")

    def walk(i, cur):
        if i == len(toks):
            return cur if os.path.isfile(os.path.join(port_dir, cur)) else None
        for sep in ("/", "__"):
            if sep == "/" and not os.path.isdir(os.path.join(port_dir, cur)):
                continue
            r = walk(i + 1, cur + sep + toks[i])
            if r:
                return r
        return None

    rel = walk(1, toks[0]) or "/".join(toks)
    return clean_path(os.path.relpath(os.path.normpath(os.path.join(port_dir, rel)), os.path.normpath(os.path.join(port_dir, "../.."))))


def qstrdump(args):
    """genhdr/qstr of a build -> file<TAB>Q|T<TAB>text lines (used by sg-build)."""
    out = []
    for n in sorted(os.listdir(args.qstr_dir)):
        if not n.endswith(".qstr"):
            continue
        f = qstr_source(args.port_dir, n)
        for line in open(os.path.join(args.qstr_dir, n), encoding="utf-8", errors="replace"):
            m = re.match(r'Q\((.*)\)$|TRANSLATE\("(.*)"\)$', line.strip())
            if m:
                out.append(f"{f}\t{'Q' if m.group(1) is not None else 'T'}\t{m.group(1) if m.group(1) is not None else m.group(2)}")
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write("\n".join(sorted(set(out))) + "\n")


def string_costs(db):
    """(users per string, bytes per string): a qstr costs its length + 3
    (hash, length, NUL); a message its length times the compression ratio of
    translation_blob over all message texts (approximate)."""
    users = collections.defaultdict(set)
    for f, k, t in db.execute("SELECT file, kind, text FROM strings"):
        users[(k, t)].add(f)
    msg_chars = sum(len(t) for k, t in users if k == "T")
    blob = (db.execute("SELECT SUM(excl) FROM symbols WHERE name = 'translation_blob'").fetchone()[0] or 0)
    ratio = blob / msg_chars if msg_chars else 0
    cost = {key: (len(key[1]) + 3 if key[0] == "Q" else round(len(key[1]) * ratio)) for key in users}
    return users, cost


def strings_with(db, i, users=None, cost=None):
    """Bytes of qstrs and messages that only files of code dominated by symbol
    i use: they go with it too, though the graph has no edge to them."""
    if users is None:
        users, cost = string_costs(db)
    ids, k = [i], 0
    kids = collections.defaultdict(list)
    for c, d in db.execute("SELECT id, idom FROM dom WHERE idom IS NOT NULL"):
        kids[d].append(c)
    while k < len(ids):
        ids.extend(kids[ids[k]])
        k += 1
    idset = set(ids)
    spans, mine, outside = [], set(), set()
    for j, a, sz, f in db.execute("SELECT id, addr, size, file FROM symbols"):
        if j in idset:
            spans.append((a & ~1, (a & ~1) + sz))
            mine.add(f)
        elif sz and f:
            outside.add(f)  # the file has a symbol that stays
    spans.sort()
    starts = [a for a, _ in spans]

    def covered(lo):
        k = bisect.bisect_right(starts, lo) - 1
        return k >= 0 and lo < spans[k][1]

    # and no code of the file (inlined elsewhere included) outside the set
    for lo, f in db.execute("SELECT lo, file FROM line_ranges"):
        if f in mine and f not in outside and not covered(lo):
            outside.add(f)
    inside = {f for f in mine if f and f not in outside}
    return sum(cost[key] for key, fs in users.items() if fs <= inside)


def strings_cmd(args):
    db = open_db(args.db)
    if not db.execute("SELECT COUNT(*) FROM strings").fetchone()[0]:
        sys.exit("no strings in this database (built before 2026-12-02 or without build.sh)")
    users, cost = string_costs(db)
    live = collections.Counter()
    for f, b in db.execute("SELECT file, SUM(excl) FROM symbols WHERE file IS NOT NULL GROUP BY file"):
        live[f] += b
    for f, b in db.execute("SELECT file, SUM(hi - lo) FROM line_ranges GROUP BY file"):
        live[f] += b
    if args.symbol:
        hits = find(db, args.symbol)
        if not hits:
            sys.exit(1)
        i = hits[0]
        ret = db.execute("SELECT retained FROM dom WHERE id = ?", (i,)).fetchone()[0]
        extra = strings_with(db, i, users, cost)
        print(f"{label(db, i)}: retained {ret} B + strings only its code uses {extra} B = {ret + extra} B")
        return
    dead = [(key, cost[key]) for key, fs in users.items() if all(live[f] == 0 for f in fs)]
    uniq = collections.Counter()
    for key, fs in users.items():
        if len(fs) == 1:
            uniq[next(iter(fs))] += cost[key]
    out = {"dead": [{"kind": k, "text": t, "bytes": b} for (k, t), b in dead], "unique_by_file": uniq.most_common(args.n)}
    if args.json:
        print(json.dumps(out, separators=(",", ":")))
        return
    print(f"Strings only files without linked code use ({sum(b for _, b in dead)} B):")
    for (k, t), b in sorted(dead, key=lambda x: -x[1])[: args.n]:
        print(f"  {b:5d} B  {k} {t[:80]}")
    print("\nStrings only one file uses (they go with that file's code):")
    for f, b in out["unique_by_file"]:
        print(f"  {b:5d} B  {f}")


def iram(args):
    """IRAM code that only code in flash calls directly (no address taken
    anywhere: no callback or ISR). Such a call runs with the
    flash cache on, so the function could live in flash too, unless it is
    there for speed or is also reached in a way the graph does not see (an
    ISR registered at run time, a pointer stored in RAM). A review list, not
    a saving: decide each by a build."""
    db = open_db(args.db)
    region = dict(db.execute("SELECT name, region FROM sections"))
    flash_code = {n for n, r in region.items() if r == "flash"}
    syms = {i: (n, k, sec, size, f) for i, n, k, sec, size, f in db.execute("SELECT id, name, kind, section, excl, file FROM symbols")}
    calls = set()
    callx = xtensa_callx_check(db)
    for place, src, dst, via in db.execute("SELECT place, src, dst, via FROM sites"):
        if via == "direct" or (callx and callx(place)):
            calls.add((src, dst))
    callers = collections.defaultdict(list)
    taken = set()  # address taken (a callback, an ISR registered at run time)
    for src, dst in db.execute("SELECT src, dst FROM edges"):
        callers[dst].append(src)
        if (src, dst) not in calls:
            taken.add(dst)
    rows = []
    for i, (n, k, sec, size, f) in syms.items():
        if k != "func" or region.get(sec) != "iram" or not callers[i] or i in taken:
            continue
        if all(syms[c][1] == "func" and syms[c][2] in flash_code for c in callers[i]):
            rows.append({"id": i, "name": n, "size": size, "file": f, "group": component(f), "callers": len(callers[i]),
                         "caller": syms[callers[i][0]][0]})
    groups = collections.Counter()
    for r in rows:
        groups[r["group"]] += r["size"]
    total_iram = mem_total(db, "iram")
    out = {"iram_total": total_iram, "candidates_bytes": sum(r["size"] for r in rows),
           "groups": groups.most_common(), "rows": sorted(rows, key=lambda r: -r["size"])[: args.n]}
    if args.json:
        print(json.dumps(out, separators=(",", ":")))
        return
    print(f"IRAM {total_iram} B; called only from flash code: {out['candidates_bytes']} B in {len(rows)} functions")
    print("  (review list: code that disables the flash cache while it runs, such as spi_flash, must stay in IRAM)")
    for g, b in out["groups"][:15]:
        print(f"  {b:7d} B  {g}")
    print()
    for r in out["rows"]:
        print(f"  {r['size']:6d} B  {r['name']}  <- {r['caller']}{' +' + str(r['callers'] - 1) if r['callers'] > 1 else ''}  [{r['file'] or '?'}]")


def smells(args):
    """Constructs worth a look for speed: library arithmetic at call sites
    (soft float, 64-bit, division without hardware), inside loops first;
    branchy functions; large stack frames; source lines that expand into the
    most code; recursion."""
    db = open_db(args.db)
    name = {i: (n, k, fl) for i, n, k, fl in db.execute("SELECT id, name, kind, file FROM symbols")}
    library = re.compile(r"^(<toolchain>/|lib/libm(_dbl)?/|esp-idf/components/newlib/)")
    loops = collections.defaultdict(list)
    for i, lo, hi in db.execute("SELECT id, lo, hi FROM loops"):
        loops[i].append((lo, hi))
    lr = db.execute("SELECT lo, hi, file, line FROM line_ranges ORDER BY lo").fetchall()
    lstarts = [r[0] for r in lr]

    def line_of(p):
        i = bisect.bisect_right(lstarts, p) - 1
        return f"{lr[i][2]}:{lr[i][3]}" if i >= 0 and p < lr[i][1] else "?"

    out = {}
    want = set(args.only.split(",")) if args.only else {"slow", "complex", "frames", "lines", "recursion"}
    if "slow" in want:
        cats = [(c, re.compile(rx)) for c, rx in SLOW_CALLS]
        agg = {}
        # One level up: a function its direct caller calls from inside a loop
        # (get_pixel from a per-pixel loop). Indirect calls are not seen.
        caller_loop = {}
        for p, src, dst in db.execute("SELECT place, src, dst FROM sites"):
            if src != dst and dst not in caller_loop and any(lo <= p <= hi for lo, hi in loops.get(src, ())):
                caller_loop[dst] = name[src][0]
        for p, src, dst in db.execute("SELECT place, src, dst FROM sites"):
            callee = name[dst][0].split(".")[0]
            cat = next((c for c, rx in cats if rx.match(callee)), None)
            if not cat or (not args.all and library.match(name[src][2] or "")):
                continue
            in_loop = any(lo <= p <= hi for lo, hi in loops.get(src, ()))
            key = (name[src][0], line_of(p), cat)
            a = agg.setdefault(key, {"function": key[0], "id": src, "line": key[1], "what": cat, "calls": 0, "in_loop": False,
                                     "caller_loop": caller_loop.get(src), "callees": set()})
            a["calls"] += 1
            a["in_loop"] |= in_loop
            a["callees"].add(callee)
        rows = sorted(agg.values(), key=lambda r: (-r["in_loop"], r["caller_loop"] is None, -r["calls"]))
        for r in rows:
            r["callees"] = sorted(r["callees"])
        out["slow"] = rows[: args.n]
    if "complex" in want:
        q = """SELECT s.name, s.size, s.file, c.insns, c.branches, c.loops, c.icalls FROM code c JOIN symbols s ON s.id = c.id
               ORDER BY c.branches DESC LIMIT ?"""
        out["complex"] = [dict(r) for r in db.execute(q, (args.n,))]
    if "frames" in want:
        q = "SELECT s.id, s.name, c.frame, s.file FROM code c JOIN symbols s ON s.id = c.id ORDER BY c.frame DESC LIMIT ?"
        out["frames"] = [dict(r) for r in db.execute(q, (args.n,))]
    if "lines" in want:
        acc = collections.Counter()
        for lo, hi, fl, ln in lr:
            acc[(fl, ln)] += hi - lo
        out["lines"] = [{"line": f"{fl}:{ln}", "bytes": b} for (fl, ln), b in acc.most_common(args.n)]
    if "recursion" in want:
        succ = collections.defaultdict(set)
        for src, dst in db.execute("SELECT DISTINCT src, dst FROM sites"):
            succ[src].add(dst)
        out["recursion"] = [[name[i][0] for i in c] for c in strongly_connected(succ) if len(c) > 1 or c[0] in succ[c[0]]][: args.n]
    if args.json:
        print(json.dumps(out, separators=(",", ":")))
        return
    if "slow" in out:
        print("Library arithmetic at call sites (in a loop first, then in a function its caller calls from a loop):")
        for r in out["slow"]:
            where = "LOOP " if r["in_loop"] else "     "
            up = f"  [called in a loop of {r['caller_loop']}]" if r["caller_loop"] else ""
            print(f"  {where}{r['calls']:3d}x {r['what']:16s} {r['function']}  {r['line']}  ({', '.join(r['callees'][:3])}){up}")
    if "complex" in out:
        print("\nMost conditional branches:")
        for r in out["complex"]:
            print(f"  {r['branches']:5d} br {r['loops']:3d} loops {r['size']:6d} B {r['icalls']:3d} indirect  {r['name']}  [{r['file'] or '?'}]")
    if "frames" in out:
        print("\nLargest stack frames:")
        for r in out["frames"]:
            print(f"  {r['frame']:6d} B  {r['name']}  [{r['file'] or '?'}]")
    if "lines" in out:
        print("\nSource lines that expand into the most code:")
        for r in out["lines"]:
            print(f"  {r['bytes']:6d} B  {r['line']}")
    if "recursion" in out:
        print("\nRecursion (functions that can call each other in a cycle):")
        for c in sorted(out["recursion"], key=len):
            print(f"  {len(c):3d}: " + ", ".join(sorted(c)[:6]) + (" ..." if len(c) > 6 else ""))


def strongly_connected(succ):
    """Strongly connected components (Tarjan, iterative)."""
    index, low, on, stack, comps = {}, {}, set(), [], []
    counter = 0
    for root in list(succ):
        if root in index:
            continue
        work = [(root, iter(succ[root]))]
        index[root] = low[root] = counter
        counter += 1
        stack.append(root)
        on.add(root)
        while work:
            v, it = work[-1]
            w = next(it, None)
            if w is not None:
                if w not in index:
                    index[w] = low[w] = counter
                    counter += 1
                    stack.append(w)
                    on.add(w)
                    work.append((w, iter(succ.get(w, ()))))
                elif w in on:
                    low[v] = min(low[v], index[w])
                continue
            work.pop()
            if work:
                low[work[-1][0]] = min(low[work[-1][0]], low[v])
            if low[v] == index[v]:
                comp = []
                while True:
                    x = stack.pop()
                    on.discard(x)
                    comp.append(x)
                    if x == v:
                        break
                comps.append(comp)
    return comps


def report(args):
    """Markdown size report for a change (old -> new build): totals, files and
    symbols over the threshold, and why the largest new symbols are linked."""
    a, b = open_db(args.old), open_db(args.new)
    meta = dict(b.execute("SELECT key, value FROM meta").fetchall())
    meta_a = dict(a.execute("SELECT key, value FROM meta").fetchall())
    t = args.threshold
    out = [f"### Size: {meta.get('board', '?')} ({meta.get('lang', '?')})"]
    if meta_a.get("ref") or meta.get("ref"):
        out.append(f"`{meta_a.get('ref', 'old')}` -> `{meta.get('ref', 'new')}`")
    out += ["", "| | old | new | change |", "|---|---:|---:|---:|"]
    mems = regions(b)
    for mem in mems:
        x, y = mem_total(a, mem), mem_total(b, mem)
        out.append(f"| {mem} | {x} | {y} | **{y - x:+d}** |")

    def table(title, rows, n):
        big = [r for r in rows if not r["noise"]]
        if not big:
            return
        rest = sum(r["delta"] for r in rows) - sum(r["delta"] for r in big[:n])
        out.extend(["", f"**{title}** (over ±{t} B)", "", "| change | old | new | |", "|---:|---:|---:|---|"])
        for r in big[:n]:
            st = f" *{r['status']}*" if r["status"] != "changed" else ""
            out.append(f"| {r['delta']:+d} | {r['old']} | {r['new']} | `{r['name']}`{st} |")
        if rest:
            out.append(f"| {rest:+d} | | | everything else |")

    def drop_moved_anon(rows):
        # An anonymous string whose text changed (the version string in every
        # build) shows up as one removed and one added row of the same size.
        removed = collections.Counter(r["old"] for r in rows if r["status"] == "removed" and r["name"].startswith("[anon "))
        keep, paired = [], collections.Counter()
        for r in rows:
            if r["status"] == "added" and r["name"].startswith("[anon ") and removed[r["new"]] > paired[r["new"]]:
                paired[r["new"]] += 1
                continue
            keep.append(r)
        out_rows = []
        for r in keep:
            if r["status"] == "removed" and r["name"].startswith("[anon ") and paired[r["old"]] > 0:
                paired[r["old"]] -= 1
                continue
            out_rows.append(r)
        return out_rows

    table("Flash by file", diff_rows(a, b, "file", "flash", t), args.n)
    sym_rows = drop_moved_anon(diff_rows(a, b, "symbol", "flash", t))
    table("Flash by symbol", sym_rows, args.n)
    for mem in mems[1:]:
        table(f"{mem.upper()} by symbol", diff_rows(a, b, "symbol", mem, t), args.n)

    added = [r for r in sym_rows if r["status"] == "added" and not r["noise"] and r["name"] != "[gaps]"][: args.why]
    if added:
        out.extend(["", "**Why the largest new symbols are linked**", ""])
        for r in added:
            ids = [i for (i,) in b.execute("SELECT id FROM symbols WHERE norm = ? ORDER BY size DESC LIMIT 1", (r["name"],))]
            path = root_path(b, ids[0]) if ids else []
            out.append(f"- `{r['name']}` {r['delta']:+d} B: " + (" -> ".join(path[-5:]) if path else "no path from a root"))
    print("\n".join(out))


def diff(args):
    a, b = open_db(args.old), open_db(args.new)
    total_a, total_b = mem_total(a, args.mem), mem_total(b, args.mem)
    rows = diff_rows(a, b, args.by, args.mem, args.threshold)
    big = [r for r in rows if not r["noise"]]
    small = [r for r in rows if r["noise"]]
    summary = {
        "mem": args.mem,
        "old_total": total_a,
        "new_total": total_b,
        "delta": total_b - total_a,
        "changed": len(rows),
        "over_threshold": len(big),
        "sum_over_threshold": sum(r["delta"] for r in big),
        "sum_noise": sum(r["delta"] for r in small),
    }
    if args.json:
        print(json.dumps({"summary": summary, "rows": rows[: args.n]}, separators=(",", ":")))
        return
    print(
        f"{args.mem} {total_a} -> {total_b} ({summary['delta']:+d} B); {len(rows)} {args.by}s changed, "
        f"{len(big)} over ±{args.threshold} B ({summary['sum_over_threshold']:+d} B), rest {summary['sum_noise']:+d} B"
    )
    for r in big[: args.n]:
        extra = f"  [{r['status']}]" if r["status"] != "changed" else ""
        ren = f"  clones: {', '.join(r['renamed'])}" if r["renamed"] else ""
        print(f"  {r['delta']:+6d}  {r['old']:6d} -> {r['new']:6d}  {r['name']}{extra}{ren}")
    if small:
        print(f"  ... {len(small)} within ±{args.threshold} B: " + ", ".join(f"{r['name']} {r['delta']:+d}" for r in small[:12]))


# ---------------------------------------------------------------- main


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("qstrdump", help="(build.sh) qstrs and messages per source file")
    p.add_argument("port_dir")
    p.add_argument("qstr_dir")
    p.add_argument("out")
    p.set_defaults(fn=qstrdump)
    p = sub.add_parser("strings", help="qstrs and messages: unused, per file, or what goes with a symbol")
    p.add_argument("db")
    p.add_argument("--symbol", help="retained size of a symbol plus the strings only its code uses")
    p.add_argument("-n", type=int, default=20)
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=strings_cmd)
    p = sub.add_parser("build")
    p.add_argument("elf")
    p.add_argument("--db", required=True)
    p.add_argument("--meta", nargs="*")
    p.set_defaults(fn=build)
    for name, fn in (("refs", refs), ("why", why), ("dominated", dominated)):
        p = sub.add_parser(name)
        p.add_argument("db")
        p.add_argument("name")
        p.add_argument("-n", type=int, default=25)
        p.add_argument("--json", action="store_true")
        p.set_defaults(fn=fn)
    p = sub.add_parser("measure", help="log actual saving between two databases next to a prediction")
    p.add_argument("old")
    p.add_argument("new")
    p.add_argument("--change", required=True)
    p.add_argument("--method", choices=METHODS, required=True)
    p.add_argument("--predicted", type=int, default=0, help="predicted bytes saved (positive = smaller)")
    p.add_argument("--note")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--lead", help="lead id from insights: the result goes to the ledger too")
    p.set_defaults(fn=measure)
    p = sub.add_parser("mark", help="set the status of a lead in the ledger (leads.jsonl)")
    p.add_argument("id")
    p.add_argument("status", choices=STATUSES)
    p.add_argument("--note")
    p.add_argument("--pr", type=int)
    p.add_argument("--what", help="what the lead is, for the listing")
    p.set_defaults(fn=mark)
    p = sub.add_parser("ledger", help="leads that were measured, rejected or done")
    p.add_argument("--all", action="store_true", help="open ones too")
    p.set_defaults(fn=ledger_cmd)
    p = sub.add_parser("log", help="show or add calibration records")
    p.add_argument("action", choices=("show", "add"), nargs="?", default="show")
    p.add_argument("--change")
    p.add_argument("--method", choices=METHODS)
    p.add_argument("--predicted", type=int, default=0)
    p.add_argument("--actual", type=int)
    p.add_argument("--board", default="feather_m0_express")
    p.add_argument("--lang", default="pt_BR")
    p.add_argument("--note")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=log_cmd)
    p = sub.add_parser("inlines")
    p.add_argument("db")
    p.add_argument("--name", help="list the call sites of one inlined function")
    p.add_argument("--min-copies", type=int, default=2)
    p.add_argument("-n", type=int, default=30)
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=inlines)
    p = sub.add_parser("refcost", help="literal-pool words per group of referenced objects")
    p.add_argument("db")
    p.add_argument("--by", choices=("name", "file"), default="name")
    p.add_argument("--min-targets", type=int, default=1)
    p.add_argument("-n", type=int, default=25)
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=refcost)
    p = sub.add_parser("dupes")
    p.add_argument("db")
    p.add_argument("--min-size", type=int, default=12)
    p.add_argument("-n", type=int, default=30)
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=dupes)
    p = sub.add_parser("top")
    p.add_argument("db")
    p.add_argument("-n", type=int, default=30)
    p.add_argument("--retained", action="store_true", help="sort by retained size (what goes if it goes)")
    p.add_argument("--kind", choices=("func", "object", "anon"))
    p.add_argument("--section")
    p.add_argument("--file")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=top)
    p = sub.add_parser("card")
    p.add_argument("db")
    p.add_argument("name")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=card)
    p = sub.add_parser("files")
    p.add_argument("db")
    p.add_argument("--by", choices=("file", "dir"), default="file")
    p.add_argument("-n", type=int, default=30)
    p.add_argument("--lines", action="store_true", help="attribute by line table (inlined code goes to its own file)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=files)
    p = sub.add_parser("diff")
    p.add_argument("old")
    p.add_argument("new")
    p.add_argument("--by", choices=("symbol", "file", "dir"), default="symbol")
    p.add_argument("--mem", choices=MEMS, default="flash")
    p.add_argument("--threshold", type=int, default=4)
    p.add_argument("-n", type=int, default=40)
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=diff)
    p = sub.add_parser("report", help="markdown size report for a change, e.g. a PR comment")
    p.add_argument("old")
    p.add_argument("new")
    p.add_argument("--threshold", type=int, default=8)
    p.add_argument("-n", type=int, default=12)
    p.add_argument("--why", type=int, default=5, help="explain this many of the largest new symbols")
    p.set_defaults(fn=report)
    p = sub.add_parser("smells", help="constructs worth a look for speed: library arithmetic in loops, branchy code, big frames, recursion")
    p.add_argument("db")
    p.add_argument("--only", help="comma list of slow,complex,frames,lines,recursion")
    p.add_argument("--all", action="store_true", help="include library arithmetic inside libm, libgcc and libc")
    p.add_argument("-n", type=int, default=25)
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=smells)
    p = sub.add_parser("ram", help="RAM use by section, symbol, file or directory")
    p.add_argument("db")
    p.add_argument("--mem", choices=MEMS[1:], default="ram", help="ram = all RAM; iram, dram, rtc, psram on ESP")
    p.add_argument("--by", choices=("symbol", "file", "dir"), default="symbol")
    p.add_argument("--section")
    p.add_argument("-n", type=int, default=30)
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=ram)
    p = sub.add_parser("iram", help="IRAM functions that only flash code calls (ESP review list)")
    p.add_argument("db")
    p.add_argument("-n", type=int, default=30)
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=iram)
    p = sub.add_parser("insights", help="ranked opportunities from every analysis, scaled by past accuracy")
    p.add_argument("db")
    p.add_argument("-n", type=int, default=30)
    p.add_argument("--json", action="store_true")
    p.add_argument("--all", action="store_true", help="also leads the ledger marks rejected or done")
    p.set_defaults(fn=insights)
    p = sub.add_parser("guide", help="which command answers which question")
    p.set_defaults(fn=guide)
    try:
        from circsnug import behave
    except ImportError:  # run as a script by build.sh
        import behave

    behave.add_parsers(sub)
    args = ap.parse_args(argv)
    return args.fn(args) or 0


GUIDE = """Question -> command (each takes a build, BOARD[:LANG][@REF], or a .db file)

Where does the flash go?
  top DB [--retained]            largest symbols; --retained: what goes with each one
  files DB --by dir              by directory (file attribution from DWARF and the map)
  ram DB [--mem iram|dram]       RAM, or one ESP region, by symbol/file/dir
  iram DB                        ESP: IRAM code only flash calls (could move)
  strings DB [--symbol X]        qstrs/messages per file; what goes with X
What could be saved?
  insights DB                    ranked leads from all analyses below (start here)
  csnug lead SPEC ID             one lead with source, callers, past results
  csnug flags SPEC               real price of each CIRCUITPY_* flag (builds)
  dupes DB                       identical/near/similar functions, repeated data
  inlines DB                     functions inlined many times (estimate x0.06, see log)
  refcost DB                     literal-pool words per target group (ARM)
  dominated DB NAME              everything that would go with NAME
Why is something in the firmware?
  why DB NAME                    shortest chain from a root, and its dominators
  refs DB NAME                   who references it, what it references
  card DB NAME                   one symbol: size, source, retained, clones
What is slow or risky?
  smells DB                      library arithmetic in loops, branchy code, big
                                 stack frames, code-heavy lines, recursion
What may the code do? (from the call graph; pointer calls count as unknown)
  raises DB [--file F | --name N] which functions may raise a Python exception, and how
  context DB                     interrupts, background callbacks, tasks that reach the
                                 Python heap, an exception or Python code
  locks DB                       a lock held over a call that may raise, with no cleanup
  addr DB ADDRESS...             function, line and callers of addresses from a crash
What did a change do?
  diff OLD NEW [--by file] [--mem ram]
  report OLD NEW                 markdown for a PR comment
  csnug pr N BOARD[:LANG]           the same for a pull request, built for you
  measure OLD NEW --change .. --method .. --predicted N   log prediction vs result
  log                            past predictions vs results, per method
  csnug matrix SET [OLD [NEW]]   one change on a set of boards (sets.json)
  csnug try BOARD ID...          build a lead, measure it, record it, revert
  csnug ledger / mark ID STATUS  leads measured, rejected or done
  csnug common                   leads shared by several cached builds
Seeing it
  csnug viz SPEC [--diff OLD]       interactive HTML: treemap, symbol details, diff
  csnug profile SPEC [-o F]         built-in names, modules, structure sizes (JSON)

Trust: sizes and diffs are exact; retained is exact for the graph but code
behind #if elsewhere is not in it; inline estimates are rough (log shows the
factor); every saving is confirmed by a normal build before a PR."""


def guide(args):
    print(GUIDE)


if __name__ == "__main__":
    sys.exit(main())
