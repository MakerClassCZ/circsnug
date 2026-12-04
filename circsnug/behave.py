"""What the code of a build may do, read from its call graph: raise a Python exception,
allocate on the Python heap or call Python code, from where; locks held over a call that
may raise; and which source line an address from a crash is.

A function "may raise" when a chain of direct calls reaches nlr_jump. Calls through a
pointer (type slots, callbacks) cannot be followed in machine code, so a function that
makes one and reaches nlr_jump no other way is "unknown", never "never". Results are for
this build: what the compiler inlined differs between boards.
"""
import bisect
import collections
import json
import re
import sys

try:
    from circsnug import graph
except ImportError:  # graph.py run as a script
    import graph

RAISE = ("nlr_jump",)
ALLOC = ("gc_alloc", "gc_realloc")
CALL_PY = ("mp_call_function_n_kw", "mp_call_method_n_kw", "mp_execute_bytecode")
CATCH = ("nlr_push", "nlr_push_tail")
CLEANUP = ("nlr_push_jump_callback",)
LOCK = re.compile(r"(^|_)(lock|lock_with_cleanup|acquire|take|enter_critical|semaphore_take)$")
UNLOCK = re.compile(r"(^|_)(unlock|unlock_with_cleanup|release|give|exit_critical|semaphore_give)$")
# Entry points that do not run in a Python frame, by name.
ISR = re.compile(r"(_IRQHandler|_Handler|_isr|_irq_handler|_interrupt_handler|IRQHandler)$")
BACKGROUND_ADD = ("background_callback_add", "background_callback_add_core")
# Functions that reset the board or stop it: what they call never returns to the caller.
STOP = ("reset_into_safe_mode", "reset_cpu", "reset_to_bootloader", "reset", "NVIC_SystemReset",
        "esp_restart", "abort", "__fatal_error", "nlr_jump_fail", "__assert_func")
# The collector runs C finalisers, not Python code.
NOT_PYTHON = ("gc_collect", "gc_collect_end", "gc_sweep", "gc_sweep_all", "gc_alloc", "gc_realloc")
TASK_ADD = ("xTaskCreatePinnedToCore", "xTaskCreate", "xTaskCreateStatic", "xTaskCreateStaticPinnedToCore")


class Graph:
    """Direct calls between functions of one database."""

    def __init__(self, db):
        self.db = db
        self.sym = {r["id"]: r for r in db.execute("SELECT id, name, kind, file, line, addr, size FROM symbols")}
        self.by_name = collections.defaultdict(list)
        for i, r in self.sym.items():
            self.by_name[r["name"]].append(i)
        self.calls = collections.defaultdict(set)
        self.callers = collections.defaultdict(set)
        for s, d in db.execute("SELECT src, dst FROM edges WHERE kind = 'call' UNION SELECT src, dst FROM sites"):
            if s != d:
                self.calls[s].add(d)
                self.callers[d].add(s)
        self.refs = collections.defaultdict(set)
        for s, d in db.execute("SELECT src, dst FROM edges WHERE kind = 'ref'"):
            self.refs[s].add(d)
        self.icalls = {i: n for i, n in db.execute("SELECT id, icalls FROM code") if n}
        self.sites = collections.defaultdict(list)  # caller -> [(place, callee)]
        for p, s, d in db.execute("SELECT place, src, dst FROM sites"):
            self.sites[s].append((p, d))

    def ids(self, names):
        return {i for n in names for i in self.by_name.get(n, [])}

    def name(self, i):
        return self.sym[i]["name"]

    def where(self, i):
        r = self.sym[i]
        return f"{r['file'] or '?'}{':' + str(r['line']) if r['line'] else ''}"

    def reach(self, sinks, stop=()):
        """Everything that reaches a sink by direct calls -> the next step toward it.
        A path does not go through a function in stop (one that resets the board)."""
        stop = self.ids(STOP + tuple(stop))
        nxt = {i: None for i in sinks}
        todo = collections.deque(sinks)
        while todo:
            x = todo.popleft()
            for c in self.callers[x]:
                if c not in nxt and c not in stop:
                    nxt[c] = x
                    todo.append(c)
        return nxt

    def path(self, i, nxt, limit=10):
        out = []
        while i is not None and len(out) < limit:
            out.append(self.name(i))
            i = nxt[i]
        return out

    def classify(self, sinks, stop=()):
        """(status function, path function) for reaching sinks: 'yes', 'unknown' or 'no'."""
        yes = self.reach(sinks, stop)
        # A function in stop ends a path, its own pointer calls included.
        stopped = self.ids(STOP + tuple(stop))
        unk = self.reach({i for i in self.icalls if i not in yes and i not in stopped}, stop)

        def status(i):
            return "yes" if i in yes else "unknown" if i in unk else "no"

        def path(i):
            return self.path(i, yes) if i in yes else self.path(i, unk) if i in unk else []

        return status, path

    def funcs(self, pattern=None):
        out = [i for i, r in self.sym.items() if r["kind"] == "func"]
        if pattern:
            out = [i for i in out if pattern in (self.sym[i]["file"] or "") or pattern in self.sym[i]["name"]]
        return sorted(out, key=lambda i: ((self.sym[i]["file"] or ""), self.sym[i]["name"]))


WORD = {"yes": "may raise", "unknown": "unknown", "no": "never"}


def raises(args):
    """Which functions may raise a Python exception, and the call chain to it."""
    g = Graph(graph.open_db(args.db))
    sinks = g.ids(RAISE)
    if not sinks:
        sys.exit("no nlr_jump in this build, so nothing can raise (or it was inlined everywhere)")
    status, path = g.classify(sinks)
    catches = set().union(set(), *(g.callers[i] for i in g.ids(CATCH)))
    if args.name:
        rows = [i for i in graph.find(g.db, args.name)]
    else:
        rows = g.funcs(args.file)
        if args.only:
            rows = [i for i in rows if WORD[status(i)] == args.only]
    out = [{"function": g.name(i), "where": g.where(i), "status": WORD[status(i)], "catches": i in catches,
            "via": path(i)[1:]} for i in rows]
    counts = collections.Counter(o["status"] for o in out)
    if args.json:
        print(json.dumps({"counts": counts, "functions": out[: args.n]}, separators=(",", ":")))
        return
    print(f"{len(out)} functions: " + ", ".join(f"{k} {v}" for k, v in counts.most_common())
          + "  (unknown: calls through a pointer, which a binary cannot follow)")
    for o in out[: args.n]:
        via = " > ".join(o["via"][:6]) + (" ..." if len(o["via"]) > 6 else "")
        print(f"  {o['status']:9s} {'catches ' if o['catches'] else '':8s}{o['function']}  [{o['where']}]" + (f"\n      via {via}" if via else ""))
    graph.more(min(args.n, len(out)), len(out), "  ")


def context(args):
    """Code that does not run in a Python frame (interrupts, background callbacks, tasks) and
    what it reaches that needs one: the Python heap, an exception, Python code."""
    g = Graph(graph.open_db(args.db))
    entries = {}
    for i in g.funcs():
        if ISR.search(g.name(i)) and g.name(i) != "Reset_Handler":
            entries[i] = "interrupt"
    # The function handed to background_callback_add or xTaskCreate is an address the caller
    # loads. A large caller (main, with code inlined into it) loads addresses for other reasons
    # too, so only small callers that load a few count.
    for kind, adders in (("background", BACKGROUND_ADD), ("task", TASK_ADD)):
        for c in set().union(set(), *(g.callers[a] for a in g.ids(adders))):
            loaded = [t for t in g.refs[c] if g.sym[t]["kind"] == "func"]
            if len(loaded) <= 3 and g.sym[c]["size"] <= 400:
                for t in loaded:
                    entries.setdefault(t, kind)
    for n in args.entry or []:
        for i in graph.find(g.db, n):
            entries[i] = "given"
    checks = [(what, g.classify(g.ids(names), stop)) for what, names, stop in
              (("heap", ALLOC, ()), ("raise", RAISE, ()), ("python", CALL_PY, NOT_PYTHON))]
    out, unknown_only = [], 0
    for i, kind in sorted(entries.items(), key=lambda x: (x[1], g.name(x[0]))):
        found = {}
        for what, (status, path) in checks:
            s = status(i)
            if s != "no":
                found[what] = {"status": s, "via": path(i)[1:]}
        definite = any(r["status"] == "yes" for r in found.values())
        if definite or args.all or (found and args.unknown):
            out.append({"entry": g.name(i), "kind": kind, "where": g.where(i), "reaches": found})
        elif found:
            unknown_only += 1
    if args.json:
        print(json.dumps({"entries": len(entries), "unknown_only": unknown_only, "flagged": out[: args.n]}, separators=(",", ":")))
        return
    print(f"{len(entries)} entry points outside the VM (interrupt handlers by name, functions handed to "
          f"{BACKGROUND_ADD[0]} or xTaskCreate). {len(out)} reach the Python heap, an exception or Python code "
          f"by direct calls; {unknown_only} more only through a pointer call (--unknown lists them).")
    print("An interrupt must reach none of them. A background callback or task must not raise; check heap and Python by hand.")
    for o in out[: args.n]:
        print(f"  {o['kind']:10s} {o['entry']}  [{o['where']}]")
        for what, r in o["reaches"].items():
            tag = "may" if r["status"] == "yes" else "unknown (pointer call)"
            print(f"      {what:6s} {tag}: " + " > ".join(r["via"][:6]) + (" ..." if len(r["via"]) > 6 else ""))
    graph.more(min(args.n, len(out)), len(out), "  ")


def locks(args):
    """Functions that hold a lock over a call that may raise with no cleanup registered:
    an exception would leave the lock taken. Call sites are ordered by address, which is
    the order of the code in straight-line functions; check the source before changing it."""
    g = Graph(graph.open_db(args.db))
    status, path = g.classify(g.ids(RAISE))
    cleanup = g.ids(CLEANUP) | g.ids(CATCH)
    out = []
    for i in g.funcs(args.file):
        s = sorted(g.sites[i])
        takes = [(p, d) for p, d in s if LOCK.search(g.name(d)) and not UNLOCK.search(g.name(d))]
        if not takes:
            continue
        for p0, lock in takes:
            # The lock helper itself may register cleanup (a *_with_cleanup function).
            if status(lock) == "no" and g.calls[lock] & g.ids(CLEANUP):
                continue
            gives = [p for p, d in s if p > p0 and UNLOCK.search(g.name(d))]
            end = gives[0] if gives else None
            inside = [(p, d) for p, d in s if p > p0 and (end is None or p < end)]
            if any(d in cleanup for _, d in inside):
                continue
            risky = [(p, d) for p, d in inside if status(d) == "yes" and d != lock]
            if risky:
                out.append({"function": g.name(i), "where": g.where(i), "lock": g.name(lock),
                            "released": end is not None,
                            "calls": [{"callee": g.name(d), "via": path(d)[1:5]} for _, d in risky]})
    if args.json:
        print(json.dumps(out[: args.n], separators=(",", ":")))
        return
    print(f"{len(out)} places to check: a lock is taken, then a call that may raise, with no cleanup registered.")
    print("Machine code does not tell branches apart: the call may be on the path where taking the lock failed,")
    print("or the lock may be meant to outlive the function (a file that holds it until closed). Read the source.")
    for o in out[: args.n]:
        print(f"  {o['function']}  [{o['where']}]  takes {o['lock']}" + ("" if o["released"] else " (no release after it in this function)"))
        for c in o["calls"][:4]:
            print(f"      {c['callee']}" + (f" > {' > '.join(c['via'])}" if c["via"] else ""))
    graph.more(min(args.n, len(out)), len(out), "  ")


def addr(args):
    """Source of addresses from a crash (hard fault, an ESP backtrace): function, offset,
    file and line, and whether that function may raise."""
    db = graph.open_db(args.db)
    g = Graph(db)
    status, _ = g.classify(g.ids(RAISE))
    funcs = sorted((r["addr"], r["size"], i) for i, r in g.sym.items() if r["kind"] == "func")
    starts = [a for a, _, _ in funcs]
    lines = db.execute("SELECT lo, hi, file, line FROM line_ranges ORDER BY lo").fetchall()
    lstarts = [r[0] for r in lines]
    vals = []
    for t in args.address:
        for m in re.finditer(r"0x[0-9a-fA-F]+", t):  # "0x4200abcd:0x3fc9..." pairs: PC first
            vals.append(int(m.group(0), 16))
            if ":" in t:
                break
    out = []
    for a in vals:
        k = bisect.bisect_right(starts, a & ~1) - 1
        row = {"address": f"0x{a:08x}", "function": None}
        if k >= 0 and funcs[k][0] <= (a & ~1) < funcs[k][0] + funcs[k][1]:
            i = funcs[k][2]
            row.update({"function": g.name(i), "offset": (a & ~1) - funcs[k][0], "raises": WORD[status(i)],
                        "callers": sorted(g.name(c) for c in g.callers[i])[:6]})
            j = bisect.bisect_right(lstarts, a & ~1) - 1
            if j >= 0 and lines[j][0] <= (a & ~1) < lines[j][1]:
                row["line"] = f"{lines[j][2]}:{lines[j][3]}"
        out.append(row)
    if args.json:
        print(json.dumps(out, separators=(",", ":")))
        return
    for r in out:
        if not r["function"]:
            print(f"{r['address']}  not in a function of this build (another build, ROM, or data)")
            continue
        print(f"{r['address']}  {r['function']}+{r['offset']}  {r.get('line', '?')}  ({r['raises']})")
        if r["callers"]:
            print(f"    called by: {', '.join(r['callers'])}")
    if out:
        print("A backtrace address is where the call returns to: the call is on the line before it.")


def protos(args):
    """Constant tables of function pointers (protocols) and the function in each field."""
    try:
        from circsnug import proto
    except ImportError:
        import proto
    db = graph.open_db(args.db)
    rows = [r for r in proto.slots(db) if not args.type or args.type in json.loads(r[1])]
    tables = collections.OrderedDict()
    for t, _, tbl, addr, field, impl, _ in rows:
        tables.setdefault((t, tbl, addr), []).append((field, impl))
    if args.json:
        print(json.dumps([{"type": t, "table": tbl, "slots": dict(s)} for (t, tbl, _), s in tables.items()],
                         separators=(",", ":")))
        return
    if not tables:
        print(f"no table of {args.type} in this build" if args.type else "no tables of function pointers")
        return
    for (t, tbl, addr), s in list(tables.items())[: args.n]:
        print(f"{t}  {tbl}  0x{addr:08x}")
        for field, impl in s:
            print(f"    {field:24s} {impl or '-'}")
    graph.more(min(args.n, len(tables)), len(tables), "  ")


def noraise(args):
    """Check the noraise notes in the source (or one protocol field): no function they name
    may raise. Exit status 1 if one may."""
    try:
        from circsnug import proto
    except ImportError:
        import proto
    db = graph.open_db(args.db)
    try:
        elf = db.execute("SELECT value FROM meta WHERE key = 'elf'").fetchone()
        assume = [w for k, w in proto.notes(elf[0]) if k == "assume-noraise"] if elf else []
        assume += args.assume or []
        if args.field:
            rows = [dict(r, note=args.field) for r in proto.check(db, args.field, assume)]
        else:
            rows = proto.check_notes(db, extra_assume=args.assume or [])
    except ValueError as e:
        sys.exit(f"csnug noraise: {e}")
    if args.json:
        print(json.dumps({"assumed": assume, "checked": rows}, separators=(",", ":")))
    elif not rows:
        print(f"no noraise notes in this build (section {proto.NOTES_SECTION}); "
              "check one field with --field TYPE.FIELD")
    else:
        counts = collections.Counter(r["status"] for r in rows)
        print(f"{len(rows)} checked: " + ", ".join(f"{k} {v}" for k, v in counts.most_common()))
        if assume:
            print("assumed never to raise (not checked): " + ", ".join(assume))
        order = {"may raise": 0, "unknown": 1, "not in the graph": 2, "not in this build": 3,
                 "never": 4, "not implemented": 5}
        for r in sorted(rows, key=lambda r: (order.get(r["status"], 9), r["note"], r["table"] or "")):
            what = r["impl"] or r["table"]
            if r["table"] and r["impl"]:
                what += f"  in {r['table']}"
            print(f"  {r['status']:17s} {r['note']}: {what}" + (f"  [{r['where']}]" if r["where"] else ""))
            if r["via"]:
                print("      via " + " > ".join(r["via"][:6]) + (" ..." if len(r["via"]) > 6 else ""))
        if counts["unknown"]:
            print("unknown: reaches a call through a pointer; not proven either way.")
    if any(r["status"] == "may raise" for r in rows):
        sys.exit(1)


def add_parsers(sub):
    p = sub.add_parser("protos", help="tables of function pointers (protocols) and the function in each field")
    p.add_argument("db")
    p.add_argument("--type", help="only tables of this struct (typedef or tag), e.g. lvgl_protocol_t")
    p.add_argument("-n", type=int, default=40)
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=protos)
    p = sub.add_parser("noraise", help="check the noraise notes in the source, or one protocol field (exit 1 if one may raise)")
    p.add_argument("db")
    p.add_argument("--field", help="only this TYPE.FIELD, e.g. lvgl_protocol_t.detach, noted or not")
    p.add_argument("--assume", action="append", metavar="FUNC",
                   help="take FUNC as never raising, like an assume-noraise note (repeatable)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=noraise)
    p = sub.add_parser("raises", help="which functions may raise a Python exception, and how")
    p.add_argument("db")
    p.add_argument("--file", help="functions whose file or name contains this")
    p.add_argument("--name", help="one function")
    p.add_argument("--only", choices=("may raise", "unknown", "never"))
    p.add_argument("-n", type=int, default=40)
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=raises)
    p = sub.add_parser("context", help="interrupts, background callbacks and tasks that reach the Python heap, an exception or Python code")
    p.add_argument("db")
    p.add_argument("--entry", nargs="*", help="more entry points by name")
    p.add_argument("--all", action="store_true", help="also entry points that reach none")
    p.add_argument("--unknown", action="store_true", help="also entry points that reach them only through a pointer call")
    p.add_argument("-n", type=int, default=30)
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=context)
    p = sub.add_parser("locks", help="a lock held over a call that may raise, with no cleanup")
    p.add_argument("db")
    p.add_argument("--file")
    p.add_argument("-n", type=int, default=30)
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=locks)
    p = sub.add_parser("addr", help="function, source line and callers of addresses from a crash")
    p.add_argument("db")
    p.add_argument("address", nargs="+")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=addr)
