"""csnug lead SPEC ID [--json]: one lead from `insights` with what is needed to
judge it in one call: its members (size, retained, source), the source of
each function at the build's commit, bytes per source line, what is inlined
into it, its callers, a diff between duplicate members, and how the method
did before (calibration log)."""
import bisect
import collections
import difflib
import json
import os
import re
import subprocess
import sys

from circsnug import graph as sizegraph

MEMBERS = 6
SNIPPET = 60


def git(*args):
    from circsnug import cli as sg

    r = subprocess.run(["git", "-C", sg.WORKTREE, *args], capture_output=True, text=True, encoding="utf-8", errors="replace")
    return r.stdout if not r.returncode else None


def source_file(path, commit):
    """Text of a source file at the build's commit: from git for the main
    repo, from the submodule at its recorded commit, else the worktree."""
    from circsnug import cli as sg

    if not path or path[0] in "<[":
        return None, None
    if path.startswith("esp-idf/"):
        path = "ports/espressif/" + path
    if commit:
        text = git("show", f"{commit}:{path}")
        if text is not None:
            return text, "commit"
        parts = path.split("/")
        for k in range(len(parts) - 1, 0, -1):
            sub = "/".join(parts[:k])
            tree = (git("ls-tree", commit, sub) or "").split()
            if len(tree) >= 3 and tree[1] == "commit":
                r = subprocess.run(["git", "-C", os.path.join(sg.WORKTREE, sub), "show", f"{tree[2]}:{'/'.join(parts[k:])}"],
                                   capture_output=True, text=True, encoding="utf-8", errors="replace")
                if not r.returncode:
                    return r.stdout, "submodule commit"
                break
    full = os.path.join(sg.WORKTREE, path)
    if os.path.exists(full):
        return open(full, encoding="utf-8", errors="replace").read(), "worktree (may differ from the build)"
    return None, None


def function_text(text, line):
    """The function starting at a declaration line, up to its closing brace."""
    lines = text.splitlines()
    if not line or line > len(lines):
        return None
    start = line - 1
    out, depth, opened = [], 0, False
    for k in range(start, min(len(lines), start + SNIPPET)):
        if not opened and k > start and not lines[k].strip():
            break  # a macro use or a declaration without a body here
        out.append(f"{k + 1:5d}  {lines[k]}")
        depth += lines[k].count("{") - lines[k].count("}")
        opened |= "{" in lines[k]
        if opened and depth <= 0:
            break
    return "\n".join(out)


def build_files(db):
    """Source paths that are part of a build."""
    return {f for (f,) in db.execute("SELECT DISTINCT file FROM line_ranges UNION SELECT DISTINCT file FROM symbols") if f}


def find_definition(name, commit=None, files=None):
    """file:line of a function definition by name (for functions that were
    inlined everywhere and have no symbol). Searches the commit, or the
    worktree with its submodules when commit is None; with `files`, only a
    definition in a file of the build counts (several ports define the same
    function)."""
    pattern = rf"^[A-Za-z_].*\b{re.escape(name)}\s*\("
    # git grep at a commit prefixes "commit:"; the worktree run reaches submodules
    runs = [(["grep", "-n", "-E", pattern, commit, "--", "*.c", "*.h"], 1)] if commit else []
    runs.append((["grep", "--recurse-submodules", "-n", "-E", pattern, "--", "*.c", "*.h"], 0))
    for args, skip in runs:
        for h in (git(*args) or "").splitlines():
            parts = h.split(":", 2 + skip)[skip:]
            if len(parts) != 3:
                continue
            path, line, text = parts
            if text.rstrip().endswith(";") or (files is not None and path not in files):
                continue
            return path, int(line)
    return None, None


def lead(db_path, lid, as_json=False):
    db = sizegraph.open_db(db_path)
    meta = dict(db.execute("SELECT key, value FROM meta").fetchall())
    commit = meta.get("commit")
    ins = sizegraph._collect(sizegraph.insights, db_path, n=1000)
    r = next((x for x in ins["flash"] if x["id"] == lid), None)
    if r is None:
        sys.exit(f"no lead {lid} in this build (csnug insights SPEC lists them)")
    lr = db.execute("SELECT lo, hi, file, line FROM line_ranges ORDER BY lo").fetchall()
    starts = [x[0] for x in lr]
    out = {"lead": {k: r[k] for k in ("id", "method", "estimate", "expected", "what", "query")}, "members": []}
    ids = r["ids"]
    for i in sorted(ids, key=lambda i: -db.execute("SELECT excl FROM symbols WHERE id = ?", (i,)).fetchone()[0])[:MEMBERS]:
        s = dict(db.execute("SELECT s.id, s.name, s.addr, s.size, s.excl, s.kind, s.file, s.line, d.retained FROM symbols s "
                            "LEFT JOIN dom d ON d.id = s.id WHERE s.id = ?", (i,)).fetchone())
        m = {"name": sizegraph.label(db, i), "size": s["excl"], "retained": s["retained"], "kind": s["kind"],
             "source": f"{s['file']}:{s['line'] or ''}"}
        if s["kind"] == "func":
            lo, hi = s["addr"] & ~1, (s["addr"] & ~1) + s["size"]
            acc = collections.Counter()
            k = max(0, bisect.bisect_right(starts, lo) - 1)
            while k < len(lr) and lr[k][0] < hi:
                a, b = max(lr[k][0], lo), min(lr[k][1], hi)
                if b > a:
                    acc[f"{lr[k][2]}:{lr[k][3]}"] += b - a
                k += 1
            m["bytes_by_line"] = acc.most_common(8)
            m["inlined"] = [f"{o} {e} B ({cf}:{cl})" for o, e, cf, cl in db.execute(
                "SELECT origin, excl, call_file, call_line FROM inlines WHERE container = ? ORDER BY excl DESC LIMIT 6", (i,))]
            # inline leads: the members are the hosts; the definition is shown below
            show = len(out["members"]) < 2 and r["method"] != "inline"
            text, where = source_file(s["file"], commit) if show else (None, None)
            if text and s["line"]:
                m["code"], m["code_from"] = function_text(text, s["line"]), where
        m["callers"] = [f"{sizegraph.label(db, a)} ({k})" for a, k in db.execute(
            "SELECT e.src, e.kind FROM edges e JOIN symbols s ON s.id = e.src WHERE e.dst = ? ORDER BY s.excl DESC LIMIT 6", (i,))]
        m["callers_total"] = db.execute("SELECT COUNT(*) FROM edges WHERE dst = ?", (i,)).fetchone()[0]
        out["members"].append(m)
    if len(ids) > MEMBERS:
        out["more_members"] = len(ids) - MEMBERS
    if r["method"] == "inline":
        origin = r["query"].split("--name ", 1)[1]
        out["call_sites"] = [f"{e} B in {sizegraph.label(db, c)} from {cf}:{cl}" for c, e, cf, cl in db.execute(
            "SELECT container, excl, call_file, call_line FROM inlines WHERE origin = ? ORDER BY excl DESC LIMIT 12", (origin,))]
        f, ln = find_definition(origin, commit, build_files(db))
        if f:
            text, where = source_file(f, commit)
            out["origin_code"], out["origin_code_from"] = function_text(text, ln) if text else None, f"{f}:{ln} ({where})"
    if r["method"] == "dupe":
        codes = [m for m in out["members"] if m.get("code")]
        if len(codes) >= 2:
            strip = lambda c: [re.sub(r"^\s*\d+  ", "", x) for x in c.splitlines()]
            out["member_diff"] = "\n".join(difflib.unified_diff(strip(codes[0]["code"]), strip(codes[1]["code"]),
                                                                codes[0]["name"], codes[1]["name"], lineterm="", n=1))
    past = sizegraph.log_records()
    past = [p for p in past if p.get("method") == r["method"]]
    out["method_history"] = {"median_actual_over_predicted": ins["calibration"].get(r["method"]), "count": len(past),
                             "last": [f"{p['change']}: predicted {p['predicted']}, actual {p['actual']}" for p in past[-5:]]}
    if as_json:
        print(json.dumps(out, separators=(",", ":")))
        return
    L = out["lead"]
    print(f"{L['id']}  {L['method']}: {L['what']}\n  estimate {L['estimate']} B, expected {L['expected']} B")
    h = out["method_history"]
    print(f"  method so far: {h['count']} measured, median actual/predicted {h['median_actual_over_predicted']}")
    for x in h["last"]:
        print(f"    {x}")
    for m in out["members"]:
        print(f"\n== {m['name']}  {m['size']} B, retained {m['retained']} B, {m['kind']}, {m['source']}")
        print(f"   callers ({m['callers_total']}): " + ", ".join(m["callers"]))
        if m.get("bytes_by_line"):
            print("   bytes by line: " + ", ".join(f"{k} {v}" for k, v in m["bytes_by_line"]))
        if m.get("inlined"):
            print("   inlined: " + "; ".join(m["inlined"]))
        if m.get("code"):
            print(f"   source ({m['code_from']}):\n{m['code']}")
    if out.get("more_members"):
        print(f"\n... {out['more_members']} more members")
    if out.get("call_sites"):
        print("\nInlined copies:\n  " + "\n  ".join(out["call_sites"]))
    if out.get("origin_code"):
        print(f"\nDefinition {out['origin_code_from']}:\n{out['origin_code']}")
    if out.get("member_diff"):
        print(f"\nDifference between the first two members:\n{out['member_diff']}")
