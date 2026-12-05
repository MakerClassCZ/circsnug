#!/usr/bin/env python3
"""csnug (circsnug): where the bytes of a CircuitPython build go, and why.

Builds a board with debug info and relocations (the firmware bytes stay the
same as a normal build), turns it into a database, and answers questions
about it. Builds are cached.

A build is named by a spec, BOARD[:LANG][@REF][+VAR=VALUE...]:
  feather_m0_express                 current worktree state, en_US
  feather_m0_express:pt_BR@main      a commit (branch, tag, sha)
  feather_m0_express@pr:12012        a pull request head
  feather_m0_express:pt_BR+CIRCUITPY_MATH=0   with make variables
  path/to/x.db                       a database file as it is
The CircuitPython checkout is the one around the current directory, or
CSNUG_WORKTREE (or "worktree" in ~/.config/circsnug/config.json). Builds of
other refs check the commit out there (it must have no tracked changes) and
go back afterwards. Results are cached in ~/.cache/circsnug/BOARD/LANG/
<commit>[-d<diff hash>]/ (CSNUG_CACHE). An ARM toolchain that is not on PATH:
CSNUG_ARM_TOOLCHAIN or "arm_toolchain" in the config.

Commands:
  csnug db SPEC [--rebuild]          build if needed, print the database path
  csnug ls                           cached builds
  csnug pr N BOARD[:LANG]            report for pull request N (merge base -> head,
                                  or merge parent -> merge commit once merged)
  csnug guide                        which command answers which question
  csnug lead SPEC ID [--json]        one lead from `insights` with everything
                                  needed to judge it: members, source,
                                  bytes per line, callers, past results
  csnug try BOARD[:LANG] ID... [--patch F] [--inline N]
                                  measure leads: apply a patch (inline
                                  leads: noinline on the definition), build,
                                  log the result in the ledger, revert
  csnug ledger [--all]               leads measured, rejected or done
  csnug matrix SET [OLD [NEW]]       one change on a set of boards (sets.json:
                                  samd21, arm, esp) with flash left over
  csnug common [-n N]                leads shared by the cached builds
  csnug mark ID STATUS [--note T]    open|measured|rejected|done|wontfix
  csnug flags SPEC [--only A,B] [--retry]
                                  price list: build with each enabled
                                  CIRCUITPY_* flag off (cached, resumable)
  csnug viz SPEC [--diff OLD] [-o F] interactive HTML view of the firmware
  csnug profile SPEC [-o F]          what of the firmware changes the RAM Python
                                  code takes: built-in names and modules,
                                  structure sizes, where .mpy code lives
  csnug test                         regression checks on the fixture ELFs
  csnug skill install [DIR...]       the skill that teaches an agent to use csnug, into
                                  ~/.claude/skills and ~/.agents/skills
  csnug QUERY SPEC [args]            any query: top, card, refs, why,
                                  dominated, files, inlines, dupes, refcost,
                                  ram, iram, strings, smells, insights,
                                  raises, context, locks, addr
  csnug diff|report|measure OLD NEW [args]
"""
import difflib
import hashlib
import re
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def _config():
    path = os.path.join(os.environ.get("XDG_CONFIG_HOME", os.path.expanduser("~/.config")), "circsnug", "config.json")
    return json.load(open(path)) if os.path.exists(path) else {}


CONFIG = _config()


def setting(name, default=None):
    """CSNUG_<NAME> from the environment, else ~/.config/circsnug/config.json."""
    return os.environ.get("CSNUG_" + name.upper()) or CONFIG.get(name) or default


def _worktree():
    """The CircuitPython checkout: configured, or the git checkout around the
    current directory when it has py/ and ports/."""
    w = setting("worktree")
    if w:
        return os.path.expanduser(w)
    r = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True)
    top = r.stdout.strip()
    if not r.returncode and os.path.isdir(os.path.join(top, "py")) and os.path.isdir(os.path.join(top, "ports")):
        return top
    return None

SKIP_DIRS = {"old-dirty", "legacy", "fixtures"}  # not builds of the cache layout
CACHE = os.path.expanduser(setting("cache", "~/.cache/circsnug"))
WORKTREE = _worktree()
ONE_DB = {"top", "card", "refs", "why", "dominated", "files", "inlines", "dupes", "refcost", "ram", "iram", "strings", "smells", "insights",
          "raises", "context", "locks", "addr", "protos", "noraise"}
TWO_DB = {"diff", "report", "measure"}
OTHER = {"mark", "ledger", "log", "build", "qstrdump"}  # passed to graph.py as they are
COMMANDS = ONE_DB | TWO_DB | OTHER | {"db", "ls", "pr", "lead", "matrix", "common", "try", "flags", "guide", "test", "profile", "viz", "skill"}


def git(*args, check=True):
    if not WORKTREE:
        sys.exit("csnug: no CircuitPython checkout. Run it inside one, or set CSNUG_WORKTREE\n"
                 "       (or \"worktree\" in ~/.config/circsnug/config.json).")
    r = subprocess.run(["git", "-C", WORKTREE, *args], capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    if check and r.returncode:
        sys.exit(f"git {' '.join(args)}: {r.stderr.strip()}")
    return r.stdout.strip()


def git_hash(h, *args):
    """Feed git's output to hash h as it comes: a diff may hold binary files
    and be far larger than memory (submodules replaced by links)."""
    with subprocess.Popen(["git", "-C", WORKTREE, *args], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as p:
        for chunk in iter(lambda: p.stdout.read(1 << 16), b""):
            h.update(chunk)


def find_port(board):
    for port in sorted(os.listdir(os.path.join(WORKTREE, "ports"))):
        if os.path.isdir(os.path.join(WORKTREE, "ports", port, "boards", board)):
            return port
    boards = [b for p in os.listdir(os.path.join(WORKTREE, "ports"))
              if os.path.isdir(os.path.join(WORKTREE, "ports", p, "boards"))
              for b in os.listdir(os.path.join(WORKTREE, "ports", p, "boards"))]
    close = difflib.get_close_matches(board, boards, n=3)
    sys.exit(f"csnug: no board {board!r} in {WORKTREE}/ports/*/boards"
             + (f"; close: {', '.join(close)}" if close else "")
             + ".\n    A build is BOARD[:LANG][@REF] or a .db file, and it comes first: csnug why feather_m0_express:pt_BR NAME")


def board_submodules(port, board):
    """The submodules a board's build needs, as CircuitPython's CI fetches them
    (tools/ci_fetch_deps.py): the port's own, its PORT_DEPS, tools/ and the
    board's frozen libraries. None when that list can't be read."""
    import ast
    try:
        tree = ast.parse(open(os.path.join(WORKTREE, "tools", "ci_fetch_deps.py")).read())
        deps = next(ast.literal_eval(n.value) for n in ast.walk(tree)
                    if isinstance(n, ast.Assign) and any(getattr(t, "id", None) == "PORT_DEPS" for t in n.targets))
    except (OSError, StopIteration, ValueError, SyntaxError):
        return None
    wanted = [f"ports/{port}", "tools"] + list(deps.get(port, []))
    mk = os.path.join(WORKTREE, "ports", port, "boards", board, "mpconfigboard.mk")
    if os.path.exists(mk):
        for m in re.finditer(r"\$\(TOP\)/(frozen/[^/\s]+)", open(mk).read()):
            wanted += [m.group(1), "lib/micropython-lib"]
    paths = [line.split()[1] for line in git("submodule", "status", check=False).splitlines() if line.split()[1:]]
    wanted = [w.rstrip("/") for w in wanted]
    return [s for s in paths if any(s == w or s.startswith(w + "/") for w in wanted)]


# Submodules inside submodules that a build needs, by name as tools/ci_fetch_deps.py
# inits them (not --recursive, which would fetch much more).
NESTED = {"lib/mbedtls": ["tf-psa-crypto", "framework"],
          "ports/espressif/esp-hosted": ["common/protobuf-c"]}


def sync_submodules(paths, missing_only=False):
    """Submodules at the commit the worktree records: only the board's (all when
    paths is None), fetching a missing commit shallowly, and the nested ones in
    NESTED. With missing_only, only those not checked out yet, so a submodule the
    user moved or changed stays as it is. Says which have to be cloned first,
    since a fresh clone (esp-idf) is large."""
    if paths is not None and not paths:
        return
    status = git("submodule", "status", *(["--"] + paths if paths else []), check=False).splitlines()
    fresh = [line.split()[1] for line in status if line.startswith("-")]
    if fresh:
        print(f"csnug: fetching submodules not in this worktree yet: {', '.join(fresh)}", file=sys.stderr)
    if missing_only:
        if fresh:
            git("submodule", "update", "-q", "--init", "--depth", "1", "--", *fresh)
    else:
        git("submodule", "update", "-q", "--init", "--depth", "1", *(["--"] + paths if paths else []))
    # Frozen libraries are built with git describe --tags, which a shallow fetch leaves
    # without tags: fetch them as ci_fetch_deps.py does.
    for sub in paths or [line.split()[1] for line in status if line.split()[1:]]:
        if sub.startswith("frozen/") and os.path.exists(os.path.join(WORKTREE, sub, ".git")):
            top = os.path.join(WORKTREE, sub)
            if subprocess.run(["git", "-C", top, "describe", "--tags"], capture_output=True).returncode:
                subprocess.run(["git", "-C", top, "fetch", "-q", "--tags", "--depth", "1"], capture_output=True)
    for sub, nested in NESTED.items():
        if paths is not None and sub not in paths:
            continue
        top = os.path.join(WORKTREE, sub)
        if not os.path.exists(os.path.join(top, ".git")):
            continue
        r = subprocess.run(["git", "-C", top, "submodule", "status", "--", *nested],
                           capture_output=True, text=True, encoding="utf-8", errors="replace")
        todo = [line.split()[1] for line in r.stdout.splitlines()
                if line.split()[1:] and (line.startswith("-") or not missing_only)]
        if todo:
            subprocess.run(["git", "-C", top, "submodule", "update", "-q", "--init", "--depth", "1", "--", *todo],
                           capture_output=True)


def ensure_mpy_cross():
    """Build mpy-cross when the worktree has none: frozen modules need it."""
    if os.path.exists(os.path.join(WORKTREE, "mpy-cross", "build", "mpy-cross")):
        return
    print("csnug: building mpy-cross (this worktree has none) ...", file=sys.stderr)
    r = subprocess.run(["make", "-C", os.path.join(WORKTREE, "mpy-cross"), "-j8"], capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    if r.returncode:
        sys.exit(f"csnug: mpy-cross build failed\n{r.stdout[-2000:]}{r.stderr[-2000:]}")


def parse_spec(spec):
    """(board, lang, ref, make variables) of BOARD[:LANG][@REF][+VAR=VALUE...]."""
    spec, *variables = spec.split("+")
    board, _, ref = spec.partition("@")
    board, _, lang = board.partition(":")
    return board, lang or "en_US", ref or None, sorted(variables)


def resolve_ref(ref):
    """Commit sha for a ref; pr:N is fetched from origin."""
    if ref.startswith("pr:"):
        git("fetch", "-q", "origin", f"pull/{ref[3:]}/head")
        return git("rev-parse", "FETCH_HEAD")
    return git("rev-parse", f"{ref}^{{commit}}")


def state_key(ref):
    """(commit, key) of a ref, or of the worktree as it is (with a hash of
    its uncommitted changes) when ref is None."""
    if ref:
        sha = resolve_ref(ref)
        return sha, sha[:12]
    sha = git("rev-parse", "HEAD")
    dirty = git("status", "--porcelain", "--untracked-files=no")
    if not dirty:
        return sha, sha[:12]
    h = hashlib.sha1()
    git_hash(h, "diff", "--submodule=diff", "HEAD")
    git_hash(h, "submodule", "status")
    return sha, sha[:12] + f"-d{h.hexdigest()[:8]}"


def build_env():
    env = dict(os.environ)
    tc = setting("arm_toolchain")
    if tc:
        env["CSNUG_ARM_TOOLCHAIN"] = os.path.expanduser(tc)
    return env


def build_dir(board, lang, key):
    return os.path.join(CACHE, board, lang, key)


def db_path(spec):
    """Where a spec's database is (or would be) cached."""
    board, lang, ref, variables = parse_spec(spec)
    sha, key = state_key(ref)
    key += "".join("+" + v for v in variables)
    return os.path.join(build_dir(board, lang, key), "fw.db")


def ensure_db(spec, rebuild=False):
    """Database path for a spec, building it when it is not cached."""
    if spec.endswith(".db"):
        return spec
    board, lang, ref, variables = parse_spec(spec)
    sha, key = state_key(ref)
    key += "".join("+" + v for v in variables)
    d = build_dir(board, lang, key)
    db = os.path.join(d, "fw.db")
    if os.path.exists(db) and not rebuild:
        return db
    port = find_port(board)
    os.makedirs(d, exist_ok=True)
    start = git("rev-parse", "HEAD")
    branch = git("symbolic-ref", "-q", "--short", "HEAD", check=False)  # go back to it, not to a detached HEAD
    if ref is not None and git("status", "--porcelain", "--untracked-files=no"):
        sys.exit(f"csnug: {WORKTREE} has local changes, so {ref} cannot be built now (and is not cached).\n"
                 f"    Build the base before editing (csnug db {board}:{lang}), or stash the changes.")
    moved = ref is not None and sha != start
    needed = board_submodules(port, board)
    if moved:
        git("checkout", "-q", "--detach", sha)
        needed = board_submodules(port, board)
        sync_submodules(needed)
    elif needed is not None:
        # The worktree as it is (or a ref it is already at): fetch only what is missing.
        sync_submodules(needed, missing_only=True)
    ensure_mpy_cross()
    try:
        t = time.time()
        print(f"csnug: building {board} {lang} at {key} ({port}) ...", file=sys.stderr)
        r = subprocess.run([os.path.join(HERE, "build.sh"), WORKTREE, port, board, lang, os.path.join(d, "fw.elf"), *variables],
                           capture_output=True, text=True, env=build_env())
        if r.returncode:
            sys.exit(f"csnug: build failed\n{r.stdout}{r.stderr}")
        subject = git("log", "-1", "--format=%h %s")[:70]
    finally:
        if moved:
            git("checkout", "-q", branch) if branch else git("checkout", "-q", "--detach", start)
            sync_submodules(needed)
    from circsnug import graph as sizegraph
    m = re.search(r"(\d+) bytes free in flash", r.stdout)
    free = [f"flash_free={m.group(1)}"] if m else []
    sizegraph.main(["build", os.path.join(d, "fw.elf"), "--db", db, "--meta", f"board={board}", f"lang={lang}",
                    f"port={port}", f"ref={subject}" + ("" if ref else (" +changes" if "-d" in key else "")) + "".join(" +" + v for v in variables),
                    f"commit={sha}", f"vars={' '.join(variables)}", *free])
    with open(os.path.join(d, "meta.json"), "w") as fh:
        json.dump({"board": board, "lang": lang, "port": port, "ref": ref, "vars": variables, "commit": sha, "key": key,
                   "subject": subject, "built": time.strftime("%Y-%m-%d %H:%M"), "seconds": round(time.time() - t)}, fh)
    print(f"csnug: {db} ({round(time.time() - t)} s)", file=sys.stderr)
    return db


def list_cache():
    rows = []
    for root, dirs, files in os.walk(CACHE):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        if "meta.json" in files:
            m = json.load(open(os.path.join(root, "meta.json")))
            rows.append(m)
    for m in sorted(rows, key=lambda m: m["built"]):
        print(f"{m['built']}  {m['board']}:{m['lang']}  {m['key']}  {m['subject']}")


def pr_report(n, spec):
    """Report for a pull request: merge base -> head, or, once merged, the
    merge commit's first parent -> the merge commit."""
    board, lang, _, _ = parse_spec(spec)
    head = resolve_ref(f"pr:{n}")
    git("fetch", "-q", "origin", "main")
    main = git("rev-parse", "FETCH_HEAD")
    old = git("merge-base", main, head)
    new = head
    if old == head:
        merges = git("rev-list", "--merges", "--ancestry-path", "--reverse", f"{head}..{main}").split()
        if not merges:
            sys.exit(f"PR {n} is in main but no merge commit was found")
        new, old = merges[0], git("rev-parse", f"{merges[0]}^1")
    a = ensure_db(f"{board}:{lang}@{old}")
    b = ensure_db(f"{board}:{lang}@{new}")
    from circsnug import graph as sizegraph
    sizegraph.main(["report", a, b])


def make_vars(board, lang):
    """Expanded CIRCUITPY_* make variables of a board in the worktree."""
    port = find_port(board)
    r = subprocess.run(["make", "-C", os.path.join(WORKTREE, "ports", port), "-f", "Makefile", "-f", os.path.join(HERE, "printvars.mk"),
                        "csnug-print-vars", f"BOARD={board}", f"TRANSLATION={lang}"], capture_output=True, text=True)
    return dict(line.split("=", 1) for line in r.stdout.splitlines() if line.startswith("CIRCUITPY_") and "=" in line)


# Not modules or features but build settings; turning them off says nothing.
FLAG_SKIP = {"CIRCUITPY_FULL_BUILD", "CIRCUITPY_LTO"}


def flags(argv):
    """Build SPEC with each enabled CIRCUITPY_* flag set to 0 and list what
    each one costs in every memory region. Results go to flags.json next to
    the base build; a rerun continues where it stopped. A flag whose build
    fails (another flag depends on it) is recorded as such."""
    import argparse
    from circsnug import graph as sizegraph

    ap = argparse.ArgumentParser(prog="csnug flags")
    ap.add_argument("spec")
    ap.add_argument("--only", help="comma separated flags")
    ap.add_argument("--retry", action="store_true", help="build failed flags again")
    a = ap.parse_args(argv)
    board, lang, ref, variables = parse_spec(a.spec)
    base = ensure_db(a.spec)
    path = os.path.join(os.path.dirname(base), "flags.json")
    done = json.load(open(path)) if os.path.exists(path) else {}
    if a.only:
        todo = a.only.split(",")
    else:
        todo = [k for k, v in make_vars(board, lang).items() if v == "1" and k not in FLAG_SKIP]
    if ref:
        print(f"csnug flags: flag list from the worktree's makefiles, builds at {ref}", file=sys.stderr)
    bdb = sizegraph.open_db(base)
    regions = sizegraph.regions(bdb)
    btot = {m: sizegraph.mem_total(bdb, m) for m in regions}
    for k, flag in enumerate(todo):
        if flag in done and ("error" not in done[flag] or not a.retry):
            continue
        print(f"csnug flags: {k + 1}/{len(todo)} {flag}=0", file=sys.stderr)
        try:
            vdb = ensure_db(a.spec + f"+{flag}=0")
        except SystemExit as e:
            lines = str(e).strip().splitlines()
            why = ([x.split("): ")[-1] for x in lines if "undefined reference" in x][:1]
                   or [x for x in lines if "error" in x.lower() and "build failed" not in x] or lines[-1:] or ["build failed"])
            done[flag] = {"error": why[0].strip()[:200]}
        else:
            v = sizegraph.open_db(vdb)
            done[flag] = {m: sizegraph.mem_total(v, m) - btot[m] for m in regions}
        with open(path, "w") as fh:
            json.dump(done, fh, indent=1)
    rows = sorted(((f, r) for f, r in done.items() if f in todo), key=lambda fr: fr[1].get("flash", 1 << 30))
    print(f"Cost of each flag on {board}:{lang} (bytes that turning it off saves; base flash {btot.get('flash')} B)")
    print("  " + "".join(f"{m:>8s}" for m in regions) + "  flag")
    for f, r in rows:
        if "error" in r:
            print(f"  {'build failed':>{8 * len(regions)}s}  {f}: {r['error']}")
        else:
            print("  " + "".join(f"{-r[m]:8d}" for m in regions) + f"  {f}")
    print(f"\n{path}")


def noinline_patch(origin, files):
    """Put a noinline attribute on a function definition in the worktree (in
    a file of the build, submodules included). Returns a description, or
    raises ValueError when it cannot."""
    from circsnug import lead as sg_lead

    path, line = sg_lead.find_definition(origin, None, files)
    if not path:
        raise ValueError("definition not found")
    if path.endswith(".h"):
        raise ValueError(f"defined in a header ({path}:{line}): needs a patch that moves it to a .c file")
    full = os.path.join(WORKTREE, path)
    lines = open(full, encoding="utf-8").read().split("\n")
    if "noinline" in lines[line - 1].lower():
        raise ValueError("already noinline")
    lines[line - 1] = "__attribute__((noinline)) " + lines[line - 1]
    with open(full, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    return f"{origin} noinline ({path}:{line})"


def restore_worktree():
    """Undo tracked changes in the worktree and in its submodules."""
    changed = git("diff", "--name-only", "--ignore-submodules").split()
    if changed:
        git("checkout", "--", *changed)
    git("submodule", "foreach", "--quiet", "--recursive", "git diff --quiet || git checkout -- .", check=False)


def try_leads(argv):
    """Measure leads by building them: for each, change the worktree, build,
    compare flash with the clean build, log the result in calibration.jsonl
    and the ledger, and restore the worktree."""
    import argparse
    from circsnug import graph as sizegraph

    ap = argparse.ArgumentParser(prog="csnug try")
    ap.add_argument("spec", help="BOARD[:LANG], built from the clean worktree")
    ap.add_argument("ids", nargs="*")
    ap.add_argument("--patch", help="a diff to apply (git apply) instead of the automatic change")
    ap.add_argument("--inline", type=int, default=0, help="also try the top N open inline leads")
    ap.add_argument("--note", default="")
    a = ap.parse_args(argv)
    board, lang, ref, variables = parse_spec(a.spec)
    if ref:
        sys.exit("csnug try works on the worktree: give BOARD[:LANG] without @REF")
    if git("status", "--porcelain", "--untracked-files=no"):
        sys.exit(f"csnug try: {WORKTREE} has local changes; commit or stash them first")
    base = ensure_db(a.spec)
    bflash = int(dict(sizegraph.open_db(base).execute("SELECT key, value FROM meta"))["flash_total"])
    leads = {r["id"]: r for r in sizegraph._collect(sizegraph.insights, base, n=2000, all=True)["flash"]}
    from circsnug import lead as sg_lead
    files = sg_lead.build_files(sizegraph.open_db(base))
    todo = list(a.ids)
    if a.inline:
        todo += [r["id"] for r in leads.values() if r["method"] == "inline" and not r.get("status") and r["id"] not in todo][: a.inline]
    if a.patch and len(todo) != 1:
        sys.exit("--patch goes with exactly one lead id")
    results = []
    for lid in todo:
        r = leads.get(lid)
        if r is None:
            print(f"{lid}: not a lead of this build", file=sys.stderr)
            continue
        try:
            if a.patch:
                subprocess.run(["git", "-C", WORKTREE, "apply", os.path.abspath(a.patch)], check=True)
                change = f"{r['what'][:60]} ({os.path.basename(a.patch)})"
            elif r["method"] == "inline":
                change = noinline_patch(r["query"].split("--name ", 1)[1], files)
            else:
                print(f"{lid}: {r['method']} leads need --patch", file=sys.stderr)
                continue
            print(f"csnug try: {lid} {change}", file=sys.stderr)
            try:
                new = ensure_db(a.spec)
            except SystemExit as e:
                lines = str(e).strip().splitlines()
                tail = [x for x in lines if "error" in x.lower() and "build failed" not in x] or lines[-1:] or ["build failed"]
                print(f"{lid}: build failed: {tail[0][:200]}", file=sys.stderr)
                sizegraph.append_ledger({"id": lid, "status": "rejected", "change": change, "what": r["what"], "note": "build failed: " + tail[0][:120]})
                continue
        except (ValueError, subprocess.CalledProcessError) as e:
            print(f"{lid}: {e}", file=sys.stderr)
            continue
        finally:
            restore_worktree()
        actual = bflash - int(dict(sizegraph.open_db(new).execute("SELECT key, value FROM meta"))["flash_total"])
        sizegraph.append_log({"date": time.strftime("%Y-%m-%d"), "board": board, "lang": lang, "change": change, "method": r["method"],
                              "predicted": r["estimate"], "actual": actual, "note": ("csnug try " + a.note).strip(), "lead": lid})
        sizegraph.append_ledger({"id": lid, "status": "measured" if actual > 8 else "rejected", "predicted": r["estimate"], "actual": actual,
                                 "change": change, "what": r["what"], "board": board, "lang": lang})
        results.append((lid, r["estimate"], actual, change))
    if results:
        print(f"{'id':8s} {'est':>6s} {'saved':>6s}  change   ({board}:{lang}, base flash {bflash} B)")
        for lid, est, act, change in results:
            print(f"{lid:8s} {est:6d} {act:6d}  {change}")
        print("saved > 8 B: 'measured' (worth a PR check on other boards); otherwise 'rejected'. csnug ledger lists them.")


def board_set(name):
    """Specs of a named set in sets.json, or a comma separated list."""
    sets = json.load(open(os.path.join(HERE, "sets.json")))
    return sets.get(name) or name.split(",")


def matrix(argv):
    """One change on a set of boards and languages: OLD and NEW per board,
    flash and RAM deltas, and flash left over. NEW defaults to the worktree as
    it is; OLD to HEAD. With local changes the OLD builds must be cached
    already (--bases builds them, run it before editing)."""
    import argparse
    from circsnug import graph as sizegraph

    ap = argparse.ArgumentParser(prog="csnug matrix")
    ap.add_argument("set", help="a set from sets.json (" + ", ".join(json.load(open(os.path.join(HERE, "sets.json")))) + ") or BOARD:LANG,...")
    ap.add_argument("old", nargs="?", default="HEAD")
    ap.add_argument("new", nargs="?", help="ref; default: the worktree with its changes")
    ap.add_argument("--bases", action="store_true", help="only build the OLD side")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    specs = board_set(a.set)
    olds = [f"{b}@{a.old}" for b in specs]
    news = [f"{b}@{a.new}" if a.new else b for b in specs]
    dirty = git("status", "--porcelain", "--untracked-files=no")
    if dirty:
        missing = [o for o in olds if not os.path.exists(db_path(o))]
        if missing:
            sys.exit("csnug matrix: the worktree has changes and these bases are not cached:\n  " + "\n  ".join(missing) +
                     f"\n  git stash; csnug matrix {a.set} {a.old} --bases; git stash pop")
    rows = []
    for spec, o, n in zip(specs, olds, news):
        try:
            da = ensure_db(o)
            if a.bases:
                continue
            dn = ensure_db(n)
        except SystemExit as e:
            rows.append({"spec": spec, "error": str(e).strip().splitlines()[-1][:120]})
            continue
        A, B = sizegraph.open_db(da), sizegraph.open_db(dn)
        regs = sizegraph.regions(B)
        row = {"spec": spec, "old": sizegraph.mem_total(A, "flash"), "new": sizegraph.mem_total(B, "flash")}
        row["delta"] = {m: sizegraph.mem_total(B, m) - sizegraph.mem_total(A, m) for m in regs}
        free = dict(B.execute("SELECT key, value FROM meta")).get("flash_free")
        row["free"] = int(free) if free else None
        rows.append(row)
    if a.bases:
        print("bases built")
        return
    if a.json:
        print(json.dumps(rows, separators=(",", ":")))
        return
    print(f"{a.old} -> {a.new or 'worktree'}")
    print(f"  {'board:lang':42s} {'flash':>9s} {'change':>7s}  {'free':>6s}  other regions")
    for r in rows:
        if "error" in r:
            print(f"  {r['spec']:42s} {'':9s} build failed: {r['error']}")
            continue
        d = r["delta"]
        other = ", ".join(f"{m} {v:+d}" for m, v in d.items() if m != "flash" and v)
        flag = "  <- grew" if d["flash"] > 0 else ""
        print(f"  {r['spec']:42s} {r['new']:9d} {d['flash']:+7d}  {r['free'] if r['free'] is not None else '?':>6}  {other}{flag}")
    ok = [r for r in rows if "error" not in r]
    if ok:
        print(f"  flash change from {min(r['delta']['flash'] for r in ok):+d} to {max(r['delta']['flash'] for r in ok):+d} B")


def common(argv):
    """Leads found in several cached builds (clean commits, no variants): a
    shared-code change that pays on many boards first."""
    import argparse
    from circsnug import graph as sizegraph

    ap = argparse.ArgumentParser(prog="csnug common")
    ap.add_argument("-n", type=int, default=25)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    latest = {}
    for root, dirs, files in os.walk(CACHE):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        if "meta.json" in files and "fw.db" in files:
            m = json.load(open(os.path.join(root, "meta.json")))
            if m.get("vars") or "-d" in m["key"]:
                continue
            k = f"{m['board']}:{m['lang']}"
            if k not in latest or m["built"] > latest[k][0]:
                latest[k] = (m["built"], os.path.join(root, "fw.db"))
    by = {}
    for k, (_, db) in sorted(latest.items()):
        for r in sizegraph._collect(sizegraph.insights, db, n=300)["flash"]:
            e = by.setdefault(r["id"], {"id": r["id"], "method": r["method"], "what": r["what"], "builds": [], "expected": 0})
            if k in e["builds"]:  # the same lead twice in one build (two groups with the same members)
                continue
            e["builds"].append(k)
            e["expected"] += r["expected"]
    rows = sorted(by.values(), key=lambda e: (-len(e["builds"]), -e["expected"]))[: a.n]
    if a.json:
        print(json.dumps(rows, separators=(",", ":")))
        return
    print(f"Leads across the latest clean build of {len(latest)} board/language pairs ({', '.join(sorted(latest))}):")
    for e in rows:
        print(f"  {e['id']}  in {len(e['builds'])}  {e['expected']:6d} exp total  {e['method']:7s} {e['what'][:90]}")


def install_skill(rest):
    """Copies the agent skill (circsnug/data/skill) where Claude Code and Codex look for skills."""
    import shutil

    src = os.path.join(HERE, "data", "skill")
    if rest[:1] == ["path"]:
        print(src)
        return
    if rest[:1] != ["install"]:
        sys.exit("usage: csnug skill install [DIR...]   (default ~/.claude/skills and ~/.agents/skills)\n"
                 "       csnug skill path              where the skill is in this installation")
    dirs = rest[1:] or ["~/.claude/skills", "~/.agents/skills"]
    for d in dirs:
        dst = os.path.join(os.path.expanduser(d), "circsnug")
        shutil.rmtree(dst, ignore_errors=True)
        shutil.copytree(src, dst)
        print(f"installed {dst}")


def main(argv):
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__)
        return
    cmd, rest = argv[0], argv[1:]
    from circsnug import graph as sizegraph
    if cmd == "db":
        print(ensure_db(rest[0], rebuild="--rebuild" in rest))
    elif cmd == "ls":
        list_cache()
    elif cmd == "pr":
        pr_report(rest[0], rest[1])
    elif cmd == "lead":
        from circsnug import lead as sg_lead
        if len(rest) < 2:
            sys.exit("usage: csnug lead SPEC ID [--json]   (ids: csnug insights SPEC)")
        sg_lead.lead(ensure_db(rest[0]), rest[1], "--json" in rest)
    elif cmd == "matrix":
        matrix(rest)
    elif cmd == "common":
        common(rest)
    elif cmd == "try":
        try_leads(rest)
    elif cmd == "flags":
        flags(rest)
    elif cmd == "guide":
        sizegraph.main(["guide"])
    elif cmd == "test":
        from circsnug import selftest as sg_test
        sys.exit(sg_test.run())
    elif cmd == "profile":
        from circsnug import profile as sg_profile
        sg_profile.command(rest, ensure_db)
    elif cmd == "viz":
        from circsnug import viz as sg_viz
        sg_viz.main(rest, ensure_db)
    elif cmd == "skill":
        install_skill(rest)
    elif cmd in ONE_DB | TWO_DB and rest[:1] in (["-h"], ["--help"]):
        sys.exit(sizegraph.main([cmd, "--help"]))
    elif cmd in ONE_DB:
        if not rest or rest[0].startswith("-"):
            sys.exit(f"usage: csnug {cmd} SPEC [args]   (SPEC: BOARD[:LANG][@REF] or a .db file; csnug ls lists cached builds)")
        sys.exit(sizegraph.main([cmd, ensure_db(rest[0])] + rest[1:]))
    elif cmd in TWO_DB:
        if len(rest) < 2:
            sys.exit(f"usage: csnug {cmd} OLD NEW [args]")
        sys.exit(sizegraph.main([cmd, ensure_db(rest[0]), ensure_db(rest[1])] + rest[2:]))
    elif cmd in OTHER:
        sys.exit(sizegraph.main(argv))
    else:
        close = difflib.get_close_matches(cmd, sorted(COMMANDS), n=3)
        sys.exit(f"csnug: no command {cmd!r}" + (f"; did you mean {' or '.join(close)}?" if close else ".")
                 + " csnug --help lists them; csnug guide says which one answers which question.")


def entry():
    main(sys.argv[1:])


if __name__ == "__main__":
    entry()
