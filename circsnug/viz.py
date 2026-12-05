"""csnug viz SPEC [--diff OLD] [-o FILE]: one self-contained HTML page for a build.

Treemap of flash or a RAM region by file, or by dominator ("what goes with
what": a box holds everything dropped when its symbol goes). Click a box to
zoom, a symbol for its card: source link at the build's commit, bytes per
source line, inlined functions, callers, callees, why it is linked. Search,
leads (`insights`) and the modules table highlight their symbols on the map;
"speed" colors functions by `smells`. With --diff, colors, a noise threshold
and "size by change" show what changed against OLD.
"""
import argparse
import bisect
import collections
import json
import os
import re
import subprocess
import sys


def load(db_path):
    from circsnug import graph as sizegraph

    db = sizegraph.open_db(db_path)
    meta = dict(db.execute("SELECT key, value FROM meta").fetchall())
    secs = [dict(r) for r in db.execute("SELECT name, flash, region FROM sections ORDER BY addr")]
    sec_index = {s["name"]: i for i, s in enumerate(secs)}
    files, file_index = [], {}

    def fidx(p):
        p = p or "[unknown]"
        if p not in file_index:
            file_index[p] = len(files)
            files.append(p)
        return file_index[p]

    rows = db.execute(
        "SELECT s.id, s.name, s.norm, s.excl, s.kind, s.section, s.file, s.line, d.retained, d.idom, d.root "
        "FROM symbols s LEFT JOIN dom d ON d.id = s.id ORDER BY s.id"
    ).fetchall()
    syms = []
    for r in rows:
        name = r["name"]
        if r["kind"] == "anon":
            name = r["norm"][:-1] + " " + r["name"][6:] if not r["norm"].startswith("[anon ") else f"{r['name'][:-1]} {r['norm'][6:-1]}]"
        syms.append([name, r["excl"], r["kind"], sec_index.get(r["section"], -1), fidx(r["file"]), r["line"] or 0,
                     r["retained"] or 0, -1 if r["idom"] is None else r["idom"], r["root"] or 0, r["norm"]])
    gaps = collections.Counter()
    for sec, size in db.execute("SELECT section, SUM(size) FROM gaps GROUP BY section"):
        gaps[sec_index.get(sec, -1)] = size
    edges = [[s, d, 1 if k == "call" else 0] for s, d, k in db.execute("SELECT src, dst, kind FROM edges")]
    regions = sizegraph.regions(db)
    totals = {m: sizegraph.mem_total(db, m) for m in regions}
    leads = sizegraph._collect(sizegraph.insights, db_path, n=40)
    return {"meta": meta, "sections": secs, "files": files, "syms": syms, "gaps": gaps, "edges": edges,
            "regions": regions, "totals": totals, "leads": leads, "modules": modules(db, db_path),
            "lines": source_lines(db, fidx), "inl": inlined(db, fidx), "smell": speed(db),
            "flags": flag_prices(db, db_path), "iram": iram_candidates(db_path, regions)}


def flag_prices(db, db_path):
    """`csnug flags` results for this build (flags.json next to it) and the
    module object each flag's module has: {"price": {...}, "module": {flag: id}}."""
    fpath = os.path.join(os.path.dirname(db_path), "flags.json")
    if not os.path.exists(fpath):
        return None
    mods = {}
    for i, name in db.execute("SELECT id, name FROM symbols WHERE kind != 'func' AND name GLOB '*_module' AND name NOT GLOB '*_globals*'"):
        mods.setdefault("CIRCUITPY_" + re.sub(r"^mp_module_", "", name)[: -len("_module")].upper(), i)
    return {"price": json.load(open(fpath)), "module": mods}


def iram_candidates(db_path, regions):
    """ESP: IRAM functions only flash code calls directly (circsnug iram)."""
    from circsnug import graph as sizegraph

    if "iram" not in regions:
        return None
    r = sizegraph._collect(sizegraph.iram, db_path, n=100000)
    return {"ids": [x["id"] for x in r["rows"]], "group": [x["group"] for x in r["rows"]], "groups": r["groups"],
            "total": r["iram_total"], "bytes": r["candidates_bytes"]}


def modules(db, db_path):
    """Python modules (module objects): what goes with the module object,
    plus the qstrs and messages only its code uses, plus the measured price
    of its CIRCUITPY_* flag when `csnug flags` ran on this build."""
    from circsnug import graph as sizegraph

    has_strings = db.execute("SELECT COUNT(*) FROM strings").fetchone()[0] if db.execute(
        "SELECT name FROM sqlite_master WHERE name = 'strings'").fetchone() else 0
    users, cost = sizegraph.string_costs(db) if has_strings else (None, None)
    fpath = os.path.join(os.path.dirname(db_path), "flags.json")
    flags = json.load(open(fpath)) if os.path.exists(fpath) else {}
    out = []
    for i, name, f, ret in db.execute(
        "SELECT s.id, s.name, s.file, d.retained FROM symbols s JOIN dom d ON d.id = s.id "
        "WHERE s.kind != 'func' AND s.name GLOB '*_module' AND s.name NOT GLOB '*_globals*' ORDER BY d.retained DESC"
    ):
        if ret < 64:
            continue
        extra = sizegraph.strings_with(db, i, users, cost) if has_strings else None
        flag = "CIRCUITPY_" + re.sub(r"^mp_module_", "", name)[: -len("_module")].upper()
        price = flags.get(flag, {}).get("flash")
        out.append([i, name, f or "", ret, extra, -price if price is not None else None, flag if price is not None else None])
    return out


def source_lines(db, fidx, per=10):
    """Bytes per source line inside each function of 32 B and more."""
    lr = db.execute("SELECT lo, hi, file, line FROM line_ranges ORDER BY lo").fetchall()
    starts = [r[0] for r in lr]
    out = {}
    for i, addr, size in db.execute("SELECT id, addr, size FROM symbols WHERE kind = 'func' AND size >= 32"):
        lo, hi = addr & ~1, (addr & ~1) + size
        k = max(0, bisect.bisect_right(starts, lo) - 1)
        acc = collections.Counter()
        while k < len(lr) and lr[k][0] < hi:
            a, b = max(lr[k][0], lo), min(lr[k][1], hi)
            if b > a:
                acc[(lr[k][2], lr[k][3])] += b - a
            k += 1
        if len(acc) > 1:
            out[i] = [[fidx(f), ln, n] for (f, ln), n in acc.most_common(per)]
    return out


def inlined(db, fidx, per=12):
    """Functions inlined into each function, largest first."""
    by = collections.defaultdict(list)
    for origin, c, excl, cf, cl in db.execute("SELECT origin, container, excl, call_file, call_line FROM inlines ORDER BY excl DESC"):
        if len(by[c]) < per and excl > 0:
            by[c].append([origin, excl, fidx(cf), cl or 0])
    return by


def speed(db):
    """Per function: [conditional branches, loops, stack frame, library
    arithmetic calls inside loops, such calls in all, a caller that calls
    the function from inside one of its loops or -1]."""
    from circsnug import graph as sizegraph

    cats = [re.compile(rx) for _, rx in sizegraph.SLOW_CALLS]
    names = dict(db.execute("SELECT id, name FROM symbols"))
    library = re.compile(r"^(<toolchain>/|lib/libm(_dbl)?/|esp-idf/components/newlib/)")
    lib = {i for i, f in db.execute("SELECT id, file FROM symbols") if library.match(f or "")}
    slow = {d for d, n in names.items() if any(rx.match(n.split(".")[0]) for rx in cats)}
    loops = collections.defaultdict(list)
    for i, lo, hi in db.execute("SELECT id, lo, hi FROM loops"):
        loops[i].append((lo, hi))
    calls = collections.defaultdict(lambda: [0, 0])
    caller_loop = {}
    for p, src, dst in db.execute("SELECT place, src, dst FROM sites"):
        in_loop = any(lo <= p <= hi for lo, hi in loops.get(src, ()))
        if in_loop and src != dst:
            caller_loop.setdefault(dst, src)
        if dst in slow and src not in lib:
            calls[src][1] += 1
            calls[src][0] += in_loop
    return {i: [br, lp, fr, *calls.get(i, (0, 0)), caller_loop.get(i, -1) if i in calls else -1]
            for i, br, lp, fr in db.execute("SELECT id, branches, loops, frame FROM code")
            if br >= 20 or lp or fr >= 256 or i in calls}


def diff_data(old_path, new):
    """Per-norm byte change against an older build, by region."""
    from circsnug import graph as sizegraph

    a = sizegraph.open_db(old_path)
    out = {"meta": dict(a.execute("SELECT key, value FROM meta").fetchall()), "totals": {}, "by_norm": {}, "files": {}}
    for mem in new["regions"]:
        out["totals"][mem] = sizegraph.mem_total(a, mem)
        old_sizes, _ = sizegraph.load_sizes(a, "symbol", mem)
        secs = sizegraph.mem_sections(a, mem)
        q = ",".join("?" * len(secs))
        old_file = dict(a.execute(f"SELECT norm, file FROM symbols WHERE section IN ({q})", secs).fetchall())
        # An anonymous string whose text changed (the version string) is the
        # same object: pair removed and added anon data of equal size in one file.
        new_sizes = collections.Counter()
        new_file = {}
        secs_new = {i for i, s in enumerate(new["sections"]) if (s["flash"] if mem == "flash" else
                    (s["region"] != "flash" if mem == "ram" else s["region"] == mem))}
        for s in new["syms"]:
            if s[3] in secs_new:
                new_sizes[s[9]] += s[1]
                new_file[s[9]] = new["files"][s[4]]
        gone = [k for k in old_sizes if k.startswith("[anon ") and k not in new_sizes]
        came = [k for k in new_sizes if k.startswith("[anon ") and k not in old_sizes]
        for k in gone:
            match = next((c for c in came if new_sizes[c] == old_sizes[k] and new_file.get(c) == old_file.get(k)), None)
            if match:
                came.remove(match)
                old_sizes[match] = old_sizes.pop(k)
        out["by_norm"][mem] = dict(old_sizes)
        out["files"][mem] = {k: old_file.get(k) or "[unknown]" for k in old_sizes if k not in new_sizes and k != "[gaps]"}
    return out


PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Firmware map</title>
<style>
:root{color-scheme:light;--page:#f9f9f9;--surface:#ffffff;--ink:#191919;--ink2:#666666;--line:#e7e7e7;--axis:#c2c2c2;
--ring:rgba(11,11,11,.10);--accent:#257de0;
--s1:#257de0;--s2:#f47230;--s3:#00b894;--s4:#f2a600;--s5:#ee7fac;--s6:#008a17;--s7:#6a4ce2;--s8:#ec4647;--other:#9a9a9a;
--up3:#c0392b;--up2:#e06b5f;--up1:#f2b0a8;--mid:#efefef;--dn1:#b6d5f8;--dn2:#519ced;--dn3:#1b64be;--good:#006c10;--bad:#b3261e}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){color-scheme:dark;--page:#0b0b0b;--surface:#191919;--ink:#efefef;--ink2:#9c9c9c;
--line:#303030;--axis:#474747;--ring:rgba(255,255,255,.10);--accent:#338ced;
--s1:#338ced;--s2:#e76624;--s3:#00a888;--s4:#d28e05;--s5:#e24d8b;--s6:#0aac23;--s7:#9887ef;--s8:#eb6263;--other:#6b6b6b;
--up3:#eb6263;--up2:#b4473f;--up1:#6e2e2a;--mid:#383838;--dn1:#1d3f6e;--dn2:#2370cd;--dn3:#84b9f3;--good:#53c556;--bad:#eb6263}}
:root[data-theme="dark"]{color-scheme:dark;--page:#0b0b0b;--surface:#191919;--ink:#efefef;--ink2:#9c9c9c;
--line:#303030;--axis:#474747;--ring:rgba(255,255,255,.10);--accent:#338ced;
--s1:#338ced;--s2:#e76624;--s3:#00a888;--s4:#d28e05;--s5:#e24d8b;--s6:#0aac23;--s7:#9887ef;--s8:#eb6263;--other:#6b6b6b;
--up3:#eb6263;--up2:#b4473f;--up1:#6e2e2a;--mid:#383838;--dn1:#1d3f6e;--dn2:#2370cd;--dn3:#84b9f3;--good:#53c556;--bad:#eb6263}
*{box-sizing:border-box}
body{margin:0;background:var(--page);color:var(--ink);font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}
header{padding:16px 16px 8px}
h1{font-size:18px;margin:0 0 2px;font-weight:600}
.sub{color:var(--ink2);font-size:13px}
.tiles{display:flex;flex-wrap:wrap;gap:8px;margin-top:12px}
.tile{background:var(--surface);border:1px solid var(--ring);border-radius:8px;padding:8px 12px;min-width:120px}
.tile b{display:block;font-size:20px;font-weight:600}
.tile span{color:var(--ink2);font-size:12px}
.delta-up{color:var(--bad)}.delta-dn{color:var(--good)}
nav{display:flex;gap:4px;padding:0 16px;border-bottom:1px solid var(--line);flex-wrap:wrap}
nav button,.seg button{background:none;border:0;color:var(--ink2);padding:8px 10px;font:inherit;cursor:pointer;border-bottom:2px solid transparent}
nav button.on{color:var(--ink);border-bottom-color:var(--accent)}
main{padding:12px 16px 32px}
.bar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:8px}
.seg{display:flex;border:1px solid var(--ring);border-radius:6px;overflow:hidden;background:var(--surface)}
.seg button{border-bottom:0;padding:5px 10px}.seg button.on{background:var(--accent);color:#fff}
input[type=search]{font:inherit;padding:5px 8px;border:1px solid var(--ring);border-radius:6px;background:var(--surface);color:var(--ink);min-width:200px}
.crumbs{font-size:13px;color:var(--ink2)}.crumbs a{color:var(--accent);cursor:pointer;text-decoration:none}
.layout{display:grid;grid-template-columns:minmax(0,1fr) 340px;gap:12px}
@media (max-width:900px){.layout{grid-template-columns:1fr}}
#map{position:relative;height:min(70vh,720px);background:var(--surface);border:1px solid var(--ring);border-radius:8px;overflow:hidden}
.box{position:absolute;overflow:hidden;border-radius:3px;cursor:pointer}
.box>.lab{position:absolute;left:4px;top:2px;right:4px;font-size:11px;line-height:14px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;pointer-events:none}
.grp{background:var(--surface);outline:1px solid var(--line)}
.grp>.lab{color:var(--ink);font-weight:600}
.leaf>.lab{color:#fff}
.leaf.light>.lab{color:#0b0b0b}
.box:hover{outline:2px solid var(--ink);z-index:2}
#tip{position:fixed;pointer-events:none;background:var(--surface);color:var(--ink);border:1px solid var(--ring);border-radius:6px;padding:6px 8px;font-size:12px;
box-shadow:0 4px 16px rgba(0,0,0,.18);display:none;z-index:10;max-width:420px}
aside{background:var(--surface);border:1px solid var(--ring);border-radius:8px;padding:12px;font-size:13px;max-height:min(70vh,720px);overflow:auto}
aside h2{font-size:14px;margin:0 0 4px;word-break:break-all}
aside h3{font-size:12px;color:var(--ink2);margin:12px 0 4px;font-weight:600;text-transform:uppercase;letter-spacing:.03em}
.kv{display:grid;grid-template-columns:auto 1fr;gap:2px 10px}.kv span:nth-child(odd){color:var(--ink2)}
.lst div{display:flex;justify-content:space-between;gap:8px;padding:1px 0}
.lst a{color:var(--accent);cursor:pointer;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.num{font-variant-numeric:tabular-nums;color:var(--ink2);white-space:nowrap}
.legend{display:flex;flex-wrap:wrap;gap:10px;font-size:12px;color:var(--ink2);margin-top:8px}
.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:4px;vertical-align:-1px}
table{border-collapse:collapse;width:100%;background:var(--surface);border:1px solid var(--ring);border-radius:8px;overflow:hidden;font-size:13px}
th,td{text-align:left;padding:5px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--ink2);font-weight:600;font-size:12px}
td.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
.tbl{overflow-x:auto;margin-bottom:16px}
code{font-size:12px}
.muted{color:var(--ink2)}
footer{padding:8px 16px 24px;font-size:12px;color:var(--ink2);border-top:1px solid var(--line)}
footer a{color:var(--ink2)}
.box.dim{opacity:.15}
.bar label{font-size:13px;color:var(--ink2);display:flex;align-items:center;gap:4px}
#hlinfo{font-size:13px;color:var(--ink2)}#hlinfo a,.go{color:var(--accent);cursor:pointer}
tr.go td{color:var(--ink)}tr.go:hover td{background:var(--line)}tr.go{cursor:pointer}
aside .btn{display:inline-block;margin-top:8px;color:var(--accent);cursor:pointer}
aside a[href]{color:var(--accent)}
</style></head><body>
<header><h1 id="title"></h1><div class="sub" id="subtitle"></div><div class="tiles" id="tiles"></div></header>
<nav id="tabs"><button data-t="map" class="on">Map</button><button data-t="leads">Leads</button><button data-t="mods">Modules</button><button data-t="flags" id="flagstab">Flags</button><button data-t="diff" id="difftab">Changes</button><button data-t="list">Table</button></nav>
<main>
<section id="t-map">
 <div class="bar"><div class="seg" id="view"><button data-v="files">By file</button><button data-v="dom">What goes with what</button></div>
 <div class="seg" id="regions"></div><div class="seg" id="color"></div>
 <span id="diffctl" hidden><label>ignore ±<input type="range" id="thr" min="0" max="64" step="4" value="4"><span id="thrv">4</span> B</label>
 <label><input type="checkbox" id="bychange"> size by change</label></span></div>
 <div class="bar"><input type="search" id="q" placeholder="Highlight symbols or files" list="hits"><datalist id="hits"></datalist><span id="hlinfo"></span></div>
 <div class="crumbs" id="crumbs"></div>
 <div class="layout"><div><div id="map"></div><div class="legend" id="legend"></div></div><aside id="card"><span class="muted">Click a symbol for its details. Click a group to zoom in.
 <br><br>"What goes with what" nests every symbol under the one that dominates it: a box holds everything the linker drops when that symbol is no longer used.</span></aside></div>
</section>
<section id="t-leads" hidden></section>
<section id="t-mods" hidden></section>
<section id="t-flags" hidden></section>
<section id="t-diff" hidden></section>
<section id="t-list" hidden></section>
</main>
<footer>Created with <a href="https://github.com/MakerClassCZ/circsnug">circsnug</a> __VERSION__ by
<a href="https://x.com/MakerClassCZ">Vladimir Smitka</a>, <a href="https://makerclass.cz">MakerClassCZ</a></footer>
<div id="tip"></div>
<script type="application/json" id="data">__DATA__</script>
<script>
// parsed as JSON, not compiled as code: much faster for big builds
const D = JSON.parse(document.getElementById("data").textContent);
const X = __DIFF__;
const fmt = n => n.toLocaleString("en-US");
const kb = n => Math.abs(n) >= 10240 ? (n/1024).toFixed(1)+" KB" : fmt(n)+" B";
const sgn = n => (n > 0 ? "+" : "") + fmt(n) + " B";
const dcls = n => n > 0 ? "delta-up" : n < 0 ? "delta-dn" : "";
const esc = s => String(s).replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const S = D.syms, F = D.files, SEC = D.sections;
const nm = i => S[i][0], file = i => F[S[i][4]];
const out = S.map(() => []), inn = S.map(() => []);
for (const [a, b, c] of D.edges) { out[a].push([b, c]); inn[b].push([a, c]); }
const kids = S.map(() => []);
S.forEach((s, i) => { if (s[7] >= 0 && s[7] !== i) kids[s[7]].push(i); });
const byNorm = new Map(); S.forEach((s, i) => { if (s[1] && !byNorm.has(s[9])) byNorm.set(s[9], i); });
const lower = S.map((s, i) => (s[0] + "\u0000" + F[s[4]]).toLowerCase());
function descendants(i) { const r = [i]; for (let k = 0; k < r.length; k++) r.push(...kids[r[k]]); return r; }

// source links at the build's commit (submodules at their own commit)
function srcUrl(f, line) {
  if (!D.repo || !f || f[0] === "<" || f[0] === "[") return null;
  if (f.startsWith("esp-idf/")) f = `ports/${D.meta.port}/` + f;
  let base = `${D.repo}/blob/${D.meta.commit}/`, p = f;
  for (const [sp, url, sha] of D.subs) if (f.startsWith(sp + "/")) { base = `${url}/blob/${sha}/`; p = f.slice(sp.length + 1); break; }
  return base + p + (line ? "#L" + line : "");
}
function src(f, line) {
  const t = esc(f) + (line ? ":" + line : ""), u = srcUrl(f, line);
  return u ? `<a href="${esc(u)}" target="_blank" rel="noopener">${t}</a>` : t;
}

document.getElementById("title").textContent = `${D.meta.board || "firmware"}${D.meta.lang ? " · " + D.meta.lang : ""}`;
document.getElementById("subtitle").textContent = (D.meta.ref || "") + (X ? `   compared with ${X.meta.ref || "older build"}` : "");
document.getElementById("tiles").innerHTML = D.regions.map(m => {
  const v = D.totals[m], o = X ? X.totals[m] : null, d = o == null ? null : v - o;
  return `<div class="tile"><span>${m.toUpperCase()}</span><b>${kb(v)}</b>` +
    (d == null ? "" : `<span class="${dcls(d)}">${sgn(d)}</span>`) + `</div>`;
}).join("");
if (!X) document.getElementById("difftab").hidden = true;

function setTab(t) {
  for (const b of document.querySelectorAll("nav button")) b.classList.toggle("on", b.dataset.t === t);
  for (const s of document.querySelectorAll("main>section")) s.hidden = s.id !== "t-" + t;
  if (t === "map") draw();
  if (t === "list") listTab();
}
document.getElementById("tabs").onclick = e => { if (e.target.dataset.t) setTab(e.target.dataset.t); };

function inRegion(secIdx, region) {
  if (secIdx < 0) return false;
  const s = SEC[secIdx];
  if (region === "flash") return !!s.flash;
  if (region === "ram") return s.region !== "flash";
  return s.region === region;
}
// nodes: {name, kids: Map, v, d, parent} for groups, {name, i, v, d, leaf, norm} for symbols
function postorder(root) {
  const o = [], st = [root];
  while (st.length) { const n = st.pop(); o.push(n); if (!n.leaf) for (const c of n.kids.values()) st.push(c); }
  return o.reverse();
}
function addLeaf(parent, leaf) { leaf.parent = parent; parent.kids.set("#" + leaf.i + leaf.name, leaf); }
function regionGaps(region) { let g = 0; for (const [sec, n] of Object.entries(D.gaps)) if (inRegion(+sec, region)) g += n; return g; }
function removedOf(region) { return X ? Object.entries(X.files[region] || {}) : []; }

// by directory and file
function fileTree(region) {
  const root = {name: region, kids: new Map(), v: 0, d: 0};
  const dir = parts => {
    let n = root;
    for (const part of parts) {
      if (!n.kids.has(part)) n.kids.set(part, {name: part, kids: new Map(), v: 0, d: 0, parent: n});
      n = n.kids.get(part);
    }
    return n;
  };
  const split = f => f === "[unknown]" ? ["[unknown]"] : f.split("/");
  S.forEach((s, i) => { if (s[1] && inRegion(s[3], region)) addLeaf(dir(split(F[s[4]])), {name: s[0], i, v: s[1], d: 0, leaf: true, norm: s[9]}); });
  // symbols only the older build has: zero-size leaves that carry the loss
  for (const [k, f] of removedOf(region)) addLeaf(dir(split(f)), {name: k + " (removed)", i: -1, v: 0, d: 0, leaf: true, norm: k, removed: true});
  const g = regionGaps(region);
  if (g) addLeaf(dir(["[gaps]"]), {name: "[gaps]", i: -1, v: g, d: 0, leaf: true, norm: "[gaps]"});
  // collapse single-child directory chains
  const collapse = n => {
    for (const [k, c] of [...n.kids]) {
      if (c.leaf) continue;
      let cur = c;
      while (cur.kids.size === 1 && !([...cur.kids.values()][0].leaf)) {
        const only = [...cur.kids.values()][0];
        only.name = cur.name + "/" + only.name; cur = only;
      }
      if (cur !== c) { cur.parent = n; n.kids.delete(k); n.kids.set(cur.name, cur); }
      collapse(cur);
    }
  };
  collapse(root);
  return root;
}
// by dominator: a box holds everything that goes when its symbol goes
function domTree(region) {
  const root = {name: region, kids: new Map(), v: 0, d: 0};
  const node = S.map((s, i) => ({name: s[0], i, kids: new Map(), v: 0, d: 0, norm: s[9]}));
  S.forEach((s, i) => { const p = s[7] >= 0 && s[7] !== i ? node[s[7]] : root; node[i].parent = p; p.kids.set("#" + i, node[i]); });
  for (const n of node) {
    const own = S[n.i][1] && inRegion(S[n.i][3], region) ? S[n.i][1] : 0;
    if (!n.kids.size) { n.leaf = true; n.v = own; }
    else if (own) addLeaf(n, {name: n.name + " (itself)", i: n.i, v: own, d: 0, leaf: true, norm: n.norm});
  }
  const g = regionGaps(region);
  if (g) addLeaf(root, {name: "[gaps]", i: -1, v: g, d: 0, leaf: true, norm: "[gaps]"});
  const rm = removedOf(region);
  if (rm.length) {
    const grp = {name: "[removed]", kids: new Map(), v: 0, d: 0, parent: root}; root.kids.set("[removed]", grp);
    for (const [k] of rm) addLeaf(grp, {name: k + " (removed)", i: -1, v: 0, d: 0, leaf: true, norm: k, removed: true});
  }
  return root;
}
function finish(root, region) {
  const order = postorder(root);
  for (const n of order) if (!n.leaf) { n.v = 0; for (const c of n.kids.values()) n.v += c.v; }
  if (X) {
    const old = X.by_norm[region] || {}, now = {};
    S.forEach(s => { if (s[1] && inRegion(s[3], region)) now[s[9]] = (now[s[9]] || 0) + s[1]; });
    const seen = new Set();
    // a clone family's change sits on its first leaf
    for (const n of order) if (n.leaf && !seen.has(n.norm)) {
      seen.add(n.norm);
      n.d = n.removed ? -(old[n.norm] || 0) : (n.norm === "[gaps]" ? n.v : now[n.norm] || 0) - (old[n.norm] || 0);
    }
    for (const n of order) if (!n.leaf) { n.d = 0; for (const c of n.kids.values()) n.d += c.d; }
  }
  return root;
}
// Color modes that rank each symbol; a group takes the highest rank inside, sn counts ranked symbols.
const FLAGP = D.flags ? D.flags.price : {}, modFlag = new Map();
if (D.flags) for (const [f, i] of Object.entries(D.flags.module)) if (FLAGP[f] && FLAGP[f].flash != null) modFlag.set(i, f);
const flagMemo = new Map();
function flagOf(i) {  // the flag whose module object dominates symbol i
  const chain = []; let x = i, f = null;
  while (x >= 0 && !flagMemo.has(x)) { chain.push(x); if (modFlag.has(x)) { f = modFlag.get(x); break; } const up = S[x][7]; x = up === x ? -1 : up; }
  if (f == null && x >= 0 && flagMemo.has(x)) f = flagMemo.get(x);
  for (const c of chain) flagMemo.set(c, f);
  return f;
}
const IRAMC = new Set(D.iram ? D.iram.ids : []);
const MODES = {
  speed: {vars: ["--mid", "--s7", "--s4", "--s5", "--s8"], what: "flagged functions",
    legend: [["--s8", "library arithmetic in its own loop"], ["--s5", "library arithmetic, called from a loop of its caller"], ["--s4", "stack frame 512 B+"], ["--s7", "60+ branches or 8+ loops"]],
    rank: i => { const m = i >= 0 && D.smell[i]; if (!m) return 0;
      return m[3] ? 4 : m[4] && m[5] >= 0 ? 3 : m[2] >= 512 ? 2 : m[0] >= 60 || m[1] >= 8 ? 1 : 0; }},
  flags: {vars: ["--mid", "--dn1", "--dn2", "--dn3"], what: "symbols that go with a flag",
    legend: [["--dn3", "held by a module whose flag saves 5 KB+"], ["--dn2", "flag saves 1-5 KB"], ["--dn1", "flag saves less"]],
    rank: i => { const f = i >= 0 && flagOf(i); if (!f) return 0; const p = -FLAGP[f].flash; return p >= 5120 ? 3 : p >= 1024 ? 2 : 1; }},
  iram: {vars: ["--mid", "--dn1", "--dn2", "--dn3"], what: "IRAM functions only flash code calls", share: true,
    legend: [["--dn3", "in IRAM, only flash code calls it: could move (review); a group: 50 %+ of its bytes"], ["--dn2", "15-50 %"], ["--dn1", "less"]],
    rank: i => IRAMC.has(i) ? 3 : 0},
};
function sizes() {
  const M = MODES[colorMode];
  for (const n of postorder(tree)) {
    if (n.leaf) { n.sz = byChange ? (Math.abs(n.d) > thr ? Math.abs(n.d) : 0) : n.v; n.sp = M && n.v ? M.rank(n.i) : 0; n.sn = n.sp ? 1 : 0; }
    else { n.sz = 0; n.sp = 0; n.sn = 0; for (const c of n.kids.values()) { n.sz += c.sz; n.sp = Math.max(n.sp, c.sp); n.sn += c.sn; } }
    // share modes: a group shows how much of it is ranked, not whether anything is
    if (M && M.share) {
      if (n.leaf) n.cb = n.sp ? n.v : 0;
      else { n.cb = 0; for (const c of n.kids.values()) n.cb += c.cb; const f = n.v ? n.cb / n.v : 0; n.sp = f >= 0.5 ? 3 : f >= 0.15 ? 2 : f > 0 ? 1 : 0; }
    }
  }
}

function squarify(items, x, y, w, h) {
  items = items.filter(n => n.sz > 0);
  const total = items.reduce((s, n) => s + n.sz, 0); if (!total || w <= 0 || h <= 0) return;
  let rest = items.sort((a, b) => b.sz - a.sz).map(n => ({n, a: n.sz * w * h / total}));
  let rx = x, ry = y, rw = w, rh = h;
  const worst = (row, side) => { const s = row.reduce((t, r) => t + r.a, 0); let mx = 0, mn = Infinity;
    for (const r of row) { mx = Math.max(mx, r.a); mn = Math.min(mn, r.a); } return Math.max(side * side * mx / (s * s), s * s / (side * side * mn)); };
  while (rest.length) {
    const side = Math.min(rw, rh); let row = [], best = Infinity, i = 0;
    while (i < rest.length) { const t = row.concat([rest[i]]); const r = worst(t, side); if (r <= best) { row = t; best = r; i++; } else break; }
    const s = row.reduce((t, r) => t + r.a, 0), thick = s / side; let off = 0;
    for (const it of row) { const len = it.a / thick;
      it.n.r = rw >= rh ? [rx, ry + off, thick, len] : [rx + off, ry, len, thick]; off += len; }
    if (rw >= rh) { rx += thick; rw -= thick; } else { ry += thick; rh -= thick; }
    rest = rest.slice(row.length);
  }
}

const SLOTS = ["--s1","--s2","--s3","--s4","--s5","--s6","--s7","--s8"];
const LIGHT = new Set(["--s4", "--mid", "--up1", "--dn1"]);
let view = "files", region = D.regions[0], colorMode = X ? "change" : "group", tree, focus, groupColor = {};
let hl = null, hlLabel = "", thr = 4, byChange = false;
const viewEl = document.getElementById("view"), regionsEl = document.getElementById("regions"), colorEl = document.getElementById("color");
regionsEl.innerHTML = D.regions.map(m => `<button data-r="${m}">${m}</button>`).join("");
colorEl.innerHTML = `<button data-c="group">Color: group</button>` + (X ? `<button data-c="change">change</button>` : "") + `<button data-c="speed">speed</button>` +
  (D.flags ? `<button data-c="flags">flags</button>` : "") + (D.iram ? `<button data-c="iram">iram</button>` : "");
viewEl.onclick = e => { if (e.target.dataset.v) { view = e.target.dataset.v; rebuild(); } };
regionsEl.onclick = e => { if (e.target.dataset.r) { region = e.target.dataset.r; rebuild(); } };
colorEl.onclick = e => { if (e.target.dataset.c) { colorMode = e.target.dataset.c; draw(); } };
if (X) {
  document.getElementById("diffctl").hidden = false;
  document.getElementById("thr").oninput = e => { thr = +e.target.value; document.getElementById("thrv").textContent = thr; draw(); changesTab(); };
  document.getElementById("bychange").onchange = e => { byChange = e.target.checked; draw(); };
}

function rebuild(keep) {
  const prev = keep && focus ? path(focus).map(n => n.name) : null;
  tree = finish(view === "dom" ? domTree(region) : fileTree(region), region); focus = tree;
  sizes();
  if (prev) for (const name of prev.slice(1)) { const c = [...focus.kids.values()].find(k => k.name === name && !k.leaf); if (!c) break; focus = c; }
  else if (view === "dom") {
    // step down through boxes that hold nearly everything (vector table -> reset -> main)
    for (;;) { const big = [...focus.kids.values()].filter(k => !k.leaf).sort((a, b) => b.sz - a.sz)[0];
      if (!big || big.sz < 0.9 * focus.sz) break; focus = big; }
  }
  draw();
}
function topGroup(n) { let p = n; while (p.parent && p.parent !== focus) p = p.parent; return p.name; }
function changeVar(d) {
  if (Math.abs(d) <= thr) return "--mid";
  const a = Math.abs(d), step = a >= 1024 ? 3 : a >= 128 ? 2 : 1;
  return (d > 0 ? "--up" : "--dn") + step;
}
function fill(n) {
  if (colorMode === "change") return changeVar(n.d);
  if (MODES[colorMode]) return MODES[colorMode].vars[n.sp];
  return groupColor[topGroup(n)] || "--other";
}
function path(n) { const p = []; while (n) { p.unshift(n); n = n.parent; } return p; }

function draw() {
  sizes();
  for (const b of viewEl.children) b.classList.toggle("on", b.dataset.v === view);
  for (const b of regionsEl.children) b.classList.toggle("on", b.dataset.r === region);
  for (const b of colorEl.children) b.classList.toggle("on", b.dataset.c === colorMode);
  const map = document.getElementById("map"); map.innerHTML = "";
  const W = map.clientWidth, H = map.clientHeight;
  const kidsOf = n => [...n.kids.values()];
  groupColor = {};
  kidsOf(focus).filter(k => k.sz > 0).sort((a, b) => b.sz - a.sz).forEach((k, i) => groupColor[k.name] = i < SLOTS.length ? SLOTS[i] : "--other");
  squarify(kidsOf(focus), 0, 0, W, H);
  const frag = document.createDocumentFragment();
  for (const g of kidsOf(focus)) {
    if (!g.r || !(g.sz > 0)) continue;
    const [x, y, w, h] = g.r;
    if (w < 1 || h < 1) continue;
    if (g.leaf || w < 40 || h < 30) { frag.appendChild(tile(g, x, y, w, h)); continue; }
    const box = document.createElement("div"); box.className = "box grp";
    Object.assign(box.style, {left: x + 1 + "px", top: y + 1 + "px", width: w - 2 + "px", height: h - 2 + "px"});
    box.innerHTML = `<div class="lab">${esc(g.name)} · ${kb(g.v)}${X && g.d ? ` <span class="${dcls(g.d)}">${sgn(g.d)}</span>` : ""}</div>`;
    box.onclick = e => { if (e.target === box) zoom(g); };
    hover(box, g);
    squarify(kidsOf(g), 0, 16, w - 2, h - 18);
    for (const c of kidsOf(g)) { if (!c.r || !(c.sz > 0)) continue; const [cx, cy, cw, ch] = c.r; if (cw >= 1 && ch >= 1) box.appendChild(tile(c, cx, cy, cw, ch)); }
    frag.appendChild(box);
  }
  map.appendChild(frag);
  const crumbs = path(focus);
  document.getElementById("crumbs").innerHTML = crumbs.map((n, i) => i === crumbs.length - 1 ? `<b>${esc(n.name)}</b> ${kb(n.v)}${X && n.d ? ` <span class="${dcls(n.d)}">${sgn(n.d)}</span>` : ""}` : `<a data-i="${i}">${esc(n.name)}</a> / `).join("");
  document.getElementById("crumbs").onclick = e => { if (e.target.dataset.i) zoom(crumbs[+e.target.dataset.i]); };
  legend(); hlInfo();
}
function hasHl(n) { if (n.leaf) return hl.has(n.i); for (const c of n.kids.values()) if (hasHl(c)) return true; return false; }
function tile(n, x, y, w, h) {
  const t = document.createElement("div"); const v = fill(n);
  t.className = "box leaf" + (LIGHT.has(v) ? " light" : "") + (hl && !hasHl(n) ? " dim" : "");
  Object.assign(t.style, {left: x + 1 + "px", top: y + 1 + "px", width: Math.max(0, w - 2) + "px", height: Math.max(0, h - 2) + "px", background: `var(${v})`});
  if (w > 46 && h > 16) t.innerHTML = `<div class="lab">${esc(n.name)}</div>`;
  t.onclick = () => !n.leaf ? zoom(n) : n.i >= 0 ? showCard(n.i) : n.removed ? showRemoved(n) : null;
  hover(t, n);
  return t;
}
function zoom(n) { focus = n; draw(); }
const tip = document.getElementById("tip");
function hover(el, n) {
  el.onmousemove = e => {
    if (e.target !== el && !e.target.classList.contains("lab")) return;
    e.stopPropagation();
    const share = (100 * n.v / tree.v).toFixed(2);
    tip.innerHTML = `<b>${esc(n.name)}</b><br>${kb(n.v)} · ${share} % of ${region}` +
      (X ? `<br>change ${sgn(n.d)}` : "") + (MODES[colorMode] && !n.leaf && n.sn ? `<br>${fmt(n.sn)} ${MODES[colorMode].what} inside` : "") +
      (colorMode === "flags" && n.leaf && n.i >= 0 && flagOf(n.i) ? `<br>goes with ${flagOf(n.i)} (saves ${fmt(-FLAGP[flagOf(n.i)].flash)} B)` : "") +
      (n.leaf && n.i >= 0 ? `<br><span class="muted">${esc(file(n.i))}${S[n.i][5] ? ":" + S[n.i][5] : ""}</span><br>retained ${kb(S[n.i][6])}` +
        (D.smell[n.i] ? `<br>${D.smell[n.i][0]} branches, ${D.smell[n.i][1]} loops, frame ${D.smell[n.i][2]} B` : "") : `<br><span class="muted">click to zoom</span>`);
    tip.style.display = "block";
    const tx = Math.min(e.clientX + 14, innerWidth - tip.offsetWidth - 8), ty = Math.min(e.clientY + 14, innerHeight - tip.offsetHeight - 8);
    tip.style.left = tx + "px"; tip.style.top = ty + "px";
  };
  el.onmouseleave = () => tip.style.display = "none";
}
function legend() {
  const el = document.getElementById("legend");
  const item = ([v, t]) => `<span><i style="background:var(${v})"></i>${esc(t)}</span>`;
  if (colorMode === "change") el.innerHTML = [["--dn3","shrank 1 KB+"],["--dn2","shrank 128 B+"],["--dn1","shrank"],["--mid",thr ? `within ±${thr} B` : "unchanged"],["--up1","grew"],["--up2","grew 128 B+"],["--up3","grew 1 KB+"]].map(item).join("");
  else if (MODES[colorMode]) el.innerHTML = [...MODES[colorMode].legend, ["--mid", "other"]].map(item).join("") + (MODES[colorMode].share ? "" : `<span>a group takes the color of the highest rank inside</span>`);
  else el.innerHTML = Object.entries(groupColor).filter(([, v]) => v !== "--other").map(([k, v]) => item([v, k])).join("") + item(["--other", "other"]);
}

// highlight: search, leads, modules
function setHl(ids, label) {
  hl = ids ? new Set(ids) : null; hlLabel = label || "";
  if (hl) {
    const hit = postorder(tree).filter(n => n.leaf && hl.has(n.i) && n.sz > 0);
    if (hit.length) {
      let common = path(hit[0]);
      for (const n of hit.slice(1)) { const p = path(n); let k = 0; while (k < common.length && common[k] === p[k]) k++; common = common.slice(0, k); }
      let f = common[common.length - 1]; if (f.leaf) f = f.parent; focus = f;
    } else focus = tree;
  }
  draw();
}
function hlInfo() {
  const el = document.getElementById("hlinfo");
  if (!hl) { el.innerHTML = ""; return; }
  let n = 0, b = 0; for (const i of hl) if (i >= 0 && S[i][1] && inRegion(S[i][3], region)) { n++; b += S[i][1]; }
  el.innerHTML = `${esc(hlLabel)}: ${fmt(n)} symbols, ${kb(b)} in ${region} · <a id="hlclear">clear</a>`;
  document.getElementById("hlclear").onclick = () => { document.getElementById("q").value = ""; setHl(null); };
}
function goHl(ids, label) { setTab("map"); setHl(ids, label); }
function goSym(i) { setTab("map"); if (!inRegion(S[i][3], region)) { region = D.regions.find(m => inRegion(S[i][3], m)) || region; rebuild(); } setHl([i], nm(i)); showCard(i); }

// symbol card
function link(i) { return `<a data-s="${i}" title="${esc(nm(i))}">${esc(nm(i))}</a>`; }
function rows(list, n = 25) {
  return list.slice(0, n).map(([i, extra]) => `<div>${link(i)}<span class="num">${extra}</span></div>`).join("") +
    (list.length > n ? `<div class="muted">… ${list.length - n} more</div>` : "");
}
function whyPath(i) {
  const prev = new Map([[i, -1]]); let q = [i], root = -1;
  while (q.length && root < 0) { const nx = []; for (const x of q) { if (S[x][8]) { root = x; break; } for (const [a] of inn[x]) if (!prev.has(a)) { prev.set(a, x); nx.push(a); } } q = nx; }
  const chain = []; for (let x = root; x >= 0; x = prev.get(x)) chain.push(x);
  return chain;
}
function showCard(i) {
  const s = S[i], sec = s[3] >= 0 ? SEC[s[3]].name : "?";
  const callers = inn[i].map(([a, c]) => [a, (c ? "call " : "ref ") + kb(S[a][1])]).sort((a, b) => S[b[0]][1] - S[a[0]][1]);
  const callees = out[i].map(([b, c]) => [b, (c ? "call " : "ref ") + kb(S[b][1])]).sort((a, b) => S[b[0]][1] - S[a[0]][1]);
  const dom = kids[i].map(k => [k, kb(S[k][6])]).sort((a, b) => S[b[0]][6] - S[a[0]][6]);
  const why = whyPath(i), sm = D.smell[i], lines = D.lines[i], inl = D.inl[i];
  const cl = (X && X.by_norm[region]) ? (s[1] - (X.by_norm[region][s[9]] || 0)) : null;
  document.getElementById("card").innerHTML =
    `<h2>${esc(s[0])}</h2><div class="kv"><span>size</span><span>${kb(s[1])}${cl ? ` <span class="${dcls(cl)}">(${sgn(cl)})</span>` : ""}</span>` +
    `<span>retained</span><span>${kb(s[6])} <span class="muted">goes with it</span></span><span>kind</span><span>${s[2]} · ${esc(sec)}</span>` +
    `<span>source</span><span>${src(F[s[4]], s[5])}</span>` +
    (sm ? `<span>speed</span><span>${sm[0]} branches · ${sm[1]} loops · frame ${sm[2]} B` + (sm[4] ? ` · ${sm[4]} library arithmetic calls, ${sm[3]} in loops` : "") +
      (sm[4] && sm[5] >= 0 ? ` · called from a loop of ${link(sm[5])}` : "") + `</span>` : "") +
    (flagOf(i) ? `<span>flag</span><span>goes with ${esc(flagOf(i))}: turning it off saves ${fmt(-FLAGP[flagOf(i)].flash)} B</span>` : "") +
    (IRAMC.has(i) ? `<span>IRAM</span><span>only flash code calls it: could move to flash (review)</span>` : "") + `</div>` +
    (dom.length ? `<a class="btn" data-hl="${i}">Highlight what goes with it (${fmt(descendants(i).length)} symbols)</a>` : "") +
    (lines ? `<h3>Bytes by source line</h3><div class="lst">${lines.map(([f, ln, n]) => `<div><span>${src(F[f], ln)}</span><span class="num">${fmt(n)} B</span></div>`).join("")}</div>` : "") +
    (inl ? `<h3>Inlined into it</h3><div class="lst">${inl.map(([o, n, f, ln]) => `<div><span title="from ${esc(F[f])}:${ln}">${esc(o)} <span class="muted">${src(F[f], ln)}</span></span><span class="num">${fmt(n)} B</span></div>`).join("")}</div>` : "") +
    `<h3>Why it is linked</h3><div class="lst">${why.length ? why.map(x => `<div>${link(x)}</div>`).join("") : "<span class='muted'>a root</span>"}</div>` +
    `<h3>Referenced by (${callers.length})</h3><div class="lst">${rows(callers)}</div>` +
    `<h3>References (${callees.length})</h3><div class="lst">${rows(callees)}</div>` +
    (dom.length ? `<h3>Goes with it (${dom.length})</h3><div class="lst">${rows(dom)}</div>` : "");
}
function showRemoved(n) {
  const old = (X.by_norm[region] || {})[n.norm] || 0, f = (X.files[region] || {})[n.norm];
  document.getElementById("card").innerHTML = `<h2>${esc(n.norm)}</h2><div class="kv"><span>status</span><span class="delta-dn">removed</span>` +
    `<span>was</span><span>${kb(old)}</span><span>source</span><span>${esc(f || "?")}</span></div>`;
}
document.getElementById("card").onclick = e => {
  if (e.target.dataset.s) showCard(+e.target.dataset.s);
  if (e.target.dataset.hl) setHl(descendants(+e.target.dataset.hl), "goes with " + nm(+e.target.dataset.hl));
};

// search: highlight every match; picking one from the list opens its card
const q = document.getElementById("q");
let qt;
q.oninput = () => {
  clearTimeout(qt);
  qt = setTimeout(() => {
    const t = q.value.toLowerCase();
    if (!t) return setHl(null);
    if (t.length < 3) return;
    const ids = []; lower.forEach((s, i) => { if (s.includes(t)) ids.push(i); });
    document.getElementById("hits").innerHTML = ids.filter(i => S[i][1]).sort((a, b) => S[b][1] - S[a][1]).slice(0, 30)
      .map(i => `<option value="${esc(S[i][0])}">${kb(S[i][1])} ${esc(F[S[i][4]])}</option>`).join("");
    setHl(ids, `"${q.value}"`);
  }, 200);
};
q.onchange = () => { const i = S.findIndex(s => s[0] === q.value); if (i >= 0) goSym(i); };

// tables with rows that lead to the map
const reg = [];
function goRow(ids, label) { reg.push([ids, label]); return `class="go" data-g="${reg.length - 1}"`; }
document.querySelector("main").addEventListener("click", e => {
  const tr = e.target.closest("tr.go"); if (!tr || e.target.closest("a[href]")) return;
  const [ids, label] = reg[+tr.dataset.g];
  if (ids.length === 1) goSym(ids[0]); else goHl(ids, label);
});
const table = (title, head, body, note = "") => body.length ? `<h3>${title}</h3>${note}<div class="tbl"><table><thead><tr>${head.map(h => `<th>${h}</th>`).join("")}</tr></thead><tbody>${body.join("")}</tbody></table></div>` : "";

// leads
(function () {
  const L = D.leads, el = document.getElementById("t-leads");
  el.innerHTML =
    `<p class="muted">From <code>csnug insights</code>. Expected = estimate × how the method did before (calibration log, at most 1). Always confirm with a build. Click a row to see its symbols on the map.</p>` +
    table("Flash", ["expected", "estimate", "method", "lead", "next"], L.flash.map(r => `<tr ${goRow(r.ids || [], r.what.slice(0, 60))}><td class="n">${fmt(r.expected)}</td><td class="n">${fmt(r.estimate)}</td><td>${r.method}</td><td>${esc(r.what)}${r.status ? ` <span class="muted">[${r.status}${r.actual != null ? " " + r.actual + " B" : ""}]</span>` : ""}</td><td><code>csnug lead SPEC ${esc(r.id)}</code></td></tr>`)) +
    table("Largest static RAM objects", ["bytes", "section", "object", "source"], L.ram.map(r => `<tr ${goRow([r.id], r.name)}><td class="n">${fmt(r.size)}</td><td>${esc(r.section)}</td><td>${esc(r.name)}</td><td>${esc(r.file || "?")}</td></tr>`)) +
    table("Library arithmetic inside loops", ["calls", "kind", "function", "line"], L.slow_in_loops.map(r => `<tr ${goRow([r.id], r.function)}><td class="n">${r.calls}</td><td>${esc(r.what)}</td><td>${esc(r.function)}</td><td>${esc(r.line)}</td></tr>`)) +
    table("Stack frames of 1 KB and more", ["bytes", "function", "source"], L.big_frames.map(r => `<tr ${goRow([r.id], r.name)}><td class="n">${fmt(r.frame)}</td><td>${esc(r.name)}</td><td>${esc(r.file || "?")}</td></tr>`));
})();

// modules
(function () {
  const el = document.getElementById("t-mods"), total = D.totals.flash || 1;
  const hasS = D.modules.some(m => m[4] != null), hasF = D.modules.some(m => m[5] != null);
  el.innerHTML = table("Python modules", ["retained", ...(hasS ? ["+ strings"] : []), ...(hasF ? ["flag off saves"] : []), "share", "module object", "source"],
    D.modules.map(([i, name, f, ret, extra, price, flag]) => `<tr ${goRow(descendants(i), "goes with " + name)}><td class="n">${fmt(ret)}</td>` +
      (hasS ? `<td class="n">${extra != null ? fmt(ret + extra) : ""}</td>` : "") +
      (hasF ? `<td class="n" title="${esc(flag || "")}, measured by csnug flags">${price != null ? fmt(price) : ""}</td>` : "") +
      `<td class="n">${(100 * ret / total).toFixed(1)} %</td><td>${esc(name)}</td><td>${src(f, 0)}</td></tr>`),
    `<p class="muted">Retained = what the linker drops when nothing uses the module object any more: its functions, types and tables, and code in py/ or lib/ that only this module reaches. ` +
    `+ strings adds the qstrs and messages only that code uses. Turning the module off saves more still, because the flag also removes <code>#if</code> code in other files; "flag off saves" is that price, measured by <code>csnug flags</code>. Click a row to see where the bytes are.</p>`) ||
    "<p class='muted'>No module objects found.</p>";
})();

// flags: what each CIRCUITPY_* flag costs (csnug flags)
(function () {
  const el = document.getElementById("t-flags");
  if (!D.flags) { document.getElementById("flagstab").hidden = true; return; }
  const P = D.flags.price, regs = D.regions;
  const ok = Object.entries(P).filter(([, r]) => r.flash != null).sort((a, b) => a[1].flash - b[1].flash);
  const bad = Object.entries(P).filter(([, r]) => r.error);
  el.innerHTML = `<p class="muted">Built with each flag set to 0 (<code>csnug flags</code>): bytes that turning it off saves. ` +
    `Negative: the flag is an optimization and turning it off costs bytes. Click a row with a module to see its code on the map (color: flags). The map shows only code the module object holds alone; ` +
    `the flag removes more (displayio code that the display refresh also reaches, <code>#if</code> code elsewhere), which is the price in this table.</p>` +
    table("Flags", [...regs.map(m => m + " saved"), "flag", "module object"], ok.map(([f, r]) => {
      const mi = D.flags.module[f];
      return `<tr ${mi != null ? goRow(descendants(mi), "goes with " + f) : ""}>` + regs.map(m => `<td class="n">${r[m] != null ? (r[m] ? fmt(-r[m]) : "0") : ""}</td>`).join("") +
        `<td>${esc(f)}</td><td>${mi != null ? esc(nm(mi)) : ""}</td></tr>`; })) +
    table("Flags that do not build alone", ["flag", "first error"], bad.map(([f, r]) => `<tr><td>${esc(f)}</td><td><code>${esc(r.error)}</code></td></tr>`),
      `<p class="muted">Another flag or the core needs them; turning them off takes the dependent flags too.</p>`);
})();

// IRAM candidates (ESP)
(function () {
  if (!D.iram) return;
  const el = document.getElementById("t-leads");
  el.innerHTML += table(`IRAM: ${kb(D.iram.bytes)} of ${kb(D.iram.total)} only flash code calls`, ["bytes", "component"],
    D.iram.groups.map(([g, b]) => `<tr ${goRow(D.iram.ids.filter((i, k) => D.iram.group[k] === g), "IRAM candidates in " + g)}><td class="n">${fmt(b)}</td><td>${esc(g)}</td></tr>`),
    `<p class="muted">Called directly, never through a stored address, and only from code in flash: such a call runs with the cache on. ` +
    `A review list: code that turns the flash cache off while it runs (spi_flash) must stay. Color: iram on the iram region shows them.</p>`);
})();

// changes
function changesTab() {
  if (!X) return;
  const el = document.getElementById("t-diff");
  let html = `<p class="muted">Changes of ±${thr} B and less are hidden (the slider on the map). Click a row to find the symbol.</p>`, any = false;
  for (const m of D.regions) {
    const old = X.by_norm[m] || {}, now = {};
    S.forEach(s => { if (s[1] && inRegion(s[3], m)) now[s[9]] = (now[s[9]] || 0) + s[1]; });
    now["[gaps]"] = regionGaps(m);
    const keys = new Set([...Object.keys(old), ...Object.keys(now)]);
    const all = [...keys].map(k => [k, (now[k] || 0) - (old[k] || 0), old[k] || 0, now[k] || 0]).filter(r => r[1]);
    const rows = all.filter(r => Math.abs(r[1]) > thr).sort((a, b) => Math.abs(b[1]) - Math.abs(a[1]));
    if (!all.length) continue;
    any = true;
    const hidden = all.length - rows.length, net = all.reduce((t, r) => t + r[1], 0);
    html += table(`${m.toUpperCase()}: ${sgn(net)}, ${rows.length} symbols changed` + (hidden ? ` (${hidden} small ones hidden)` : ""), ["change", "old", "new", "symbol"],
      rows.slice(0, 80).map(r => { const i = byNorm.get(r[0]);
        return `<tr ${i != null ? goRow([i], r[0]) : ""}><td class="n ${dcls(r[1])}">${sgn(r[1]).replace(" B", "")}</td><td class="n">${fmt(r[2])}</td><td class="n">${fmt(r[3])}</td><td>${esc(r[0])}${!r[2] ? " <span class='muted'>added</span>" : !r[3] ? " <span class='muted'>removed</span>" : ""}</td></tr>`; }));
  }
  el.innerHTML = any ? html : "<p class='muted'>No changes.</p>";
}
changesTab();

// table of the current region
function listTab() {
  const rowsR = S.map((s, i) => [i, s]).filter(([, s]) => s[1] && inRegion(s[3], region)).sort((a, b) => b[1][1] - a[1][1]).slice(0, 500);
  document.getElementById("t-list").innerHTML = `<p class="muted">Largest 500 symbols in ${region}. Click a row to find it on the map.</p><div class="tbl"><table><thead><tr><th>bytes</th><th>retained</th><th>symbol</th><th>source</th></tr></thead><tbody>` +
    rowsR.map(([i, s]) => `<tr ${goRow([i], s[0])}><td class="n">${fmt(s[1])}</td><td class="n">${fmt(s[6])}</td><td>${esc(s[0])}</td><td>${esc(F[s[4]])}${s[5] ? ":" + s[5] : ""}</td></tr>`).join("") + `</tbody></table></div>`;
}

addEventListener("resize", () => { if (!document.getElementById("t-map").hidden) draw(); });
rebuild();
</script></body></html>
"""


def circsnug_version():
    from circsnug import __version__

    return __version__


def github(url):
    m = re.match(r"(?:https://|git@)github\.com[:/](.+?)(?:\.git)?/?$", url or "")
    return f"https://github.com/{m.group(1)}" if m else None


def sources(commit):
    """GitHub base of the worktree and of each submodule at the build's
    commit, for source links: (repo, [[path, url, sha], ...])."""
    from circsnug import cli as sg

    def git(*args):
        r = subprocess.run(["git", "-C", sg.WORKTREE, *args], capture_output=True, text=True, encoding="utf-8", errors="replace")
        return r.stdout.strip() if not r.returncode else ""

    repo = github(git("remote", "get-url", "origin"))
    if not commit or not repo:
        return None, []
    subs = []
    for line in git("config", "--file", ".gitmodules", "--get-regexp", r"submodule\..*\.path").splitlines():
        key, path = line.split(" ", 1)
        url = github(git("config", "--file", ".gitmodules", key[: -len(".path")] + ".url"))
        tree = git("ls-tree", commit, path).split()
        if url and len(tree) >= 3 and tree[1] == "commit":
            subs.append([path, url, tree[2]])
    subs.sort(key=lambda s: -len(s[0]))
    return repo, subs


def main(argv, ensure_db):
    ap = argparse.ArgumentParser(prog="csnug viz")
    ap.add_argument("spec")
    ap.add_argument("--diff", help="older build to compare with")
    ap.add_argument("-o", "--out", help="HTML file (default: next to the database)")
    a = ap.parse_args(argv)
    db = ensure_db(a.spec)
    data = load(db)
    data["repo"], data["subs"] = sources(data["meta"].get("commit"))
    diff = diff_data(ensure_db(a.diff), data) if a.diff else None
    out = a.out or os.path.join(os.path.dirname(db), "viz.html" if not a.diff else "viz-diff.html")
    # "<" escaped, so no text in the data can end the script element
    page = PAGE.replace("__DATA__", json.dumps(data, separators=(",", ":")).replace("<", "\\u003c")).replace(
        "__DIFF__", json.dumps(diff, separators=(",", ":")).replace("<", "\\u003c")).replace("__VERSION__", circsnug_version())
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(page)
    print(out)
    print(f"{len(page) // 1024} KB, {len(data['syms'])} symbols", file=sys.stderr)


if __name__ == "__main__":
    from circsnug import cli as sg

    main(sys.argv[1:], sg.ensure_db)
