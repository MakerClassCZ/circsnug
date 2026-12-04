# circsnug: finding flash savings in CircuitPython firmware

A queryable size database built from one diagnostic ELF. Use it to find where the
bytes are and why they are linked in, then prove every saving with a build.
This file is the workflow for an agent (or a person) hunting savings; README.md
has the installation and an overview.

## Workflow

Everything goes through `csnug`. A build is named `BOARD[:LANG][@REF]`; csnug
finds the port, builds the diagnostic ELF and the database once, and caches
them in `~/.cache/circsnug/BOARD/LANG/<commit>[-d<diff>]/`. Without `@REF` it
is the CircuitPython checkout (the one around the current directory, or
CSNUG_WORKTREE) as it is, uncommitted changes included. `csnug guide` maps
questions to commands.

1. Start with the leads: `csnug insights feather_m0_express:pt_BR` (all analyses,
   ranked, estimates scaled by the calibration log), and look at the build:
   `csnug viz feather_m0_express:pt_BR` writes an HTML map (treemap, symbol cards,
   leads; `--diff OLD` colors what changed).
2. Judge a lead in one call: `csnug lead feather_m0_express:pt_BR ID` (the id from
   `insights`) prints its members with source at the build's commit, bytes per
   line, inlined functions, callers, a diff of duplicate members and how the
   method did before. Dig further with `card`, `refs`, `why`, `dominated`,
   `inlines --name`, `dupes`. `--json` output is compact.
3. Write down a hypothesis and a predicted saving before changing code, and
   build the base while the worktree is clean (`csnug db feather_m0_express:pt_BR`;
   it is then cached under the commit, so `@HEAD` finds it later).
4. Make the change in the worktree, then compare it with the commit:
   ```
   csnug diff feather_m0_express:pt_BR@HEAD feather_m0_express:pt_BR
   csnug measure feather_m0_express:pt_BR@HEAD feather_m0_express:pt_BR --change "what" --method inline --predicted 370
   ```
5. Before a PR, check the saving on the boards and languages that matter and
   that nothing else grew: `csnug matrix samd21` (or `arm`, `esp`; sets in
   sets.json) compares HEAD with the worktree on each board and prints the
   flash change, other regions and flash left over. With local changes the
   bases must be cached: `git stash; csnug matrix samd21 --bases; git stash pop`.
   Two refs work too: `csnug matrix arm main my-branch`.
   `csnug common` lists leads found in several cached builds: shared code that
   pays on many boards.

Someone else's change: `csnug pr 12012 feather_m0_express:pt_BR` builds the merge
base and the PR head (for a merged PR: the merge commit and its first parent)
and prints a markdown report. `csnug ls` lists cached builds.

RAM: `ram SPEC` lists RAM sections and the largest static objects (`--by dir`,
`--section .bss`, `--mem iram|dram` on ESP); `diff --mem ram` compares two builds.
On SAMD21 whatever static RAM is freed goes to the Python heap; `.data` also
costs its size in flash.

Tool changes: `csnug test` rebuilds databases from the fixture ELFs in
~/.cache/circsnug/fixtures (CSNUG_FIXTURES) and checks them against tests/expected.json (`--quick`: ARM only;
`--update` after an intended change). The calibration log (measured results; the ones that ship with the tool in
circsnug/data plus your own in ~/.local/share/circsnug) scales the estimates.

Ledger: every lead has a stable id, and ~/.local/share/circsnug/leads.jsonl keeps its status (open,
measured, rejected, done, wontfix). `insights` hides rejected and done leads
and shows what measured ones saved; `csnug ledger` lists them, `csnug mark ID done
--pr 12345` closes one, `measure ... --lead ID` records a result.
`csnug try BOARD:LANG ID... [--inline N] [--patch F]` measures leads unattended
on the clean worktree: it applies the change (inline leads: a noinline
attribute on the definition in a .c file; others need --patch), builds,
logs the result in the calibration log and the ledger, and restores the
worktree. More than 8 B saved is "measured" (check other boards before a
PR), less is "rejected". Do not run two csnug commands that build at once: they
share the worktree.

Config flags: a spec takes make variables, `BOARD:LANG@REF+CIRCUITPY_MATH=0`,
cached like any build. `csnug flags SPEC` builds the board with each enabled
`CIRCUITPY_*` flag off (one build per flag, ~1.5 min on ARM, 5-8 min on ESP;
`--only A,B`), prints what each saves per region and keeps it in flags.json
next to the base build; a rerun continues. A flag that other flags need fails
to build and is listed as such. This is the real price of a flag; `retained`
of a module object is only a lower bound.

## How far to trust each number

- **Sizes, files, diffs**: exact. Changes of ±4 B in unrelated functions are layout
  noise (alignment, literal pools).
- **retained** ("what goes if this symbol goes"): good for a whole module object
  (math: 7276 predicted, 7512 actual). It is not what a config flag saves: flags also
  remove `#if` code inside other functions (paralleldisplaybus: 40 vs 1468).
- **inlines estimate**: an upper bound, often 3–5 times too high. Copies that
  all sit in one function get 0 (4 of 4 measured saved 8 B or less). Bytes credited to
  an inlined copy include argument setup that stays after the change. Thin wrappers
  can even grow (mp_get_buffer_raise: +4 B).
- **dupes potential**: an upper bound. Merging needs a parameter and costs a few
  bytes per call site. The `similar` kind (different sizes, same file) found the
  usb_cdc read/write loops: 184 predicted, 192 saved. Copies with the same code that
  point at different targets (kind `constants`) get 0: each caller would have to pass
  the target in (mp_raise_* wrappers as macros: 64 predicted, +776 B measured).
- **refcost**: bytes of 4-byte addresses in literal pools per target group. A large
  group of many small targets hints at a cheaper reference scheme. translation#
  showed 1608 B; switching to indices saved 836 B, because an index still costs a
  2-byte move per use.
- `log show` lists past predictions next to actual results, per method. Check it
  before trusting a new estimate.

## Gaps in the data

- qstrs are referenced by number, not by pointer, so qstr bytes are not edges.
  Removing code also shrinks `mp_qstr_const_blob` and `translation_blob`.
  `build.sh` keeps the per-file qstr and message lists (makeqstrdefs), and
  `strings SPEC --symbol X` adds what only X's code uses to its retained size
  (math 7276 -> 7485, measured 7512); `strings SPEC` lists strings unique to
  one file. The lists are per file, not per function, so strings of code the
  linker dropped inside a live file are not found. The viz Modules tab shows
  retained, + strings and, after `csnug flags`, the measured flag price.
- Edges: ARM Thumb from relocations (absolute words, BL, B/B.W tail calls); RISC-V
  (ESP32-C3/C6) from RELA symbol + addend; Xtensa (ESP32, S2, S3) by decoding
  CALLn/J/L32R in every function body, because linker relaxation turns L32R +
  CALLX into CALL without a relocation. Literal-pool words become [anon] nodes
  owned by the function that loads them. A 4-byte word with one target (a
  shared literal or const pointer) is a leaf: the functions that load it get
  the edge to the target, so it does not "retain" what it points to. `refcost` is ARM only.
- A config flag or `#if` change is decided by a build, not by the graph.
- Diagnostic builds equal normal builds byte for byte (`build.sh --verify`):
  the flags go in through the environment (CFLAGS_MOD), nothing in the
  worktree changes. Builds made before 2026-12-02 edited the Makefile and carry
  `-dirty` in the version string (+16..24 B); they are in ~/.cache/circsnug/old-dirty and
  must not be compared with new ones.

## ESP32

`build.sh` loads ESP-IDF itself for `espressif` (~4–7 min per board) and keeps
the linker map next to the ELF; `build` uses it to name the archive member of code
without debug info (Wi-Fi, BT and PHY blobs), so files are ~99 % attributed.
Verify reports a few differing bytes in `.flash.appdesc` and gzipped web files:
build time stamps, layout identical.

`iram SPEC` lists IRAM functions that only flash code calls directly (on
Xtensa an L32R must feed a CALLX of the same register; a taken address is a
callback or ISR and does not count): S3 7.1 KB, C3 7.5 KB, grouped by
component. A review list: code that turns the flash cache off while it runs
(spi_flash) must stay; move one by a linker fragment and check with a build.

Memory regions: `ram DB --mem iram|dram|rtc`, `diff --mem iram`, and `report`
lists every region. IRAM code is in flash too (loaded at boot). Tightest in CI
(2026-12-02): S2 DRAM 96 %, ESP32 IRAM 85 %, c3s-2m flash 22.9 KB free.

## Speed: `smells`

`smells DB [--only slow,complex,frames,lines,recursion] [--all]` lists:
- library arithmetic at call sites (soft float/double, 64-bit div/mul/shift,
  32-bit div), with the source line and whether the call is inside a loop
  (natural loops: dominator back edges per function, Xtensa LOOP too) or in a
  function its direct caller calls from a loop (one level up; deeper
  propagation drowns in the interpreter loop, and calls through type slots
  are not seen); libm, libgcc and libc callers only with `--all`;
- functions with the most conditional branches, loops and indirect calls;
- the largest stack frames (from the prologue);
- source lines that expand into the most code (macros, inline helpers);
- recursion (call cycles; big ones run through exceptions and the GC).

"In a loop" says nothing about how often the loop runs: read the code. Checked
2026-12-02: TileGrid.c:804-818 divides per pixel on displays with depth < 8
(SSD1306 on SAMD21); synthio divisions are per voice per buffer, not per
sample; ESP32-S3 float division is a library call (`__divsf3`).

## What the code may do: `raises`, `context`, `locks`, `addr`

These read the direct calls in the build. A call through a pointer (a type slot, a
callback) cannot be followed, so such a function is "unknown", never "never".
`circsnug/data/skill/references/behaviour.md` explains each answer.

- `raises SPEC --file DIR` or `--name F`: may it raise a Python exception, and the
  chain of calls to `nlr_jump`. Paths stop at functions that reset the board.
- `context SPEC`: interrupt handlers, background callbacks and tasks that reach the
  Python heap, an exception or Python code. Checked 2026-12-04 on feather_m0_express:
  `dma_callback_fun` (a background callback) can raise "Internal audio buffer too small".
- `locks SPEC`: a lock, then a call that may raise, with no cleanup. A list to read:
  a try-lock whose failure branch raises, or a lock a file holds until it is closed,
  shows up too.
- `addr SPEC 0x...`: function, line and callers of a crash address; ESP backtrace
  pairs `0xPC:0xSP` work as they are.
- `noraise SPEC [--field TYPE.FIELD]`: checks the notes in `.circuitpy.analysis`
  (`noraise FUNC`, `noraise TYPE.FIELD`, `assume-noraise FUNC`; README shows the macros).
  `protos SPEC --type T` lists the protocol tables behind a field. Checked 2026-12-04 on
  ESP32-P4: `lvgl_protocol_t.root_obj` and `.set_in_group` pass, `.detach` is unknown in three
  tables and a false "may raise" in VideoBuffer (the raising branch needs the video shown).

Checked 2026-12-04 on adafruit_metro_esp32p4: no function of the LVGL library reaches
`nlr_jump` by direct calls (531 never, 320 only through pointer calls).
