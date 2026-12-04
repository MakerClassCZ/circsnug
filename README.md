# circsnug

Where the bytes of a CircuitPython build go, why they are linked in, and what
could shrink.

circsnug turns a CircuitPython build into a queryable database of where every
flash and RAM byte goes and why it is linked in. The build stays
byte-identical to a normal one, and it works on ARM (SAMD, nRF, RP2040/RP2350),
RISC-V and Xtensa ESP32. It answers questions like what a module or
`CIRCUITPY_*` flag really costs (by building without it), what a PR changed
on each board and language, and where code could shrink or slows down
(duplicate functions, inlined helpers, IRAM code on ESP, soft float or
division in loops). It has an interactive HTML map, and every lead it
suggests can be measured by an actual build.

## Install

You need a CircuitPython checkout that builds (submodules fetched, the ARM
toolchain for ARM ports; ESP-IDF is taken from `ports/espressif/esp-idf`),
Linux, macOS or WSL, and Python 3.9 or newer. The builds run the `python3` on
PATH, so CircuitPython's `requirements-dev.txt` must be installed there (or in
a venv that is active when you run `csnug`). ESP32 builds use the ESP-IDF
Python environment instead.

With [uv](https://docs.astral.sh/uv/):

```
uv tool install git+https://github.com/MakerClassCZ/circsnug
```

or with pipx, or plain pip:

```
pipx install git+https://github.com/MakerClassCZ/circsnug
python3 -m pip install --user git+https://github.com/MakerClassCZ/circsnug
```

This installs the `csnug` command (also `circsnug`). Upgrade with
`uv tool upgrade circsnug`, `pipx upgrade circsnug`, or the pip command with
`--upgrade`. To try it without installing:
`uvx --from git+https://github.com/MakerClassCZ/circsnug csnug guide`.

To work on the tool itself, install it editable from a clone:

```
git clone https://github.com/MakerClassCZ/circsnug
cd circsnug
python3 -m pip install --user -U pip setuptools   # old distros: editable installs need pip >= 21.3
python3 -m pip install --user -e .
```

Configuration is optional. Settings come from the environment, or from
`~/.config/circsnug/config.json`:

| Setting | Environment | Default |
|---|---|---|
| `worktree` | `CSNUG_WORKTREE` | the CircuitPython checkout around the current directory |
| `arm_toolchain` | `CSNUG_ARM_TOOLCHAIN` | the `arm-none-eabi-gcc` on PATH |
| `cache` | `CSNUG_CACHE` | `~/.cache/circsnug` |
| | `CSNUG_DATA` | `~/.local/share/circsnug` (your calibration log and lead ledger) |

```json
{"worktree": "~/circuitpython", "arm_toolchain": "~/arm-gnu-toolchain-14.2.rel1-x86_64-arm-none-eabi"}
```

## Quick start

A build is named `BOARD[:LANG][@REF]`: `feather_m0_express:pt_BR`,
`metro_m4_express@main`, `adafruit_fruit_jam@pr:12012`. Without `@REF` it is
your checkout as it is, uncommitted changes included. The first use builds
it (about a minute on ARM, 4-7 minutes on ESP32); later uses take it from the
cache.

```
cd ~/circuitpython
csnug insights feather_m0_express:pt_BR      # ranked leads for savings
csnug viz feather_m0_express:pt_BR           # interactive HTML map
csnug viz feather_m0_express:pt_BR@pr:12012 --diff feather_m0_express:pt_BR@main
csnug pr 12012 feather_m0_express:pt_BR      # markdown report for a PR
csnug guide                                  # which command answers which question
```

## What it can do

| Question | Command |
|---|---|
| Where are the bytes? | `viz`, `top`, `files`, `ram`, `iram` |
| Why is X linked in, and what goes if X goes? | `why`, `refs`, `card`, `dominated` |
| What could shrink? | `insights`, `dupes`, `inlines`, `refcost`, `strings` |
| What does a `CIRCUITPY_*` flag really cost? | `flags BOARD[:LANG]` builds with each enabled flag off |
| What did a change or PR do, on which boards? | `diff`, `report`, `pr`, `matrix SET OLD NEW` |
| Does a lead really save bytes? | `lead SPEC ID` to judge it, `try BOARD ID` to build and measure it |
| Where could it be slow? | `smells`: soft float, 64-bit and division in loops, big stack frames, branchy functions |
| What may the code do? | `raises`, `context`, `locks`: exceptions, code outside the VM, locks held over raising calls |
| Does a function or protocol field keep its promise not to raise? | `noraise` checks the notes in the source; `protos` lists the protocol tables |
| Where did it crash? | `addr SPEC 0x…`: function, source line and callers of a crash address |

`csnug matrix samd21` measures one change on a set of boards and languages
(sets live in `circsnug/sets.json`). `csnug ledger` lists leads that were
measured, rejected or done. Every query takes `--json` for scripts and agents.

The HTML map is one self-contained file: a treemap by file or by what holds
what, symbol cards with source links at the build's commit, bytes per source
line, inlined functions, color modes for changes, speed, flag prices and ESP
IRAM, and tables for leads, modules, flags and changes. See
[docs/viz-guide.md](docs/viz-guide.md) ([česky](docs/viz-guide.cs.md)).

## Commands

Every command takes a build, `BOARD[:LANG][@REF][+VAR=VALUE]`, or a `.db`
file, builds it if it is not cached, and most take `--json`.
`csnug guide` prints the same map from questions to commands in the
terminal: it is the place to start when you are not sure which one to use.

**Builds and the cache**

| Command | What it does |
|---|---|
| `csnug db SPEC [--rebuild]` | Builds the board if needed and prints the database path. |
| `csnug ls` | Lists the cached builds. |
| `csnug viz SPEC [--diff OLD] [-o FILE]` | Writes the interactive HTML map; with `--diff`, colored by what changed against OLD. |
| `csnug profile SPEC [-o FILE]` | What of the firmware changes how much RAM Python code takes on the board: built-in names and modules, structure sizes, where `.mpy` code lives (JSON). |

**Where the bytes are**

| Command | What it does |
|---|---|
| `csnug top SPEC [--retained]` | Largest symbols; `--retained` ranks by what goes with each one. |
| `csnug files SPEC [--by dir]` | Bytes per source file or directory. |
| `csnug ram SPEC [--mem iram\|dram] [--by dir]` | Static RAM by section, symbol, file or directory (on ESP per region). |
| `csnug iram SPEC` | ESP: IRAM functions that only flash code calls, which could move to flash (a review list). |
| `csnug strings SPEC [--symbol X]` | qstrs and messages: those only one file uses, and with `--symbol` what goes with X including its strings. |

**Why something is linked in**

| Command | What it does |
|---|---|
| `csnug card SPEC NAME` | One symbol: size, source, retained size, dominator, clones. |
| `csnug refs SPEC NAME` | Who references it and what it references. |
| `csnug why SPEC NAME` | The shortest chain of references from a root, and its dominators. |
| `csnug dominated SPEC NAME` | Everything that would go if NAME went. |

**What could shrink**

| Command | What it does |
|---|---|
| `csnug insights SPEC` | Ranked leads from all analyses, scaled by how each method did before. Start here. |
| `csnug lead SPEC ID` | Everything needed to judge one lead: members, source at the build's commit, bytes per line, callers, past results. |
| `csnug dupes SPEC` | Identical, near-identical and similar functions, and repeated data. Same code that points at different targets is listed as `constants`, with no saving. |
| `csnug inlines SPEC [--name F]` | Functions inlined in many places, with an estimate of what an out-of-line copy would save. |
| `csnug refcost SPEC` | ARM: literal-pool address words per group of targets (cost of pointers). |
| `csnug flags SPEC [--only A,B]` | The real price of each enabled `CIRCUITPY_*` flag: builds the board without it (one build per flag, resumable). |

**Measuring changes**

| Command | What it does |
|---|---|
| `csnug diff OLD NEW [--by file] [--mem ram]` | Per-symbol size changes between two builds. |
| `csnug report OLD NEW` | A markdown report for a PR comment. |
| `csnug pr N BOARD[:LANG]` | The report for pull request N, both sides built for you. |
| `csnug matrix SET [OLD [NEW]]` | One change on a set of boards and languages (`samd21`, `arm`, `esp` in `sets.json`), with flash left over. |
| `csnug try BOARD[:LANG] ID… [--inline N] [--patch F]` | Measures leads by building them: applies the change, builds, records the result, restores the checkout. |
| `csnug measure OLD NEW --change … --method … --predicted N` | Records a measured saving next to its prediction. |
| `csnug log` | Past predictions next to actual results, per method. |
| `csnug ledger [--all]`, `csnug mark ID STATUS` | Leads that were measured, rejected or done; set a lead's status. |
| `csnug common` | Leads found in several cached builds: shared code that pays on many boards. |

**Speed**

| Command | What it does |
|---|---|
| `csnug smells SPEC [--only slow,complex,frames,lines,recursion]` | Library arithmetic (soft float, division, 64-bit) in loops or in functions called from a loop, branchy functions, large stack frames, code-heavy source lines, recursion. |

**What the code may do**

These read the direct calls between functions. A call through a pointer (a type slot, a
callback) cannot be followed in machine code, so a function that makes one is "unknown",
never "never". Results hold for that board, because each board inlines differently.

| Command | What it does |
|---|---|
| `csnug raises SPEC [--file F \| --name N]` | Whether each function may raise a Python exception, and the chain of calls to `nlr_jump`. |
| `csnug context SPEC [--entry N…]` | Interrupt handlers, background callbacks and tasks that reach the Python heap, an exception or Python code. |
| `csnug locks SPEC` | Places where a lock is taken and then a call may raise with no cleanup registered: a list to read, not findings. |
| `csnug addr SPEC ADDRESS…` | Function, source line and callers of addresses from a hard fault or an ESP backtrace. |
| `csnug protos SPEC [--type T]` | Tables of function pointers (protocols such as `lvgl_protocol_t`) and the function in each field, found through debug info. |
| `csnug noraise SPEC [--field T.F] [--assume F…]` | Checks the `noraise` notes in the source: none of the functions they name, or put in the field they name, may raise. Exit status 1 if one may. `--assume` takes a function as never raising, like an `assume-noraise` note. |

A note is a string in a section the board never loads: builds with and without notes were
byte for byte the same on feather_m0_express (LTO) and adafruit_metro_esp32p4.

```c
#define CIRCUITPY_ANALYSIS_NOTE(text) \
    __asm__ (".pushsection .circuitpy.analysis,\"\"\n.asciz \"" text "\"\n.popsection")
#define CIRCUITPY_NORAISE(what) CIRCUITPY_ANALYSIS_NOTE("noraise " #what)
#define CIRCUITPY_ASSUME_NORAISE(fn) CIRCUITPY_ANALYSIS_NOTE("assume-noraise " #fn)

CIRCUITPY_NORAISE(lvgl_protocol_t.detach);     // every function put in this field
CIRCUITPY_NORAISE(displayio_lvgl_group_detach);  // this function
CIRCUITPY_ASSUME_NORAISE(lv_draw_buf_destroy);   // taken as never raising, not checked
```

**The tool itself**

| Command | What it does |
|---|---|
| `csnug guide` | Which command answers which question. |
| `csnug skill install [DIR…]` | Installs the skill that teaches an AI agent to use csnug into `~/.claude/skills` and `~/.agents/skills`. |
| `csnug test [--quick\|--update]` | Regression checks on the fixture ELFs. |

## How far to trust the numbers

- **Sizes and diffs are exact.** They come from the linked firmware, and the
  diagnostic build equals a normal build byte for byte. Changes of a few
  bytes in unrelated functions are layout noise.
- **retained** ("what goes if this goes") is a lower bound. It matches whole
  modules within a few percent but cannot see `#if` code elsewhere; `flags`
  gives the real price of a flag.
- **Lead estimates are upper bounds.** Each method is scaled by how it did in
  past measurements (`csnug log`); inline estimates are often 3-5 times too
  high. Confirm every saving with a build.
- **`smells` is static.** "In a loop" does not say how often the loop runs,
  and calls through function pointers are not seen.

[docs/agent.md](docs/agent.md) is the full workflow for hunting savings,
written so an AI agent can follow it too. `csnug skill install` gives Claude Code
and Codex a short version that loads when a task needs it.

Errors say what to do next: a name that matches no symbol exits with status 1
and lists close names, and a listing that was cut says how many rows it left out.

## How it works

`build.sh` builds the board with `-g`, `-fdebug-prefix-map` and
`-Wl,--emit-relocs` passed through `CFLAGS_MOD`, so nothing in the checkout
changes and the firmware bytes stay the same. The graph comes from the
relocations (ARM, RISC-V) or from decoding calls and literal loads (Xtensa,
where linker relaxation drops relocations); sources and inlining come from
DWARF; code without debug info (ESP Wi-Fi and BT blobs) is attributed from
the linker map. Dominators of the reference graph give the retained sizes.

## Tests

`csnug test` rebuilds databases from fixture ELFs (one diagnostic build per
architecture) and checks them against `tests/expected.json`, so a change to
the analysis shows up. The fixtures are large and not published yet; a script
that builds them will follow. Until then the tests are for working on the
tool itself, and using it does not need them.

## License

MIT
