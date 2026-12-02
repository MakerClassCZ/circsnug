# Guide: the firmware map (`csnug viz`)

The page shows one CircuitPython build: where every byte of flash and RAM
is, why the linker kept it, and what could be saved or sped up. It is a
single HTML file that works offline and can be shared.

## Making one

```
csnug viz feather_m0_express:pt_BR                 # your checkout as it is
csnug viz feather_m0_express:pt_BR@main            # a commit or branch
csnug viz feather_m0_express:pt_BR --diff feather_m0_express:pt_BR@main   # what changed against main
csnug viz adafruit_feather_esp32s3_nopsram -o s3.html
```

Without `-o` the page goes next to the build's database (`viz.html`, or
`viz-diff.html` with `--diff`) and the path is printed. A build is made once;
later calls take it from the cache.

## Header

- **Name and commit** of the build. With `--diff`, the commit it is compared
  with.
- **Memory tiles.** FLASH and RAM; on ESP, IRAM, DRAM and RTC instead of RAM.
  The big number is the total. When comparing, the change is below it: red
  means memory grew, green that it shrank.

## Tabs

| Tab | What it is for |
|---|---|
| **Map** | The map: boxes by size, clicking, colors, search. |
| **Leads** | Savings leads ranked by expected bytes (same as `csnug insights`). |
| **Modules** | Python modules and what they cost. |
| **Flags** | The `CIRCUITPY_*` price list. Only when `csnug flags` ran for the build. |
| **Changes** | With `--diff` only: the changed symbols. |
| **Table** | The 500 largest symbols in the chosen memory region. |

A table row that highlights under the mouse can be clicked: it switches to the
map and shows its symbols there.

## The map

### Controls

- **By file / What goes with what**: two views of the same data.
  - *By file* nests boxes by source directory and file: "where in the code
    are the bytes".
  - *What goes with what* nests boxes by what holds what: a function's box
    holds everything the linker drops when nothing uses that function. It
    answers "what goes if I remove X". The map opens a few levels down
    (vector table → reset → main), since the top levels hold nearly everything.
- **flash / ram** (on ESP **flash / iram / dram / rtc**): the memory region.
- **Color:** what box colors mean, see below.
- **Highlight symbols or files**: from three characters on, every symbol whose
  name or file path contains the text is highlighted, the rest dims, and the
  map zooms to the smallest group holding all matches. The count and bytes
  show next to it; "clear" removes the highlight. Picking a name from the
  list opens its card.
- With `--diff` only:
  - **ignore ±N B** hides small changes (4 B by default). Such shifts come
    from alignment and literal pool layout, not from code changes.
  - **size by change**: box size is the size of the change, not of the symbol.
    Only changed symbols stay, so the biggest changes stand out.

### Moving around

- **Click a group** (directory, file, function with children) to zoom in.
- **Click a symbol** to open its card on the right.
- **Breadcrumbs** above the map go back up. The last one shows the group's
  size, and its change in a diff.
- **Hover** shows the size, the share of the region, and the file and line;
  for functions also what goes with them, and their branches, loops and stack
  frame.

### Colors

| Mode | What a color means |
|---|---|
| **group** | Tells groups at the current level apart. The color itself means nothing; the legend below names the groups. |
| **change** | Diff only. Blue: shrank; red: grew; three shades for up to 128 B, 128 B to 1 KB and over 1 KB. Gray: unchanged (within the threshold). |
| **speed** | Possibly slow code: **red** – library arithmetic (soft float, division, 64-bit operations) in a loop of the function; **pink** – such arithmetic in a function its caller calls from a loop; **orange** – a stack frame of 512 B or more; **purple** – 60+ branches or 8+ loops. A group takes the worst color inside. |
| **flags** | Code held by a Python module object, shaded by what turning the module's flag off saves: under 1 KB, 1–5 KB, over 5 KB. Only after `csnug flags`. |
| **iram** | ESP only, in the iram region: IRAM functions only flash code calls, which could live in flash. A group is darker the larger the share of its bytes. |

## Symbol card (right)

At the top:

- **size**: the symbol's own bytes. In a diff, the change in brackets.
- **retained / goes with it**: what disappears when nothing needs this
  symbol: itself and everything only it holds. A lower bound, see "How far to
  trust the numbers".
- **kind**: `func` is a function; `object` is data (tables, structs); `anon`
  is unnamed data (strings, jump tables, literals); `abs` is a function in the
  chip's ROM (ESP), which takes no flash. After the dot is the section
  (`.text`, `.rodata`, `.flash.text`, `.iram0.text`…).
- **source**: file and line, linked to GitHub at the build's commit; for
  submodules to their own repository at their commit.
- **speed**: conditional branches, loops, stack frame and library arithmetic
  calls (how many in loops), and a link to a caller that calls it from a loop.
- **flag**: the flag it goes with and what that flag saves.
- **IRAM**: on ESP, when it is a candidate to move to flash.

Then the lists:

- **Highlight what goes with it**: highlights everything that goes with the
  symbol on the map.
- **Bytes by source line**: which source lines produced the most code
  (inlined code included). Useful for big functions: it points at the macro
  or inlined helper that blows them up.
- **Inlined into it**: functions the compiler inlined into this one and their
  bytes, with the line they are called from.
- **Why it is linked**: a chain of references from a root (vector table,
  startup, module table) to this symbol. The shortest chain, not the only one.
- **Referenced by / References**: who refers to the symbol and what it refers
  to. `call` is a call, `ref` an address (a pointer in a table, a callback,
  data).
- **Goes with it**: symbols this one holds directly, ordered by what they hold.

Every name in the lists links to its card.

## Special names

| Name | Meaning |
|---|---|
| `[anon 0x… N B text: "…"]` | A string or data without a name; the preview shows how it starts. |
| `[jump table in F]` | A `switch` jump table in function F. |
| `[literal in F]` | A constant or address only function F loads. |
| `[gaps]` | Padding between symbols (alignment). |
| `X (itself)` | In "What goes with what", X's own bytes, as opposed to what hangs below it. |
| `X (removed)` | In a diff, a symbol the new build does not have. Zero size, it carries only the change; click shows its old size. |
| `…$constprop$0`, `.isra`, `.part` | A copy of a function the compiler changed (a constant folded in, split). Diffs count it as the original function. |
| `<build>/…` | Files generated by the build (qstrs, translations, pin tables). |
| `<toolchain>/…` | Code from the compiler's libraries (libgcc, newlib). |

## Leads

The **Flash** table lists savings candidates:

- **expected**: the estimate scaled by how the same method did in past
  measurements (never more than the estimate).
- **estimate**: the method's raw estimate.
- **method**:
  - `dupe`: identical or similar functions or data that could be merged;
  - `inline`: a function inlined in many places that could be one call;
  - `refcost`: many addresses of similar objects (messages, for example) that
    a cheaper reference such as an index could replace.
- **lead**: what it is. A status from the ledger in brackets, like
  `[measured 92 B]` (tried, saved 92 B). Rejected and done leads are not shown.
- **next**: `csnug lead SPEC ID` prints everything needed to judge it (source,
  callers, a diff between duplicates, the method's history).

Further tables: the largest static RAM objects, library arithmetic in loops,
stack frames of 1 KB and more, and on ESP the IRAM candidates by component.

## Modules

One row per Python module (its module object, such as `math_module`):

- **retained**: what goes when nothing uses the module object (its functions,
  types, tables, and code only it uses).
- **+ strings**: plus the qstrs and messages only that code uses.
- **flag off saves**: the real saving of turning the module's flag off,
  measured by a build (`csnug flags`).
- **share**: share of flash.

The real saving is usually higher than the estimate, because the flag also
removes `#if` code in other files. Example on feather_m0 pt_BR: math
7,276 / 7,485 / 7,512 B.

## Flags

The flag price list: what turning off each enabled `CIRCUITPY_*` saves (flash,
RAM, per region on ESP). A negative number means the flag is an optimization
and turning it off makes the firmware larger. The second table lists flags
that cannot be turned off alone, with the first build error: a dependency
(another module or the core needs it) or a missing `#if` in other code.

## Changes (`--diff` only)

For each memory region: the total change and the changed symbols, largest
change first, with old and new size and an `added` or `removed` mark. Changes
below the map's threshold are hidden, and the count of hidden ones is shown.
Click a row to find the symbol on the map.

## How far to trust the numbers

- **Sizes and changes are exact**: read from the linked firmware. The
  diagnostic build equals a normal one byte for byte.
- **retained** is a lower bound. For a whole module it is within 85–97 %, but
  it cannot see `#if` code elsewhere; `csnug flags` gives the real price.
- **Lead estimates** are upper bounds. Inline estimates are often 3–5 times
  too high (hence the lower expected). Confirm every saving with a build:
  `csnug try`, or a build and `csnug matrix`.
- **speed** is static analysis, not timing. "In a loop" says nothing about
  how often it runs, and calls through pointers (Python type methods) are not
  seen.
- **iram** is a review list: code that turns the flash cache off while it runs
  (`spi_flash`) must stay in IRAM.

## Typical uses

**Looking for savings.** Leads → the top rows → `csnug lead SPEC ID` → try it
with `csnug try`. Or Modules / Flags for big parts a board does not need.

**What did a PR do.** `csnug viz BOARD:LANG@pr:N --diff BOARD:LANG@main`,
color change, turn on size by change, the Changes tab.

**Why is X in the firmware.** Type X in the search, open its card, read "Why
it is linked" and "Referenced by". "What goes with what" shows what it hangs
under.

**Where is slow code.** Color speed, zoom into red and pink, then "Bytes by
source line" and the source link on the card.

**ESP: IRAM is full.** Region iram, color iram, the dark groups; the list in
Leads. Confirm a move with a build and `csnug diff --mem iram`.
