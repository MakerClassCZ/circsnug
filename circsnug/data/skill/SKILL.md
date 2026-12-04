---
name: circsnug
description: Answers questions about a CircuitPython firmware build with the csnug command - where the flash and RAM go, why a symbol is linked in, what could shrink and by how much, what a change or pull request did to the size, which C functions may raise a Python exception, what interrupts and background callbacks reach (heap, exceptions, Python code), locks held over raising calls, and which source line a crash address is. Use when working on CircuitPython C code and the question is about firmware size, a flash or RAM overflow, saving bytes, a size regression, exception safety (nlr, mp_raise, cleanup), code running outside the VM, or a hard fault or ESP backtrace.
---

# circsnug

`csnug` builds a CircuitPython board once with debug info, turns the ELF into a database,
and answers questions about it. Run it inside a CircuitPython checkout (or set
`CSNUG_WORKTREE`). `csnug guide` maps questions to commands; `csnug CMD --help` gives the
options of one.

A build is named `BOARD[:LANG][@REF]` and comes first after the command:
`csnug top feather_m0_express:pt_BR`. Without `@REF` it is the checkout as it is, uncommitted
changes included. `@HEAD`, a branch, a sha or `pr:12012` build that commit. The first build
of a board takes 1-8 minutes; later ones come from the cache (`csnug ls`). Never run two
commands that build at the same time: they share the checkout.

Every listing says when it was cut (`[30 of 3536 shown; -n 3536 shows all]`). Add `--json`
for compact JSON. A name that matches no symbol exits with status 1 and lists close names.

## Saving flash

1. `csnug insights SPEC` lists ranked leads with an id. `csnug lead SPEC ID` shows one with
   its source, callers and how the method did before.
2. Write down what you will change and the bytes you expect to save.
3. Build the base while the checkout is clean: `csnug db SPEC`.
4. Change the code, then `csnug diff SPEC@HEAD SPEC` and
   `csnug measure SPEC@HEAD SPEC --change "what" --method METHOD --predicted N`.
5. Before a pull request: `csnug matrix samd21` (or `arm`, `esp`) checks the change on a set of
   boards, and `csnug report OLD NEW` writes the size table for the PR.

Estimates are upper bounds; only a build decides. Inlining estimates have been 3-5 times
too high. See [references/sizes.md](references/sizes.md) for how far each number can be
trusted, and the questions each command answers.

## What the code may do

From the call graph of the build. A call through a pointer (type slots, callbacks) cannot be
followed in machine code: such functions are "unknown", never "never".

- `csnug raises SPEC --file shared-module/displayio` or `--name FUNC`: may it raise a Python
  exception, and the chain of calls to `nlr_jump`. A function that never raises needs no
  `nlr_push` or cleanup callback around it.
- `csnug context SPEC`: interrupt handlers, background callbacks and tasks that reach the
  Python heap, an exception or Python code.
- `csnug locks SPEC`: a lock taken, then a call that may raise, with no cleanup. These are
  places to read, not findings: the call may be on the path where taking the lock failed.
- `csnug addr SPEC 0x4200abcd ...`: function, source line and callers of addresses from a
  hard fault or an ESP backtrace. Use the build the board runs.
- `csnug noraise SPEC`: checks the `CIRCUITPY_NORAISE` notes in the source (a function, or
  `TYPE.FIELD` for every function a protocol table puts there); `--field TYPE.FIELD` checks one
  field without a note. `csnug protos SPEC --type lvgl_protocol_t` lists the tables.

Results hold for that board: the compiler inlines differently on each. Read the source
before changing code because of them. More in [references/behaviour.md](references/behaviour.md).
