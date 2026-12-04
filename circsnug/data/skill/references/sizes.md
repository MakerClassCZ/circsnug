# Sizes: commands and how far to trust them

## Which command answers which question

| Question | Command |
|---|---|
| Largest symbols | `top SPEC [--retained] [--file F]` |
| By file or directory | `files SPEC --by dir` |
| RAM, or one ESP region | `ram SPEC [--mem iram\|dram]` |
| Why is X in the firmware | `why SPEC X` (path from a root, dominators) |
| Who uses X, what X uses | `refs SPEC X` |
| What goes if X goes | `dominated SPEC X` |
| One symbol | `card SPEC X` |
| Ranked savings | `insights SPEC`, then `lead SPEC ID` |
| Identical or similar functions | `dupes SPEC` |
| Functions inlined many times | `inlines SPEC [--name F]` |
| Strings that go with X | `strings SPEC --symbol X` |
| Real price of each CIRCUITPY_* flag | `flags SPEC` (one build per flag) |
| ESP: IRAM code only flash calls | `iram SPEC` |
| Speed: library arithmetic in loops, big frames, recursion | `smells SPEC` |
| What a change did | `diff OLD NEW`, `report OLD NEW`, `pr N BOARD:LANG` |
| Log a result | `measure OLD NEW --change .. --method .. --predicted N`; `log` lists past ones |

## How far to trust each number

- Sizes, files, diffs: exact. A few bytes up or down in unrelated functions is layout noise.
- retained: good for a whole module object. It is not what a config flag saves; flags also
  remove `#if` code inside other functions. `flags SPEC` measures a flag.
- inlines: an upper bound, often 3-5 times too high. Copies that sit in one function save
  nothing.
- dupes: an upper bound. Merging costs a parameter and a few bytes per call site.
- refcost (ARM only): bytes of 4-byte addresses in literal pools per group of targets.
- qstrs are referenced by number, so their bytes are not edges; removing code also shrinks
  `mp_qstr_const_blob` and `translation_blob`.
- Diagnostic builds equal normal builds byte for byte.
