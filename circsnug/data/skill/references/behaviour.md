# What the code may do

All four commands read the direct calls between functions of one build: BL and B on ARM,
JAL and calls on RISC-V, CALLn on Xtensa.

## What the answers mean

- **may raise**: a chain of direct calls reaches `nlr_jump`. The chain is printed; check that
  its conditions can happen together. `mp_obj_new_int` may raise because a big integer
  allocates, and allocation raises MemoryError.
- **unknown**: the function calls through a pointer (a type slot, a protocol, a callback) and
  reaches `nlr_jump` no other way. Treat it as "may raise" until the source says otherwise.
- **never**: no chain of direct calls and no pointer call. A wrapper with `nlr_push` or
  `nlr_push_jump_callback` around only such calls can go.
- **catches**: the function calls `nlr_push`. It still counts as "may raise", because it may
  raise again or raise outside the protected part.

Paths stop at functions that reset the board (`reset_into_safe_mode`, `reset_cpu`): the board
restarts, so nothing raises. The collector runs C finalisers, so `gc_collect` does not count
as calling Python.

## noraise and protos

`protos` finds tables of function pointers through the debug info (`-g`): every variable whose
type is a struct with function pointer fields, static ones too, and the function in each
field. A NULL field is "not implemented". The first run on a database reads the ELF (about
90 s on ESP32-P4) and keeps the result in the `proto_slots` table.

`noraise` checks the notes in the `.circuitpy.analysis` section: `noraise FUNC`,
`noraise TYPE.FIELD` (every function any table puts in that field) and `assume-noraise FUNC`
(taken as never raising and not checked, for code the tool cannot see through, such as a
library that frees memory through a pointer). `--field TYPE.FIELD` checks one field without a
note. "unknown" is not a pass: the function reaches a pointer call. A function that is inlined
everywhere is "not in this build", which is not a pass either. Exceptions caught by an
`nlr_push` in the same function, and chains whose conditions can't happen together, still
show as "may raise": read the chain, then fix the code or add an `assume-noraise` with a
comment that says why.

## context

Entry points: interrupt handlers by name (`*_Handler`, `*_IRQHandler`, `*_isr`), and functions
whose address a small function hands to `background_callback_add` or `xTaskCreate`. Add more
with `--entry NAME`. An interrupt handler must not allocate on the Python heap, raise or run
Python code. A background callback runs between bytecodes, so an exception from it lands in
whatever Python code was running.

## locks

Lock and unlock are found by name (`*_lock`, `*_acquire`, `*_take`, `*_unlock`, `*_release`,
`*_give`). Call sites are ordered by address, which is the order of the code only in simple
functions. Known false alarms:
- a try-lock whose failure branch raises (the lock was not taken);
- a lock meant to outlive the function, like a file that holds it until it is closed.

## addr

Takes addresses as `0x...` or ESP backtrace pairs `0xPC:0xSP` (the PC is used). An address in
a backtrace is where a call returns to; the call is on the line before. The build must be the
one the board runs, at the same commit and with the same make variables.
