# ASC interrupt/spin-lock dependencies on 21G93

`Q/sep-interrupt-lock/checks.json`: **PASS**, 62 newly bound target words,
110 newly executed instructions. The retained 52-word ASC map is an input;
its previous cases are not replayed. All five new steps compare complete
native/raw GPR/SIMD/flags/SP/PC, complete RAM, ordered memory/atomic effects,
and ordered architectural state. Independent readable C matches persistent
RAM, ordered nonstack effects and DAIF/TPIDR effects at the same boundary.

Target: `P/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload`.
`source.json`, `target.asm` and `map/source-receipt.json` retain every new
instruction and the existing ASC input receipt. New native ranges:

| Function | Target range, exclusive end | Binding |
|---|---|---|
| ml_set_interrupts_enabled | 815ab30..815ab98 | DAIF test/set/clear, preemption and urgent-AST gate |
| lck_spin_lock | 8156844..8156880 | TPIDR, preemption increment, LDXR/CASA and contended WFE |
| lck_spin_unlock trampoline | 81568cc..81568d4 | branch to802fb84 |
| hw_lock_unlock | 802fb84..802fbd0 | STLR0, preemption decrement and urgent-AST gate |

Version-matched public source:
`sources/xnu-xnu-10063.141.1/osfmk/arm/machine_routines_common.c:1023..1073`
(`ml_set_interrupts_enabled_with_debug` and wrapper),
`osfmk/arm/locks_arm.c:423..487` (spin-lock wrappers), and
`iokit/IOKit/IOLocks.h:465` (IOSimpleLockLock maps to lck_spin_lock).
The target's actual instructions select the release configuration, field
offsets and external targets; debug-only public-source paths are not added.

## New same-context lifecycle

The finite method-call input supplies object410000, lock440000, a writable
stack720000..727fff, TPIDR_EL1=610000 and the required current-thread field
`thread+1a8=1`. The initial lock word is explicitly unowned0, and initial
DAIF=200 (debug mask set, IRQ enabled). These are LAB inputs, not a produced
native kernel thread, acquired lock, device observation or boot context.
The target produces every acquisition/release transition:

```text
ASC +5f0 @884b3e4
  815ab30(false): DAIF200 → 3c0, returns old IRQ-enabled1
  8156844: preemption1 → 2; LDXR0; CASA0→TPIDR610000
  884b414: object+d8 ← 1; actual RETAB returns
same State/Frame, explicit next-call ABI +5f8 @884b428
  81568cc → 802fb84: STLR lock←0; preemption2 → 1
  authenticates enclosing return identity, then tailcalls815ab30(saved1)
  815ab30(true): preemption1 skips urgent-AST gate; DAIF3c0 → 200
  actual RETAB returns
```

The first step executes43 instructions, the second47. The unlock consumes
the actual lock word, saved interrupt state and preemption produced by the
first step, with no state/provider success injected between them. The
component's explicit IB key performs the same software QARMA5 return PAC
used by the accepted ASC map. Native platform keys remain external inputs.

`DAIFSet #7` changes A/I/F mask bits (1c0); `DAIFClr #7` clears them.
The D mask200 survives. This architecture backend models mask state; it
does not deliver an IRQ, inject a pending interrupt or advance a scheduler.
The lock acquire uses a single serialized CASA transaction on actual Bus
bytes, preserving its observed word and conditional write. STLR0 is bound
to the target release instruction. This finite backend provides ordered
single-context visibility, not a multi-CPU weak-memory scheduler.

## Strict new dependency cases

* `ml_set_interrupts_enabled(true)`, DAIF280, preemption0: actual12-instruction
  prefix stops **815ab64**, reading missing `thread+1a0=6101a0` (CpuDatap).
  DAIF stays280; no CPU pointer or urgent-AST result is synthesized.
* Contended `lck_spin_lock`: explicit owner620000 stays held; the actual
  seven-instruction prefix increments preemption1→2, reads the owner, then
  stops **8156870 WFE** because there is no wait-event input.
* `lck_spin_lock` with absent TPIDR: the first BTI executes; actual MRS at
  **8156848** requests TPIDR_EL1 and stops before accessing any thread.

Additional body branches remain real target boundaries:802f9cc contended
spin slow path,8736d80 preemption-underflow panic,815e44c urgent-preemption
handling, and7ff5684 ast_taken_kernel. The C reference reports an unsupported
callee with status-2/stop_pc; no successful external call is substituted.

## Same-Bus integration

`interrupt_lock.State(architecture={'daif':..., 'tpidr_el1':...})` extends
the accepted strict ASC storage. The caller owns object/lock/thread/stack
bytes. Absent keys/bytes produce `NeedInput`. `State.architectural(pc,word)`
is the core architecture interface and can be called on another compatible
same-Bus state carrying `architecture` and `arch_events`. It implements
only the exact new DAIF/TPIDR/WFE encodings; no generic sysreg fallback.

Use `interrupt_lock.Bus(state)` and
`interrupt_lock.Architecture(state, sites, LAB_KEYS)` with the existing
`send.load_abi(P).Frame/Native`. `sites` maps the receipt's architecture
instruction PC to `(word, mnemonic)`; the new combined native library is
`Q/sep-interrupt-lock/map/map.so` (62 new +52 retained words). Preserve the
caller's Frame/PAC identity when stopping at a dependency. For another
component's larger map, import these new target cases without replacing
its own RAM or existing cases.

The independent C entry is
`interrupt_lock.readable(state, entry, object, argument, library)`. Allowed
entries are815ab30,8156844,81568cc,884b3e4 and884b428. For the interrupt
setter, `argument` is the enable boolean. No external provider returns a
hardcoded lock or interrupt result.

Reproduction from R, using the existing WSL venv:

```sh
python research/sep_ap/interrupt_lock_check.py --q "$Q"
```

Five compressed checkpoints retain stopped/returned Frames, RAM, actual
memory effects and architecture state. `source.json` is the new-word source
binding; `checks.json` is the new-case result. The old ASC checks are inputs
only; the caller begins a new finite lock lifecycle here.
