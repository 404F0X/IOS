# Actual IRQ registration and complete timer caller C chain

`Q/ane-mmu-runtime-irq-registration/combined-checks.json` is
`PASS_IRQ_REGISTRATION_AND_ARCH_TIMER_CHAIN`. Both checks consume saved
same-reset targets; neither runs guest/Unicorn nor imports another Bus.

## 97784 registration

The exact initial ABI is receiverD9F70, encodedIRQ70000, handler94600,
opaque contextDA328, caller return9449C.97954 reads this image's B41B4 dispatch
table, validates the IRQ encoding and canonicalizes its type7 key with
`& FFFFFFF8`. The actual normalized key remains70000.

C implements97784's lookup/allocate/update/insert path and actual helpers:

* A2A10 lookup reads the controller's current table header at receiver+20.
  Its +8 count19, +10 hash_fn0 and +18 bucketsD9140 originate in the earlier
  actual controller construction. No bucket or success pointer is supplied.
* Two lookups miss.979C8 calls the real C heap/mutex bridge twice for16B,
  obtaining D9098 andD9078 from runtime heap50AD40, and executes the actual
  small zero-fill stores. The first allocation becomes `[handler, child]`;
  the child becomes `[opaque_context, zero_flags]`.
* A28EC uses the default32-bit key hash modulo the current count.70000%19=16,
  selecting bucketD9240. It checks under the real VM spinlock, allocates32B
  outside the lock, checks again and appends computed nodeD9050.
* A bucket is16B `[first_node,last_link_address]`. The32B node contains
  `[key,payload,next,previous_link_address]`; the actual node becomes
  `[70000,D9098,0,D9240]`, bucket headD9050 and tail-linkD9060.
* The handler94600 and contextDA328 are actual call arguments; constructor
  records or old fixture pointers are not used. The method returnsW0=0 to9449C.

The checked scope starts at
`actual-finite-device-caller-7-code-97784.json.gz` initial and ends immediately
before9449C in `actual-finite-device-caller-8-code-a2a10.json.gz`. Later timer
instructions in that target are excluded. Every expected nonstack write in
the scope is applied to a separate initial-memory oracle; final target bytes
never enter the C model. **62 original stores /69 canonical C writes**, all
**6,348,464 nonstack RAM bytes**, fourDAIFSET actions, full architecture bank,
translation domain and unchanged47-transaction Device state match. The cached
scope contains1090 instruction fetches; new original execution is0.

## 976B8 enable and complete94358 caller

`runtime_irq_enable` implements976B8 through97B00 using only X0..X2. It
validates type1/6/7, consumes the real selected-IRQ/byte fields when matched,
or derives the type1/type7 mask register and bit from the actual IRQ/enable.
It executes the original **read before write** at97ACC. For the actual
`[D9F70,70000,1]` call, it strictly stops reading
**VA2E0001018 → PA501601018 /4B /MAIR00**. Earlier write-only1018=2 does not
supply readback. X3 is undefined at this callsite and is never read.

The new `--timer-chain` check links the completed typed agent's
`mmu_runtime_arch_timer.c` with this module and the mapper. Starting at saved
94358 initial, it reads the existing explicit48MHz profile, performs actual
CNTP_CTL=0/DSB SY, invokes the real registration and then the real enable.
Call masks areF and7; returned/strict fields are copied through the timer's
actual invoke ABI. It ends with outer pending-callee status5 and retained
inner read status1, stop97ACC/missing2E0001018/4B.

The saved stage6→7→8→9 inputs produce **64 original nonstack stores /71
canonical C writes**, all6,348,464 final nonstack RAM bytes and all seven
architectural events (frequency read, timer disable, DSB, four lockDAIFSETs).
Full bank/domain match the native final state. Port47 remains exhausted:
new Device reads supplied0, Device writes0. The native strict Frame is retained
in `timer-chain-input-target.json.gz`.1198 cached instruction fetches are
evidence; guest/Unicorn/parent replay0.

## Reusable API and strict boundaries

`runtime_irq_registration(bus,args[4],daif,return_pc,result)` and
`runtime_irq_enable(bus,args[3],daif,return_pc,result)` are declared in the new
header. Results expose value/stop/missing/width/status/returned, the normalized
key, payload/bucket/entry and detailed heap outcomes. A value is a native return
only when returned=1. The architecture callback and register bank stay owned by
the caller's Bus. Generic heap callbacks lack a PC argument: their writes are
taggedPC0 and checked against bounded actual heap/mutex writers; all other
writes additionally match exact native PC. STPs are compared as adjacent8B
writes, preserving order and repeated writes.

Registration C includes the completed controller source only to reuse its
generic allocator/mutex bridge. Compile **registration.c + mapper.c**;
do not separately link controller.c. For the complete caller add arch_timer.c.
No controller constructor, prior mapper test or timer prefix checker is run.

Custom hash functions, the readonly/per-CPU lookup path, contended VM locks,
unmasked-IRQ platform hooks and unavailable cold allocator inputs stop with
their internal PC/address/width. Existing-entry replacement and cleanup/free
algorithms are implemented but the current saved registration exercises one
fresh insert and no free. Remaining actual main input is the Device read at
PA501601018. Root owns further Native execution and any new Device input.

Artifacts `experiment.json`/`input-target.json.gz` and `timer-chain-*` preserve
inputs before execution and C output/full RAM before comparisons. A checker
return-boundary assertion was corrected by consuming the already saved C
result with `--cached`; the C registration was not rerun for that correction.
Conditional commands, only when related code/input changes:

```
.venv/bin/python research/ane_ap_notify/mmu_runtime_irq_registration_check.py
.venv/bin/python research/ane_ap_notify/mmu_runtime_irq_registration_check.py --cached
.venv/bin/python research/ane_ap_notify/mmu_runtime_irq_registration_check.py --timer-chain
```
