# Same-reset mailbox controller command1

`runtime_mailbox_controller` implements the target's97B84 command1 tail call,
98124 initializer and98480 shutdown algorithm. “Mailbox” describes the
target's generated control/data register layout and IRQ callbacks; it does not
identify this instance with m1n1's default ASC offsets. The other97B84 commands
are strict unsupported entries.

## Input and execution boundary

The new experiment is saved before C execution in
`Q/ane-mmu-runtime-mailbox-controller/experiment.json` and
`input-target.json.gz`. It consumes these cached same-reset targets:

- `actual-finite-device-caller-12-code-97b84.json.gz`
- `actual-finite-device-caller-13-code-98124.json.gz`
- `actual-finite-device-caller-14-code-98280.json.gz`
- `actual-finite-device-caller-15-mailbox-write-a56e4.json.gz`

Initial RAM, page tables, TTBR, DAIF and domain come from stage12. The single
`mailbox_initial_write` admission is copied from stage15's declared **port
input**, leaving its original position49. It admits A56E4's actual write11 at
VA2E0004100/PA501604100. Stage14's native missing-write Frame remains saved in
the input artifact. No register read is added or inferred from that write.

The model reads the command jump tableB41BB, follows command1 to98124,
performs the real96BA8 base algorithm and calls `runtime_device_map` with
the same-Bus PA501604000/length4000. The existing region is actually looked
up and its reference count incremented; the computed VA2E0004000 is published
by the C base method. No VA or allocator-return service participates.

98124 and shared A5538 derive the fields from the object's actual flags/index
and image literalsB4138/B4140. The exercised layout is:

| Object offset | Produced value |
|---|---:|
| +8 / +10 / +18 | VA2E0004000 /4000 /1 |
| +20 | actual controller D9F70 |
| +A8 / +AC / +B0 |100 /108 /110 |
| +B4 / +B8 |800 /810 |
| +BC / +C0 / +C4 |1 /10 /11 |
| +A0 / +C8 / +CC / +D0 / +D8 |0 |

After the admitted write, real vtable loads resolve97784 twice: IRQ40001
with handler985C4/contextDA380 and IRQ100A5 with handler985F4/contextDA380.
The existing C registration model performs its own bucket lookups, six real
heap allocations, initialization and inserts. The subsequent real976B8 enable
for IRQ100A5 stops at97ACC reading VA2E0000A94/PA501600A94, Device MAIR00.
The earlier97ACC read2 admission applies to1018 and supplies no value here.

## API and composition

```c
runtime_mailbox_controller(&bus, registers31, entry,
    own_ttbr, own_daif, stop_before, invoke, opaque, &result);
```

Entries97B84/98124 use X0 as receiver and X30 as enclosing caller return PC;
98480 additionally consumes W1. These are function inputs, not a binary
NativeFrame adapter. `stop_before=0` executes until return or strict missing
input;98124/98280 can be requested as code-binding cut points with status5.
No such cut is used in the checked composition.

The source includes the existing registration/controller/heap C algorithms
unchanged. Link only this C translation unit plus
`mmu_runtime_device_mapper.c`; do not link registration/controller separately.
Same-Bus read, physical-read, write and architecture callbacks remain mandatory.

Standard97784/976B8 virtual targets call their actual C implementations.
Other targets use `mailbox_invoke_fn` with exact target/caller/return PCs,
arguments and defined-argument mask. Absent implementation stops status4 at
that callee. Result preserves inner PC/address/width and DAIF. No successful
unknown-callee implementation is supplied by the checker.

## Result

`checks.json`: **PASS_CACHED_MAILBOX_COMMAND1_REAL_MAPPER_IRQ_CHAIN**.
One new C composition produced145 original/159 canonical ordered nonstack
stores and matched all6348464 bytes of nonstack RAM, the complete architecture
bank, translation domain and port state. Nine architecture actions matched.
Port49→50 accepted exactly one write; the new read remains strict. The
concatenated cached access logs contain2730 instruction fetch rows including
binding/fault boundaries. New guest instructions, Unicorn runs and parent
replay are all zero.

The C output was saved in `C-observed.json.gz` before assertions. The checker
initially expected only the successful Device access; the port also logs the
strict fault. That comparison was fixed using `--cached`, without reexecuting
the C composition.

```sh
python research/ane_ap_notify/mmu_runtime_mailbox_controller_check.py
python research/ane_ap_notify/mmu_runtime_mailbox_controller_check.py --cached
```

The unvisited98124 alternatives and98480 method have source-derived C bodies
but no new execution claim. The remaining current dependency is the independent
Device read at PA501600A94. Later extra-resource callback A3BCC and the final
9A97C signal/post have explicit invoke boundaries; their results are not
invented. Original hardware values and the full native boot history remain
outside this finite software observation branch.

## Retained97ACC continuation: independent read0

`runtime_mailbox_controller_resume97acc` continues the actual Frame saved for
IRQ100A5, with LR981C8 and the mailbox receiver still held in X19=DA380.
It first calls the existing `runtime_irq_enable_resume97acc` instruction
adapter. Independent read0 at VA2E0000A94 produces W0=1, writes the actual
retained mask20 and returns to981C8. All31 GPRs, SP and NZCV are checked for
that exact return. The output `caller_frame` is this precise intermediate
Frame; the later source-level C callee result carries the next strict stop.

From981C8 the C continuation reads the remaining IRQ from receiver+38 and
performs the real100A6 registration with handler98600/contextDA380. Its three
allocations, bucket lookup/insertion and next enable execute on the same Bus.
The next97ACC again addresses VA2E0000A94, now with mask40. The first read0
has already been consumed and this second independent read remains missing.

The only target input for this new scope is
`actual-finite-device-caller-16-irq-observation-97acc.json.gz`, including its
own `irq_observation_transactions` admission and initial port position50.
The mapper, mailbox layout, prior registrations and earlier write are not
called again. `resume-experiment.json`, `resume-input-target.json.gz` and
`resume-C-observed.json.gz` preserve the complete new inputs/observed state.

`resume-checks.json`: **PASS_CACHED_MAILBOX_RETAINED_ENABLE_AND_REMAINING_IRQ**.
63 original/70 canonical ordered nonstack stores and all6348464 nonstack RAM
bytes match; the full architecture bank/domain and four architecture actions
match. Port50→52 consumes exactly read0/write20. Cached original access logs
contain1149 instruction-fetch rows including the final strict fetch. New guest
instructions, Unicorn runs, mapper/earlier registration/parent replay are0.

The C composition ran once. The checker initially selected the97ACC instruction
fetch as the Device read row; adding the existing `fetch` exclusion fixed the
comparison using cached C output.

```sh
python research/ane_ap_notify/mmu_runtime_mailbox_controller_check.py \
  --resume-target actual-finite-device-caller-16-irq-observation-97acc --cached
```

The public header now explicitly separates accepted method entries
(97B84/98124/98480) from `stop_before` code-binding cuts.98280 is a cut point,
not an accepted entry or NativeFrame resume adapter. The new retained-Frame
API accepts97ACC with actual LR981C8 or981F8; other caller contexts are strict.

## Second retained enable and final signal/post boundary

The next independent input is
`actual-finite-device-caller-17-irq-observation-97acc.json.gz`. This starts
from its own retained97ACC Frame for IRQ100A6, mask40, LR981F8, and port52.
The extended resume API follows this actual LR directly to the initializer's
remaining +3C branch; it does not repeat stage16's100A6 registration.

Its separately declared read0 produces W0=1, writes40 and returns981F8.
The actual +3C field reads0, so C proceeds to98234's9A97C call with
X0=DA420 (receiver+A0), defined argument mask1 and return PC98238. The invoke
adapter remains strict at9A97C; no signal/post-success result is supplied. The
retained complete GPR/SP/NZCV return Frame and all subsequent ordinary caller
register changes through that native callee-entry Frame are checked.

`resume-final-checks.json`:
The saved historical result tag is
**PASS_CACHED_MAILBOX_RETAINED_ENABLE_TO_MUTEX_INVOKE**;9A97C is the signal/post
operation. One ordered nonstack
write, all6348464 nonstack RAM bytes, architecture bank/domain and port54
match. There are13 cached original fetch rows including the unbound callee
fetch. New registration/allocation/mapper calls, architecture actions and
guest/Unicorn runs are0. This C suffix ran once and saved its result before
comparison in `resume-final-C-observed.json.gz`.

```sh
python research/ane_ap_notify/mmu_runtime_mailbox_controller_check.py \
  --resume-target actual-finite-device-caller-17-irq-observation-97acc --cached
```

The two additions use distinct `resume-*` and `resume-final-*` artifact sets.
Their input RAM belongs to their actual ordered ancestors. The current external
dependency at that stage is the real9A97C signal/post algorithm, callable through
`mailbox_invoke_fn`; original hardware read occurrences remain independent.

## Real signal/post connection and completed first initializer

`--sync-tail` links the actual `mmu_runtime_sync.c` algorithm into this
composition. Its `mailbox_invoke_fn` bridge calls `runtime_sync_reference` with
the same Bus, DAIF2C0, objectDA420 and return98238, using the explicitly selected
`RUNTIME_SYNC_SERIALIZED_SINGLE_PE=1` profile. This is a declared software
execution condition from the existing serial C composition, not a device
observation. The production mailbox API retains its external invoke callback;
the checker callback executes the real C callee and propagates its actual
result/strict state. There is no successful result receipt service.

The new input is stage17's second retained97ACC Frame/RAM/port52 plus the
newly available signal/post implementation. Its native comparison scope is
stage17 followed by only the prefix of
`actual-finite-device-caller-18-code-9a97c.json.gz` before its first9E534 fetch.
Stage18's later second-mailbox allocation/mapping/layout and A3BCC stop are
excluded. No final stage18 RAM is used as an input or as this function's oracle.

The real C signal/post reads DA420=0, executes the actual plain CAS(0,1), writes
1 and returns W0=20001 to98238. The initializer executes its W0=0 tail and
reads its actual saved return address from the same live stack SP+18, completing
at9E534. The C output's `chain.returned=1/value=0/stop=9E534` and intermediate
retained-return Frame are saved with the full scope RAM.

`sync-tail-checks.json` is
**PASS_CACHED_MAILBOX_RETAINED_ENABLE_REAL_SIGNAL_POST_RETURN**. The two ordered
nonstack writes (Device mask40, then DA420=1), all6348464 nonstack RAM bytes,
full architecture bank/domain and port54 match. The RAM oracle starts at the
same stage17 initial bytes and applies only native nonstack writes inside the
exact return boundary; it never supplies callee output to C. The logs have45
cached fetch rows including the earlier9A97C code-gap boundary. C executed this
new composition once. Guest/Unicorn/parent replay, allocation/registration/
mapper calls and new RAM inputs are all0.

```sh
python research/ane_ap_notify/mmu_runtime_mailbox_controller_check.py --sync-tail
```

Inputs and full observed return state are in `sync-tail-input-target.json.gz`
and `sync-tail-C-observed.json.gz`, saved before assertions. This first mailbox
initializer has returned successfully; the later second-mailbox callback A3BCC
belongs to the next component scope.
