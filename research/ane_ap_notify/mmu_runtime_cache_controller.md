# Native 96C14 control initialization

This module implements the target command1 dispatcher at `96C14`, its
`97218` tuning-table method, the actual mapper connection and callback/heap
writers. The observed `CasC` callback tag and cache-related system registers
motivate the filename; no original C++ class name is asserted.

## Actual production chain

The same-reset receiver is `50BE88`, vptr `CDC28`:

| Original location | State/operation |
| --- | --- |
| `96C54` | Write region length `600000` at receiver+10 |
| `96C58→96BA8` | Run the existing real mapper, publish VA at +8 and flags at +18 |
| `96C64..96C6C` | Read power lifecycle count `ECDB0`, snapshot it at receiver+30 |
| `970B8`, `970C0→97218` | Consume table pointers at +20/+28 and perform selected tuning RMWs |
| `96C88→955BC` | Register actual callback `970C8`, event class4 |
| `96CA8→A0224` | Allocate/link actual `97150` callback with tag43617343, flags101, argument receiver |
| `96CB0..96D20` | Dispatch current vtable methods and save fields +34/+38/+3c/+40/+48, then call slot18 with1 |
| `96D28` | Initialize the actual per-object spinlock word +44 |

`955BC` reuses `ane_callback_register`; its allocator/mutex bridge executes
the shared boundary-tag/mutex algorithms. `A0224` builds its own40B nodes,
performs the actual guarded five-callback initialization when required, and
links them under the current Bus lock. No callback output or heap pointer is
replayed from another component.

The command1 getter slots currently resolve to:

| Slot | Method |
| --- | --- |
| `20` | `96EC4`: read `S3_7_C15_C4_6` |
| `68` | `970B0`: read `S3_5_C15_C7_0` |
| `30` | `96ED0→A51D0`: zero return |
| `40` | `96EF0`: 64-bit read at mapped base+320008 |
| `50` | `96F64`: variant-dependent bit in mapped base+51838 (variant17: +51C18) |
| `18` | `96E98`: serialize and write `S3_7_C15_C4_6` |

Known methods in this table execute directly. `MAPPER_MRS` carries the raw
instruction and requires an independent architectural observation;
`MAPPER_MSR` carries the actual zero-extended W1 source at its bound PC.
Absent reads stop with status3/raw opcode/width8. The saved native boundary
`96EC4/D53FF4C0` remains available. Other unresolved methods use an invoke
interface that must execute their implementation.

## Tuning algorithm

`97218` consumes the same-image length-prefixed declaration at `DAA0F`:
length4 and bytesFFFFFFFF. It derives selector255 by the real default rule,
masks IRQ/FIQ, and scans `table.ptr/table.count`. It selects the greatest
unsigned entry version no greater than the selector, separately for flag+1
bit0 clear/set. The two groups apply32/64-bit `(old & ~clear) | set` sequences,
then execute DSB SY, ISB and restore the original mask policy. The current
count1 table is `DA258→DA038→ECDD8`.

The C API reads the declarations and tables through current Bus callbacks.
Device RMW reads and barrier actions remain strict services. Active IRQ
accounting now executes its shared timer/accounting algorithms; unknown
counters and trace transport remain strict inputs.

## Cold storage provenance

Both records are S_REGULAR file-backed `__DATA` sections with `reloff=0`,
`nreloc=0`. This Mach-O has no dyld info/chained-fixups/dynamic relocation
load command. The native missing-read checkpoints are retained by the main
worker; admission belongs to its explicit unpatched cold-image branch.

| Word | Section/file source | Real runtime use |
| --- | --- | --- |
| `ECDB0`, bytes00000000 | `_rtk_power ECA70..ECDD8`, fileoffF0DB0 | Power/context-resume count; `93440` and `94330` increment it |
| `ECDDC`, bytesFFFFFFFF | `_rtk_tunables ECDD8..ED478`, fileoffF0DDC | First declaration version; exceeds selector255 and is skipped |

`93440` belongs to the `933B0` context-restoration path. `94330` increments
after `93160` returns nonzero. These writers are future lifecycle operations,
not initializers called late during active mapping. Native pre-reset patches
to tunable versions remain an external input.

## APIs and saved checks

`runtime_cache_controller` starts from the original96C14 Frame.
`runtime_cache_controller_resume96c64` resumes after mapping from retained
X19; its outer return PC comes from the original saved LR at current SP+18.
`runtime_cache_controller_tuning` exposes the actual97218 table method.
All use current RAM/TTBR/DAIF; no CPU banks or runtime RAM are imported.

`Q/ane-mmu-runtime-cache-controller/checks.json` is **PASS** for the cached
new stage24: actual6MiB map at VA2E0088000,384 pages,402 canonical ordered
non-stack stores,6,348,464B complete non-stack RAM and391 architecture actions
match. The strict stop is96C64 reading ECDB0/4B.

`power-word-continuation/checks.json` is **PASS** for stages25+26 from that
saved96C64 Frame: one snapshot store, two DAIFSet actions and complete RAM /
architecture / translation-domain equality. The next strict stop is97284
reading ECDDC/4B. The mapper prefix was not rerun.

The C/guest outputs were saved before comparison. A checker observation fix
reconstructed the named DAIFSet alias from already emitted C actions; saved
C outputs were reused. All checks here execute original guest/Unicorn0 times.
`command1-to-private-mrs/checks.json` now reports **PASS** for the complete
newly admitted stages24..27 C prefix. It starts with stage24 initial RAM and
adds only the two already declared unpatched file ranges (4B power word and
1696B tunables), never later-stage RAM. It matches **451 canonical ordered
non-stack stores,6,348,464B complete non-stack RAM,401 architecture actions,
the full architecture values and translation domain**.

Both real tuning traversals, the955BC callback append and A0224 registry
append complete. Their16B/40B nodes come from two actual C allocator runs;
955BC appends after one existing callback, with its new node atD8CF8 and head
slot50AC58. This lifecycle already initialized the guarded common callback
registry, so its five-entry initialization is prepared code rather than a
newly exercised branch. Unpatched versionFFFFFFFF entries are skipped; the
Device-RMW tuning branches await a future explicit descriptor input.

The controller reaches its actual first private MRS at96EC4 and stops with
status3, raw instructionD53FF4C0, width8. The remaining getters/setter and
command1 return await that architectural input. The complete C prefix ran
once for this changed declaration input; original guest/Unicorn ran0 times.


## Getter/setter continuation

The direct C continuation now implements both private MRS getters, the
`96EF0` Device64 getter and `96ED4` setter, the `96F64` variant query and
`96F04` RMW setter, and both serialized private-register setters (`96E98`,
`97084`). Their Device accesses pass through the current Bus interface.
A prior private MSR never supplies an MRS result.

`95440 -> 95344` reads MIDR_EL1 at95354 and MPIDR_EL1 at9535C. It requires the
actual MIDR vendor mask610F0000 and Aff2<=3, classifies Aff2 as15..18,
and applies the target Aff2=0 part/bit13 exception to class18. Invalid CPU
classification stops at the real9542C diagnostic callee. The classification
pair is private stack output;95440 returns its second word.

`A5910..A5924` changes the Device offset to51838, or51C18 for class17.
`96F84` performs one8B read, and tests bit20 (class17: bit46).
The getter does not load a cached object field in place of this Device read.

`96E98` takes the actual receiver+44 lock through968A4: mask IRQ, read the
lock, and on zero publish the prior IRQ-enabled token+1. The target setter
ignores its take result. It issues the actual96EB0 MSR with zero-extended
W1, writes receiver+34, then968E0 reads the token, clears the lock and
restores IRQ according to token-1. The97084 path similarly writes its own
MSR and receiver+38. Active accounting branches now execute the shared timer/accounting C;
unknown counters and trace transport preserve their exact strict boundaries.

The command1 continuation then executes its actual96D28 zero write and
returns. Direct dispatcher returns for commands2/3 and6/7 are implemented;
commands4/5/8 are now implemented below.

`--admit-new-services` compares a saved contiguous continuation using only
the first Frame's RAM and newly declared architectural/Device inputs.
Observation/transaction cursors begin at that first Frame. It compares the
complete current port, architecture bank and input-consumption state,
relevant private/CPU-register events, ordered non-stack writes and complete
non-stack RAM. It never runs the original guest or Unicorn.


## Complete cached command1 result

`command1-return/checks.json` is **PASS_CACHED_96C14_INDEPENDENT_SYSREG_DEVICE_AND_REAL_SETTER**.
One new C comparison consumes cached original stages24..33, beginning with
stage24 RAM and ending immediately before the first fetch of its actual
saved LR,9E564. `original-return-scope.json.gz` was saved before C; its
boundary RAM is reconstructed from initial RAM and original in-scope writes.
The1853 post-return accesses in stage33, including the counter caller, are
excluded. No later-stage RAM supplies the C input or boundary expectation.

The complete result matches **460 canonical ordered non-stack writes,
6,348,464B non-stack RAM,407 architecture actions**, the entire architecture
bank/input-consumption state/translation domain, the private/CPU-register
events and the complete61-transaction Device port. Real16B/40B allocations
and all six command1 virtual calls complete. C returns0 to9E564.
Original guest and Unicorn executions for this comparison are both0.

The additional inputs are explicitly non-native and finite:

| Input | Value |
| --- | --- |
| 96EC4 independent private MRS | 13579BDF2468ACE0 |
| 970B0 independent private MRS | 89ABCDEF01234567 |
| 96EFC independent Device64 read | 0123456789ABCDEF |
| 96F84 independent Device64 read | 4000000000100000 |
| 96EB0 issued private MSR sink | actual zero-extended W1=1 |

The inherited explicit MIDR/MPIDR inputs classify this path as16. Receiver
50BE88 finishes with +34=1,+38=01234567,+3c=0,+40=89ABCDEF,+44=0,+48=1.
The native unknown-register and Device-read Frames remain the corresponding
main-worker assets; live register values and hardware effects remain inputs.

The separate `Q/ane-mmu-runtime-tunables/checks.json` result supplies6 new
ABIs/772 original words for97218 (32/64-bit Device RMW and selection/boundary
cases), directly accepted from its owner; those cases were not rerun here.


## Commands4/5/8: complete component control flow

The96C30-relative jump table is applied exactly: commands2/3 return0,
commands6/7 return80000003; commands outside1..8 also return80000003.
These entries do not invoke object methods.

Command4 executes the real DA1F0 platform test and A3CC8 predicate using an
explicit AIDR read. The three normal branches are:

- platform16/predicate true:971C4 locks receiver+44 and conditionally issues
  each private MSR with1 when the corresponding saved32-bit field isFFFFFFFF;
- argument8 with DA234=2:97194 clears its optional Device bit, then971C4;
- other cases: lock, issue both private MSRs with00000000FFFFFFFF in the
  original96E60/96E64 order, unlock, then97194 clears its optional Device bit.

`97194` independently reads S3_5_C15_C1_6 and, only when bit35 is set,
performs the actual8B Device RMW at mapped base+350000, controlling bit15.
No issued private-register value supplies that independent observation.

Command5 executes A3CC8, then the actual951C0 CPU-policy path when required.
This reads the length-prefixed DA90E/DA905 flags, the full95344 revision /
family classification, and the DA8B4 frequency declaration. Its family15,
17 and18 register RMWs, A581C auxiliary register update, optional TCR-dependent
write and optional CNTFRQ write use exact original MRS/MSR locations.
The fixed declaration ABI accepts flag length1 and frequency length4.

When the ECDB0 power count differs from receiver+30, command5 executes real
97218 tuning for receiver+20, optionally receiver+28 when ECDC8=BAADF1AC,
then publishes the new count.97194 enables its optional Device bit. Finally,
it restores vtable slots60/18/28/38/48 using the current object fields, in
original vptr/field/method-read and write order. These are actual C methods,
including lock/private MSR, Device64 and variant-dependent RMW implementations.

Command8 uses the complete64-bit X2 index to read vtable[X2] and stores the
actual method pointer to X3. It does not call or validate the selected method.

`--commands` runs only new explicitly software, serialized single-PE function
ABIs. The caller supplies an already initialized mapped object, empty tuning
tables and independent finite architecture/Device observations and write
sinks. Their RAM, registers and port are separate from the main reset Bus.
The initialized object remains the same object across invalidate->restore;
no host repair is inserted between those calls. Private W values are zero
extended, and writes do not become implicit later read values.

`Q/ane-mmu-runtime-cache-controller/commands/checks.json` is
**PASS_NEW_FINITE_CACHE_CONTROLLER_COMMANDS**:8 cases,15 calls,2222 original
instruction executions with independent C agreement for every return/strict
boundary, ordered non-stack writes, all non-stack RAM, architecture bank /
observation consumption and the complete finite Device sequence. Coverage
includes invalidate->restore, both conditional restores, argument8's branch,
full family17/family15 refreshes, tuning and CNTFRQ publication, indexed
query and all dispatcher return branches. The exact missing-input cases stop
at96E64 (second private write) and96F2C (independent Device64 read), preserving
previously committed lock/register/object writes.

All8 original outputs were saved before C comparison. The two full-refresh
inputs initially exposed an unbound A5398 code window; their code-gap outputs
remain named `*-diagnostic-codegap-a5398.json.gz`. Adding that known helper
window completed those changed bindings; other saved new inputs were reused.
Main reset execution and previously passed guest cases were not replayed.
The original commands ABIs use an explicitly initially masked IRQ bank.
Active IRQ accounting is connected and checked separately below; unresolved
callback targets retain their actual boundaries.


## Active IRQ accounting connection

`cc_disable` now executes the actual counter method, reloads50AB18 at946A8,
and calls the existing `timer_accounting_start`. `cc_restore` calls the same
actual clock method, then existing `timer_accounting_end` and
`timer_accounting_phase(mode0)` before its original DAIFClr. The three
accounting algorithms are reused unchanged from the timer module. The
checker links `mmu_runtime_timer.c` exactly once, which already embeds them.

The current clock vptr/slot are read from the caller's own memory.94644 uses
`runtime_timer_reference` and its actual CNTPCT_EL0 raw wordD53BE028 (Rd=X8),
then applies the same object's +38 offset and +5c sign. Its counter is a
finite independent MAPPER_MRS observation. Unknown counter input stops at
94644 with status3/raw opcode/width8. Trace accounting stops at the real
A4B40 -> A4880 transport call with its computed event argument.

`--active-accounting` executes only4 new serialized function ABIs; prior
command/reset inputs are cached and not replayed. The new original targets
are saved before C. `active-accounting/checks.json` reports
**PASS_NEW_ACTIVE_CACHE_CONTROLLER_ACCOUNTING**:4 calls,612 original words,
with complete non-stack RAM, ordered writes, architecture/input consumption
and finite Device-state agreement.

The completed case supplies two software CNTPCT values100/130 and an object
offset5. Accounting +20 returns to0, +28 advances5 ->35, +38 advances6 ->7,
update byte returns0 and DAIF.I returns0. Three strict cases preserve actual
partial state:

- Counter exhaustion on exit:94644, start105/count7 remain committed.
- Missing accumulated-total field:A4B90, update byte1 and prior writes remain.
- Unknown trace transport:A4B40/A4880, phase1 is published and event19B is
  passed as the real computed argument.

All CPU/counter observations are explicit software inputs. The isolated
single-PE ABI supplies its own initialized accounting/timer objects and
shares no RAM, register bank or counter samples with the main reset Bus.
The initial C observer used an incorrect CNTPCT Rd encoding; its saved
`*-diagnostic-wrong-counter-rd*` result was retained. Correcting that one raw
word reused all four already saved original targets; original replay0.
