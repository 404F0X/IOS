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
| `50` | `96F64`: variant-dependent bit in mapped base+1838 |
| `18` | `96E98`: serialize and write `S3_7_C15_C4_6` |

Unresolved methods use an explicit invoke interface that must execute the
callee. The actual single-MRS getters stop with status3 and the raw opcode;
the observed first stop is `96EC4/D53FF4C0`. No hardware value is chosen.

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
accounting reaches its actual clock/accounting callee boundary; the current
masked initialization path needs no external counter.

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
