# Same-Bus two-page insertion → UPL cleanup

`page_lifecycle.c` directly composes the existing real object lock, page insert,
object unlock, postallocator UPL context, page setup/lookup/state and cleanup C
implementations. The internal invoke adapter executes `vm_page_lookup_reference`
on the same Bus. Unknown callees retain their original strict interfaces.

`vm_page_lifecycle_reference(bus, insert[2][31], insert_sp, upl[31], upl_sp,
method_return, profile, invoke, opaque, result)` consumes the callers' register
ABIs without creating a separate memory image. Each nested result, true lookup
output, cumulative access/action count and first strict boundary are retained.

## New experiment and inputs

`Q/vm-page-lifecycle/input.json.gz` is a new explicit software function lifecycle.
The initial UPL/bitmap, saved postallocator caller and underlying raw backing are
re-declared from **`upl-abort-pages/inputs.json.gz`**, not a completed target.
The object starts with an empty memq, zero hint and zero resident count. Both
page records have zero owner/offset/hash links, supplied busy/queue state
(`+2c=8001`, `+26=2`) and raw backing. Page allocation is outside this ABI.

Thread/CPU backing, non-kernel object comparison, empty hash buckets/locks,
multiplier/mask and insertion counter storage are explicit software inputs.
The object is an ordinary sleepable lock, initial thread rwlock/preemption
counts are zero. Insert selects the existing ordinary non-wired/non-ledger
branch with object flags `18000` and policy byte `80`. Hash and page metadata
are produced by target instructions, rather than copied from lookup examples.
PAuth is inactive in the software CPU profile; return authentication uses the
existing opaque caller-return ABI.

Calls execute in order on one memory state:

1. `80E9F58 → 802DC10` takes the actual object lock.
2. `8107F68` inserts pages `K+16100000` and `K+16100040` at offsets `0/4000`.
3. `802E72C` actually releases the lock.
4. The original postallocator UPL context at `80FFE00` takes that same object
   lock again, calls `810B0B0` twice, changes both page states, releases the lock
   and returns through `81005A8` to its saved caller `K+818F850`, result zero.

The insert calls have a separate stack at `801700`; the UPL saved caller ABI at
`800630..8006ff` remains byte-for-byte intact throughout those earlier calls.
Function-private spill memory is excluded from the C contract; the supplied
escaped caller/UPL stack and all other admitted RAM are compared.

## Result

`Q/vm-page-lifecycle/checks.json`: **979 new actual words / 253 ordered
applicable data accesses / all 7,032 applicable RAM bytes / all architecture
events PASS** against the independently composed C implementation. The raw
targets are real Unicorn execution of the original KC words; every stage was
saved before C execution. No old test input was replayed.

`metadata-checks.json` verifies from those saved results:

- Resident count `0→1→2`, actual owner `55CC00`, offsets `0/4000`.
- Hash buckets `1/0` contain packed pages `584000/584001`; memq head/tail and
  both next/previous links match those actual inserted pages.
- Lock word writes `480000→400000→480000→400000`, thread rwlock counts
  `1→0→1→0`, final preemption zero.
- Two genuine lookups return the pages produced by insert; page flags change
  `8001→800D→000C`, preserving hash/tabled membership while UPL clears busy/
  absent state. Bitmap is zero and resident count remains two after cleanup.

Targets are `01-object-lock-target.json.gz` through
`05-UPL-cleanup-target.json.gz`; `C-target.json.gz` retains independent C output.
The fifth raw target has status4 on the first unbound caller fetch **after**
the real `81005A8` return retired. Its saved caller, restored SP (`800700`) and
return value are checked before classifying that boundary as method completion.
An incomplete first C serialization is retained as
`diagnostic-incomplete-C-serialization.json.gz`: the generic serializer could
not serialize a ctypes array of nested result structs. A recursive serializer
fixed persistence before comparison. This required another C execution; the
five raw target stages were not re-executed.

Reproduction: run `page_lifecycle_check.py` in the existing WSL environment.
`--targets-only` creates only missing new targets; `--metadata-only` checks
saved lineage without executing guest instructions or C.

Native physical-page allocation, hardware/PAuth-active behavior, special
cache/ledger/wired page policy and concurrent lock paths remain strict component
boundaries. This result completes the stated software page/UPL lifecycle, not
native VM bootstrap.
