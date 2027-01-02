# Delayed-work context typed-free route

Experiment before execution: resume the retained actual `808D6A0` callee Frame
from `upl-abort-context/cleanup/context-range-error-through-cleanup-target.json.gz`
without replaying any abort/context prefix. The first real dependency should
be this Bus's uninitialized `dw_ctx_zone` typed-view field. Explicit standalone
metadata/inventory ABIs can exercise real ownership/signature routing and the
already established zero/per-CPU magazine release algorithm without supplying
successful allocation/free services.

Important allocator identity: this is **kfree_type_impl_internal**, not a plain
zone pointer argument. Official XNU `vm_pageout.c:5670` defines `dw_ctx_zone`
using `KALLOC_TYPE_DEFINE`; `:5706` finishes via overloaded `zfree`. The overload
routes to typed free; target `808D6A0..808D800` matches
`zalloc.c:6348`'s view/security/slab/signature/shared-zone branches. Corresponding
allocation `80275FC` matches `kalloc_type_impl_internal` in `kalloc.c:2817`.
The first argument `7AD7D60` is the address of the typed view, not its zone value.

The C implementation reuses the existing small-zone free algorithm documented
in `vm_upl_lifetime/readable.c:53` and the previously bound `zfree_ext@808838C`
range. Its coarse no-PC projection cannot directly provide strict ordered beats,
so the same release stage is adapted here to mapper_bus's PC-aware callbacks.
No previous fixture or inventory RAM is imported. The production entry connects
typed routing directly to actual zeroing and release code; unknown slow helpers
stay pending. DC ZVA is preserved as an architectural boundary before execution,
after the genuine first64 clear bytes; it is never replaced by a NOP.

`upl_context_free_invoke` is a same-Bus adapter for existing `abort_return` or
`abort_context_cleanup` invoke callbacks. It consumes actual defined arguments
and caller return PC and propagates the deepest strict dependency. The original
allocated-context path has no slab/zone/cache inventory and remains strict.
All additional metadata and coherent finite element/magazine cases are new
explicit function ABIs, not a native successful allocation/free history.

## Executed result

`Q/upl-context-free/checks.json`: **PASS_UPL_CONTEXT_TYPED_FREE**, 17 new scopes,
1,386 original words / 1,380 retired words. Independent C matches all ordered
nonprivate reads/writes, 10,220..10,988 bytes of complete retained nonprivate
RAM (including the previous abort caller's stack), architecture events and
defined pending arguments. Only the new callee's64B private scratch is excluded.
All raw targets preceded C output; old abort/cleanup words replayed:0;
successful free services:0; foreign RAM imported:0.

- The exact allocated-context cleanup Frame executes6 words, then stops
  `808D6B8` reading8B at `7AD7D60`. The adapter test uses the saved real
  `8100584→808D6A0` call/arguments on this Bus and propagates that strict read.
- Separate explicit fields advance through security `79D6B38`, metadata root
  `79D3B18`, slab header and view signature `7AD7D98`, each remaining missing
  until its new input is declared. Invalid primary-zone input reaches the
  genuine panic helper `87326D0`.
- Independent coherent16B-element inventories execute direct/data-heap,
  signature-equivalent and shared-zone selection, actual bzero, membership/
  alignment validation, freed-byte accounting, magazine insertion and balanced
  preemption, returning to `8100588`. Stats retain64-bit high data and advance
  by16. A full free magazine swaps real arrays/counts before inserting; these
  finite elements are distinct from the original520B context.
- A separate coherent520B-context metadata input performs the actual first64B
  clear (eight stores) and stops before `7FC0C48 DC ZVA`. There is no supplied
  zero-block geometry or default architecture execution.
- Both magazines full remain pending `8088518`; no cache remains pending
  `8088A34`; missing native TPIDR stops `8088418/D538D088`; enabled AST work
  reaches `815E44C` after actual insertion and preemption decrement.

The generic original fetch hook labels an unknown tailcall's callsite as LR-4.
The checker initially reached this metadata mismatch after RAM/order had
matched. `*-tailcall-receipt.json` proves the actual final retired B instruction
and its encoded destination for `8088514→8088A34` / `80884D4→815E44C`; immutable
targets and cached C outputs are consumed unchanged. No guest/C rerun fixed it.

Command from R via existing WSL venv:
`python -B research/vm_upl_lifetime/context_free_check.py`.
Production entry `upl_context_free_reference` and caller adapter
`upl_context_free_invoke` are declared in `context_free.h`. Initialize
`upl_context_free_bridge` with the current Bus, result storage and optional real
next invoke; pass it to the existing abort cleanup invoke interface. Known
typed-free/zfree_ext entries execute directly; unknown callees remain strict.
Native typed-view initialization, live slab/zone/cache inventory, CPU geometry
and slow allocator/AST services remain the actual unresolved dependencies.

## Actual520B context: explicit CPU and real576B class

New experiment: use the retained actual context/caller bytes with a separately
declared permitted EL1 `DCZID_EL0=4` CPU function profile. The original strict
DC-ZVA target remains immutable. Execute the complete object clear and genuine
magazine insertion, then read the original saved caller stack and return from
`8100588..81005AC`; no earlier UPL/owner-unlock prefix is executed again.

The actual target class table is at `K+7014838` (`__TEXT,__const`). The bound
selector `872E140 ADRP;872E144 ADD838;872E148 LDRH` addresses it. Its adjacent
classes are512/576, matching official `kalloc.c:115..147` and next-fit DLUT
`:527..542`. A520-byte context therefore belongs to a576-byte fixed-size class.
The previous synthetic520-byte zone test remains an isolated strict test.
This new ABI sets `zone.z_elem_size=576` and supplies56 explicit padding bytes
after the actual520 context bytes. Native typed-zone startup and allocation
history remain missing; the class-table fact does not supply a live zone.

`upl_context_free_reference_cpu` extends the old API without changing its
default strict behavior. `upl_context_free_cpu` contains explicit DCZID/EL1
permission and a same-Bus ZVA callback. This callback uses the existing
`mmu_runtime_zva.py` contract: preflight every destination, then emit each
aligned block's zero byte once. The C algorithm derives `4 << BS` separately
from the original loop's64-byte stride. It propagates denied/absent geometry
or missing backing instead of manufacturing a successful clear.

`upl_context_free_cleanup_reference(bus, actual_callee_x31, sp, cpu, next,
opaque, result)` runs the real typed-free through its invoke adapter and then
executes the original return epilogue. The result declares X0/X19..X30 and SP;
caller-saved scratch GPRs are outside this function ABI. Its `.release` member
retains the exact free result/read/write/action counts. Original saved LR and
callee-saved registers come from this Bus's actual caller stack.

New result:
`Q/upl-context-free/actual-context-ZVA-cleanup/checks.json` is
**PASS_ACTUAL520_CONTEXT_ROUNDED576_ZVA_FREE_CALLER**. The new original input
executes174 words, including7 actual Unicorn DC ZVA instructions. Independent
C matches33 nonprivate reads,469 normalized nonprivate write beats,10,828
complete nonprivate RAM bytes, all8 architecture events and defined return
registers. All576 bytes are zero; the actual context pointer is in magazine
slot0/count1, and freed-byte accounting advances by576. The original UPL early
return continues through `8100588` to saved caller `K+818F850`, X0=5,
SP=`800700`.

The original executor is reused by a local, owned adapter. Unicorn model3's
DCZID=4/EL1 are checked against the explicit input before execution. The actual
DC instruction executes in Unicorn; repeated QEMU zero-byte probes are
normalized per instruction, exactly as in the established ZVA oracle. No shared
executor or CPU/Bus snapshot is imported. `source.json` records the class table
and target words; `prefix-read-proof.json` proves the actual520 context/caller
stack and Frame are retained, with only explicit zone size/padding/CPU inputs.
Input and raw target were saved before the independent C output/comparison.
Earlier passed17 cases and the abort/cleanup prefix were not rerun.

New command from R, using the existing WSL venv:
`python -B research/vm_upl_lifetime/context_free_check.py --zva-cleanup`.
All subsequent invocations consume its immutable cached raw/C outputs.
