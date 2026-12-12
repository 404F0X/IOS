# Earlier-ancestor early map cram

Hypothesis before execution: adding an explicit software DCZID4/EL1 zero-block
function input to the retained actual cram ABI permits real bzero followed by
target zcram metadata/bitmap/list/availability production. Unknown same-Bus
thread, lock, metadata and VM inputs stay strict. No successful helper return
or old Bus/CPU state is supplied. The original unknown-CPU checkpoint and the
ID16 constructor Frame/live stack remain retained in the parent artifacts.

Only the new changed-input scope is executed. Target is saved before C.

## Result

`Q/vm-early-map-cram/checks.json`: **PASS_EARLY_MAP_CRAM**.
**1,435 new retired words**,45 nonprivate reads,16,303 normalized writes,
176,122B complete nonprivate RAM match independent C. The explicit function
returns to `110000`; no pending helper remains on this ordinary map-zone path.
Unicorn executes254 actual `DC ZVA` instructions. Both implementations use
the existing zero-block atomic preflight/unique-byte write contract.

The first changed-input target (`target.json.gz`) stops at `8087314 CASA`,
missing `zba_mtx@ABE43B0/8B`, after1,152 words. A separate first-use declaration
branch adds only the target's zero C declarations:16B mutex storage and8B
`zone_pages_wired@AB56AE8`. `cold-declarations-prefix-read-proof.json` verifies
every ordered prefix read on that earlier input. The original words of that
prefix are not run again. Only283 new suffix words execute from its preserved
Frame, producing `cold-declarations-target.json.gz`. These declarations occur
on the unlocked earlier ancestor, before cramming acquires any ticket.

Actual production:

* Map zone`AB61A80`: `z_elems_free=78`, `z_elems_avail=78`,
  `z_wired_cur=1`, `z_va_cur=1`, `z_wired_hwm=1`.
* Metadata`AC1BE20`: `0F1001003800002000000000C8E60000`;
  ID15/chunk1/alloc-lock1, external bitmap descriptor`20000038`.
* Real buddy allocation selects`AC201C0`; two bitmap words are
  `FFFFFFFFFFFFFFFF` and`0000000000003FFF`:78 free bits.
* Partial-list head`zone+9C=F8002B0A`, with actual metadata back-link`E6C8`.
  These are the target's packed indices, computed from current bases.
* Global wired count increments by1. The actual zba mutex returns to0,
  zone ticket becomes`02020144`, and thread preemption returns to0.

The static page/zone/buddy state comes from the ordered inventory producer and
cached constructor proof. The ID16 constructor Frame/live stack is retained;
the cram function uses its distinct private stack. There is no late expansion
consumer initialization and no foreign RAM or hardware observation.

## Integration

`early_map_cram.h` exports `vm_early_map_cram_reference(bus,entry,registers31,
return_pc,cpu,profile,invoke,opaque,result)`. `entry=8731890` executes actual
`zone_cram_early`, directly calls the shared
`upl_kernel_bzero_reference_cpu`, initializes real bitmap/list metadata and
performs ticket unlock. `entry=80870F8` exposes `zcram_and_lock` with its six
actual arguments and leaves its successfully acquired zone lock held, as the
original method does. Link `early_map_cram.c` and `context_free.c`.

`profile=1` declares serialized LSE atomics. `cpu` supplies the existing
`upl_context_free_cpu` zero contract. The test declares DCZID4/EL1 permission
as software input; it is not an M4 CPU observation. The parent native-CPU
unknown `7FC0C48` Frame is preserved. Counter/TPIDR state is not imported.

The C projection covers the defined function ABI, all nonprivate RAM, ordered
accesses and actual architecture actions; it does not return a synthesized
complete GPR/SIMD Frame. The target/checkpoint retains the actual full Frame.
`restore_checkpoint(directory)` is host-only. The original failed mutex target
and the parent CPU-unknown target remain available.

Partial chunks, percpu/tagged/permanent special paths, secondary-page metadata
and SIMD zero-padding paths remain exact strict boundaries. Current complete
ordinary ID15 path uses one page, an external two-word bitmap and the actual
buddy splitting algorithm. All callbacks remain strict; none supplies success.

The subsequent `early_map_cram_sequence` directly links this implementation.
Its actual ID17 zone produces512 elements and reaches `8087710`; the two
original STP Q0,Q0 instructions now execute as eight ordered64-bit Bus writes
at `8087724/8087728`. The new continuous original caller and C match. This
extension does not rerun the older1435-word ID15 function-input scope.

Command from repository cwd under the existing WSL venv:
`python -B research/vm_bootstrap/early_map_cram_check.py`.
