# BootArgs-dependent arm_vm_init prefix

**Current admission: NEEDS_BOOT_INPUT.** Original j717ap DT evidence excludes
the old4MiB LAB interval as PCIe. The394-instruction result below is retained
as an excluded LAB algorithm diagnostic. The effective real consumer stays
at814ca60 with mem_size unavailable, using the unchanged earlier pmap
checkpoint. Neither excluded checkpoint is an admissible real-boot input.
Evidence: `research/sptm_startup_memory/loader_io.md` and
`P/runs/sptm-loader-io-20261210T201958.110036Z/checks.json`.

Hypothesis: the real arm_init BootArgs copy and the actual arm_vm_init entry
produce mem_size before pmap's saved first read. The existing same-Bus SPTM
BootArgs describe an explicit 4MiB LAB domain, not the iPad's RAM. Reusing
these unchanged bytes in a separate component ABI should produce 0x400000,
then stop at the first unproduced physical-bootstrap field. Resuming the
suspended pmap Frame should consume that target-written value and stop at
the next unproduced dependency, without replaying its accepted454 words.

Actual main-boot caller: arm_init@814f68c copies0x480 bytes from its X0 into
const_boot_args@K+79d89e8 at814f6d8..814f6f8 and publishes
BootArgs@K+7a65650. The later caller chooses X19 from maxmem (MiB), then
hw.memsize, then the target MOV X19,0 fallback;814fb50..814fb5c passes X19
and &const_boot_args to arm_vm_init@814fedc. Public baseline:
osfmk/arm64/sptm/arm_init_sptm.c:604..776 and1522..1599.

The component explicitly selects memory_size=0 (no cap) at the real call
block. Its parser decision and full arm_init lifecycle are unexecuted.
BootArgs source S+58258 is already present in the retained Bus: virtBase=S,
physBase=800000000, memSize=400000. It belongs to the existing finite LAB
physical inventory. It does not describe a loaded XNU kernel/MMU aperture;
the separate fixed-m1n1 descriptor experiment has not supplied that missing
mapping or physical memory. No fields are imported from that other run.

The saved pmap Frame/PAC/SP is kept while dependency producers execute on
a separate64KiB explicit stack. The producer executes before the suspended
consumer's first mem_size read; the accepted earlier pmap prefix is reused.
This is a component dependency schedule, not a complete ordered boot trace.
The new initializer enters at genuine target call/copy boundaries and never
fills output globals or allocator results on the host.

Unproduced Args physmap_base/end (+8/+10), first_avail_phys (+18), and XNU
SecureDT ready/bounds are unavailable even when image/old fixture bytes are
zero. Such bytes retain explicit uninitialized provenance until a real
writer executes. Old VM/held-page/wakeup and original pmap stop are retained.

## Preserved excluded LAB execution

The new build binds292 original target words. The one target case executes
394 instructions:314 through the real BootArgs copy/publication,43 through
the real arm_vm_init call/entry,37 through pmap's saved first consumption.
Complete Frame, RAM, defined-byte state and ordered memory beats match the
original-word oracle for all three segments. The independent readable C
matches every persistent byte through both strict resource reads; only the
two explicit initializer/callee stacks are excluded. The C phase runs in a
fresh process to release retained Unicorn callback engines; it replays no
target instructions. The accepted454 earlier instructions are not rerun.

Actual target stores publish gVirtBase=S, gPhysBase=800000000,
real_phys_size=400000, mem_size=gPhysSize=400000, max_mem_actual=400000.
These are all values of this explicit finite LAB case. The producer stops
at814ff88 on the first8-byte read of missing SPTMArgs.physmap_base at
K+79d8e70. `arm-vm-memory-prefix-state.json.gz` preserves that Frame/PAC.

Restoring the exact suspended pmap Frame on the same resulting Bus consumes
the target-produced mem_size, computes256 pages and a16KiB PV-head array,
and enters the real pmap DT-config helper814cc68. It then reaches
SecureDTLookupEntry@8700a50 and strictly stops at8700a94 reading
DTInitialized@K+7ad53f0. Public `pexpert/gen/device_tree.c:236..244` assigns
that field in SecureDTInit; no uninitialized BSS zero is used as an
initialized-empty-tree result. Excluded diagnostic checkpoint:
`P/runs/vm-bootstrap-arm-memory/arm-vm-pmap-memory-state.json.gz`.

max_mem@K+aba2ac0 is still unavailable. Its exact later writer8151060 reads
mem_size via815103c, but the intervening block first computes physical-page
accounting from avail_start and physical/segment state. That phase follows
segment discovery; no isolated STR or cached X9 is used to bypass it.
Pmap has not returned. Full physical BootArgs handoff, memory-cap parser
decision, SPTM aperture/reservations and ordered main boot remain missing.

`arm_vm_support.py` exposes checkpoint-free target entry contracts and
word/case loaders. Its entry helpers require source admission before any
Frame mutation. `prepare_arm_vm` raises NEEDS_BOOT_INPUT with observed
BootArgs fields, physical-domain attachment identity and missing source
protocol. There is no caller-controlled native boolean or accepting
fallback; source bindings need the actual physical BootArgs/loader producer.
The current old fields overlap original DT PCIe row1
`800000000+200000000`, flags27. MCC's DRAM aperture
`10000000000..20000000000` gives no installed capacity; memory/reg is zero.
The fixed-m1n1 path additionally requires host phys_base/mem_size/
mem_size_actual, heap_top and the terminated MCC carveout service result
(`loader_io.py:HostMemory/prepare_load/boot_args_memory`). None are derived
from that aperture or replaced by the4MiB backing size. The old support.py
API and all old checkpoint fields remain unchanged.

```sh
python research/vm_bootstrap/arm_vm_build.py --artifact-root P --run-root P/runs/vm-bootstrap-arm-memory
python research/vm_bootstrap/arm_vm_check.py --artifact-root P --run-root P/runs/vm-bootstrap-arm-memory
```

The check performs read-only input admission and writes one small metadata
result. It executes no target instructions and offers no LAB replay switch.
The historical raw/C results and frames are retained with additive exclusion
metadata; their registers, RAM, original stop fields and checks are preserved.
