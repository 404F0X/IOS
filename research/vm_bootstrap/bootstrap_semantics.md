# Real pmap bootstrap producer

Hypothesis: target `pmap_bootstrap@8141acc` publishes immutable native page
geometry `K+79d85b0` into the missing `kernel_pmap_store+20`. Its earlier
root-pointer loads must first consume genuine `arm_vm_init` stores, rather
than host-filled pmap fields.

The public XNU10063.141.1 SPTM `arm_init_sptm.c:1597` explicitly assigns
`cpu_ttep=const_sptm_args.libsptm_state.root_table_paddr`, then translates it
through `phystokv`. Thus the existing same-domain exported root PA800024000
is a legitimate pmap-root protocol source. It remains an SPTM-owned root
table and cannot be treated as a free physical page.

The saved Bus contains the actual shared-export Args at `S+a5018`, including
root PA800024000, num_asids800 and the real24-byte physical-to-virtual rows.
Its kernel Args copy instead descends from the earlier LAB entropy object,
whose unrelated fields were explicit zeros. This new component executes
the actual arm_init Args copy/publication slice814f6f8..814f718 with the
existing genuine Args source, then the actual arm_vm_init root slice
814ffc8..814fff8 and real libsptm physical lookup8726c8c. No new SPTM RAM,
physical domain, loader object, root PA or translation result is supplied.

A separate64KiB LAB stack at3c0000 is an explicit initializer ABI; original
VM/wakeup/zone Frames and the old80d7b88 fault remain archived. The pmap
function's X0 vstart is an explicit zero placeholder, not a produced boot
range: it is unused before the early data-bootstrap boundary under study.
The genuine caller derives it by rounding dynamic_memory_begin in
arm_vm_init. Source physical-bootstrap inputs remain unresolved.

The new case forks accepted early-vm-cram-state, so pmap state is produced
before a fresh kmem_init invocation. A later integration may invoke kmem
only after pmap_bootstrap actually returns. If earlier boot resources are
absent, this increment stops at their actual read; partial publication is
not a completed pmap bootstrap.

## Executed producer and result

`bootstrap_build.py` retains the accepted kernel-map code profile and binds
740 additional target words; the new function/slice scope contains776
words. `source-receipt.json` records every address, original encoding and
decoded instruction. Existing VM/zone/entropy/retype checks are inputs.

The real lock-group constructor `802b5d0` calls
`compact_id_get_locked@7ffd9f0` and consumes the image's static compact-ID
array/bitmap. Its actual bitmap assigns ID0 and stores `pmap_lck_grp` into
the actual array; no allocator result is supplied. The first array/bitmap
pointers are format8 chained fixups. `restore_bootstrap` reuses the original
R58 membership decoder and `StrictImage` read provider on this target image.
An earlier pause read their raw encoding; after installing the provider the
actual read-only load block `7ffda90` was replayed before its first store.
The cumulative trace explicitly retains this diagnostic branch.

Actual `8141b2c` publishes kernel_pmap tte/ttep from the produced globals.
Actual `8141b58` publishes `native_pt_attr@K+79d85b0` at
`kernel_pmap_store+20@K+ab81840`. The resulting root is PA800024000 and
VA`fffffff027024000`, obtained from the retained region row by target
`libsptm_phystokv`. The kernel pmap range is
`[ffff800000000000,ffffffffffffffff]` (`T1SZ_BOOT=17`), distinct from the
kernel_map range. Its kernel type, refcount, lock, flags and num-ASID state
are also written by the target producer. Public semantic baseline:
`osfmk/arm/pmap/pmap.c:2174..2265`.

`pmap_data_bootstrap@814ca24` then writes descriptor geometry
`ptd_per_page@K+79d88c0=0x275` and
`ptd_info_offset@K+79d88c4=0x3b00`. The actual next instruction
`814ca60` reads eight missing bytes at `mem_size@K+ab9bfb0`, producing
error1/detail`fffffe000ab9bfb0`. Its genuine writer is
`arm_vm_init@814fedc`, specifically `814ff30`: it rounds/caps
BootArgs `physBase`/`memSize` using its `memory_size` entry argument.
Public `arm_init_sptm.c:1551` gives that expression. This BootArgs invocation
has not been supplied to the saved component; image BSS is explicitly
uninitialized for this output. The downstream `max_mem@K+aba2ac0` is a
separate later assignment after segment discovery (`arm_init_sptm.c:1745`).

`P/runs/vm-bootstrap-pmap/checks.json` records454 newly executed target
instructions including the saved diagnostic branch and read-only replay.
Each segment matches native versus original complete Frame, RAM, defined
bytes and ordered memory beats. The independent public-source-shaped
`bootstrap_readable.c` also matches every persistent byte from the accepted
input through the final missing read; the explicit initializer stack is
excluded. The C-only finishing phase executes no target instructions.

Continuation is `bootstrap-pmap-state.json.gz`; `bootstrap-root-state.json.gz`
preserves the actual Args/root stores before entering pmap. Both retain the
original VM/wakeup/held-page archives and component scope with unmet TXM-rx
and bit14 boot prerequisites. The original kernel-map initializer checkpoint
and its80d7b88 stop remain at the previous run path. Pmap has not returned,
so kmem_init has not been invoked again against this partially initialized
pmap.

Commands, with `P` as the recovered-artifacts path:

```sh
python research/vm_bootstrap/bootstrap_build.py --artifact-root P --run-root P/runs/vm-bootstrap-pmap
python research/vm_bootstrap/bootstrap_check.py --artifact-root P --run-root P/runs/vm-bootstrap-pmap
VM_BOOTSTRAP_PHASE=reference python research/vm_bootstrap/bootstrap_check.py --artifact-root P --run-root P/runs/vm-bootstrap-pmap
```

The check resumes a saved producer stop when present. A terminal strict
resource stop is retained as the next integration boundary.
