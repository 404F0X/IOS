# Kernel map bootstrap component

Hypothesis: the empty parent map at `17000` is an earlier finite ABI input.
Actual `kmem_init@8733e94` consumes the already produced map/entry/hole zones,
constructs a new kernel map, and publishes it through `kernel_map@7ad2798`.
Replaying the retained caller's real `8732308` ADRP/LDR and argument block will
then consume that publication, without changing its cached X0 from the host.
The experiment succeeds when the target publishes its own range and the new
consumer advances, or stops at the next exact unavailable input.

Public source: XNU10063.141.1 `vm_kern.c:3902`, `vm_map.c:1505`,
`vm_init.c:100`, and arm64 SPTM `pmap.c:1904`. Target21G101 folds
`pmap_virtual_region` into `kmem_init`: range0 is `[K,K+0x1000000000)`;
range1 starts at `fffffe8fffdfc000` with size `200000`. The constructor receives target
immediates `min=fffffe0000000000`, `max=fffffe8fffffffff` and the actual
`kernel_pmap_store` address `K+ab81820`.

The input is the retained `early-vm-cram-state.json.gz` on its same Bus, with
the original zone16 expander, held page, VMPRIV, preemption3 and suspended
wakeup/fault Frames. A separate 64KiB LAB initializer stack at `3b0000` is an
explicit function ABI. `start=end=0` are diagnostic-only ABI arguments: this
arm64 target uses them only in its error-formatting branch; the enclosing
`vm_page_bootstrap` out-parameter producer has not run in this invocation.
Scope remains `component-ABI-experiment`, with the inherited real-boot
TXM-rx/bit14 gaps. No LAB value supplies kernel map bounds, a zone allocation
result, a pmap result or a successful VM result.

`max_mem@aba2ac0` has image BSS storage but no physical-bootstrap writer in
the saved Bus. Restore marks those eight bytes unavailable without changing
them. Public `arm64/sptm/arm_init_sptm.c:1551` first writes `mem_size`
(target `ab9bfb0`) from rounded `boot_args->physBase/memSize`, optionally
capped by `memory_size`; line1745 publishes `max_mem=mem_size` after
the segment-discovery stage. `vm_kern.c:3423` consumes `max_mem` here.
The new initializer must stop at its actual future read if that producer's
input is absent; zero BSS must not silently stand in for managed RAM size.

Build/check new code only with `build.py` / `check.py --artifact-root P
--run-root P/runs/vm-bootstrap-kernel-map`. The build retains accepted early
inventory words. Checkpoints and one compressed ordered-effects stream go to
that run directory. The original failure archives are referenced unchanged.

## Saved result

The new logical case passes **1997** original-word instructions across the
new continuation segments, with complete GPR/SIMD Frame, RAM/overlay,
definedness and ordered read/write effects equal to the native lift. The
build binds **969** newly added words (**993** words in eight function
bodies) to21G101. Previously accepted VM/zone/seed checks remain inputs.
The original runner reuses the accepted STLURB implementation. Its local
W-register setter explicitly zeroes the upper X half for hook-emulated
instructions, matching architectural Wn writes.

The genuine map/zone allocator selects `K+ac2afc0` and hole `K+ac318a0`.
`8733f08` publishes the new map at `kernel_map@7ad2798`, with bounds
`[fffffe0000000000,fffffe8fffffffff]` and an address-diversified DA-signed
pointer to actual `kernel_pmap_store@K+ab81820`. The old map17000 remains
untouched. Independent readable C matches every persistent byte after this
constructor/publication, including allocation/random-generator metadata.

The first permanent NOACCESS reservation allocates entry `K+ac2c1d0` from
real zone16, links it into the list/RB tree and trims the hole start to
`fffffe1000000000`. `vm_map_entry_cs_associate@80d7b3c` authenticates the
real pmap pointer and loads its `pmap_pt_attr` field at `K+ab81840`, whose
retained value is0. At **80d7b88**, its byte read at **4c** stops with
**error1/detail4c**. Independent readable C derives the same fault and
matches every persistent RAM/overlay byte through that boundary. The
public producer is `pmap_bootstrap`, SPTM `pmap.c:1603/1620`, which assigns
`native_pt_attr`; this component has not executed it.

The initializer is suspended with the real map write lock held and the
thread's RW-lock count incremented; preemption remains3, VMPRIV/zone16
expander and held page remain retained. `map->size` and its lookup hint have
not yet received `vm_map_entry_insert`'s post-association writes.
`kmem_init` has not returned and zone_submaps[0] remains0.

A separate two-instruction consumer probe restores the retained caller's
Frame and executes original `8732308` ADRP / `873230c` LDR. It actually
reloads `X0=K+ac2afc0` from the published global, stopping at8732310.
Its checkpoint archives the suspended initializer Frame/stop explicitly;
it is not a post-initializer zone_submap continuation.

Primary continuation: `P/runs/vm-bootstrap-kernel-map/`
`kernel-map-initializer-state.json.gz`. `checks.json` references that active
resource boundary and the separate `kernel-map-caller-reload-state.json.gz`.
`kernel-map-published-state.json.gz` supports C-only reference/continuation.
One compressed `native-effects.jsonl.gz` holds the accepted new segments.
The final `VM_BOOTSTRAP_PHASE=finish check.py` runs only the new C reference
and two-word caller probe, consuming all earlier successful target segments.

`support.py` exposes `function_abi`, `target_words`, `target_cases`,
`enter_abi` and `invoke` for ANE or another component's own Bus/Frame/PAC.
It imports no VM checkpoint. Its new word set is combined with that
component's existing early-inventory/allocator map; the present VM RAM is
not a portable boot-state input.
