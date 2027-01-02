# arm_vm_init image offsets and pmap boundary

`arm_vm_offsets.c` implements target `8150F60..8151298` as structured C:
counter state and `kva_active`, the conditional AuxKC call, sane/max memory
and kernel bounds, two inlined Mach-O image-offset scans, and the original
`pmap_bootstrap` call. The algorithm source is
`osfmk/arm64/sptm/arm_init_sptm.c:1503..1515,1726..1777` in the public
10063.141.1 tree. Actual operation PCs and control flow come from the
current 21G93 kernel payload.

## Interface and live inputs

The committed `arm_vm_offsets.h` is the fixed API. Link this module with
`macho_query.c`; the two `__TEXT` comparisons execute its independently
restored `strncmp7FC6950` on the same Bus and actual SP. Every read/write
retains its original PC. Vector comparison accesses remain ordered 8-byte
beats. No successful AuxKC or pmap service result is supplied.

`arm_vm_offsets_check.py` exports `Result`, `bind(k)`,
`declare_inputs(k,c)` and `abi(c,entry=ENTRY,frame=None)`.
`bind` covers `[8150F60,8151298)`, the Aux assertion block
`[8151634,8151668)`, and complete `strncmp` bounds. `abi` preserves the
caller's CPU state; an optional saved Frame supplies actual GPR/SP/SIMD/NZCV.

Important caller inputs are:

- X23 is live through `815106C`, which reads `[X23+0x10]`; the original
  caller value is `K+79D9000`, selecting `segTEXTB@79D9010`.
- X21 is live through `8151078`, which reads `[X21+0x18]`; the original
  value is kernel header `K+700C000`, selecting Mach-O flags bit 31.
- `[SP+0x38]` supplies `dynamic_memory_begin` at `8151284`; it is rounded
  up with mask `0x1FFFFFF` to a 32 MiB twig. `[SP+0x40]` supplies the
  original BootArgs carrier at `815122C` (or `8151268` for zero ncmds).
  Both are public live caller inputs, not private callee spill bytes.
- Earlier producers supply mem_size, avail_start, gPhysBase, layout bounds,
  `SPTMArgs@7AD54B0`, its `debug_header` link at +0x60, and the raw debug
  image pointers at +0x10 (SPTM) / +0x20 (TXM).

The fragment has no new prologue frame; each nested comparison needs 16
private bytes below its actual SP. An Aux assertion exports SP..SP+0x30.
All absent memory remains strict at the actual operation PC.

## Publications and boundaries

The fragment writes `ABEBB68`, `kva_active@79D89DC`,
`sane_size@AB9A148`, `max_mem@ABA2AC0`,
`vm_kernel_slid_base/top@7AD5210/218`, `vm_kernel_stext@7A92D38`, and
`vm_kernel_etext@7A91C78`. The image structures are:

| Image | unslid_base | unslid_top | slid_base | slid_top | slide |
| --- | --- | --- | --- | --- | --- |
| SPTM | 7AD5220 | 7AD5228 | 7AD5230 | 7AD5238 | 7AD5240 |
| TXM | 7AD5248 | 7AD5250 | 7AD5258 | 7AD5260 | 7AD5268 |

Result `slid_base/top` are the kernel bounds; `sptm_base/top` and
`txm_base/top` are the slid image bounds. The scans find `__TEXT`, reread
its published slid base, compute slide, then visit all declared commands
to find maximum `vmaddr+vmsize`. Even the final command's size is read at
the original step PC. A missing `__TEXT` reaches the original next-command
read; the C adds no invented successful fallback or early result.

If Aux mh and base are both nonzero, the real boundary is
`8150F9C -> arm_auxkc_init814F0D8`, return `8150FA0`, argument mask 3.
With no successful service this is the stop. Absent Aux proceeds to
`8151294 -> pmap_bootstrap8141ACC`, return `8151298`, argument mask 1,
X0 equal to the real rounded caller input. No pmap physical inventory,
page-table result or callee return is installed.

`declare_inputs` checks the actual cold-zero Aux mh/base bytes at
`79D9050/58`, immutable `__TEXT` literal window, and vector index constant.
Conflicting existing cold/immutable bytes raise an address-specific error
requiring correction of the earlier raw input. Existing bytes are never
overwritten. Only absent write-only output backing is admitted as 0xCC;
upstream live runtime globals and caller stack parameters are not supplied
by this declaration helper.

## Saved experiment

`Q/arm-vm-image-offsets/experiment.json` precedes all target execution.
Inputs, target words, complete original CPU traces and first strict Frames
were saved before compiling independent C. The fixture supplies raw
caller-owned globals, software debug-header pointers and explicit virtual
placements of actual SPTM/TXM image headers. The existing project fact
that these payloads are identical between 21G93 and 21G101 is reused;
there is no repeated version comparison.

The raw immutable assets are
`firmware/sptm.t8132.release.im4p.payload` header `[0,0x738)` and
`firmware/txm.iphoneos.release.im4p.payload` header `[0,0x790)`.
Their original __TEXT / maximum segment ends are respectively
`fffffff027004000 / fffffff0270c4000` and
`fffffff017004000 / fffffff017064000`.
The fixture's raw software placements add slides 0x400000 / 0x800000.
The SPTM static debug header comes from payload `[0x61000,0x61030)`;
`DEBG`, version 2, are actual immutable prefix bytes. The fixture's image
links/count are explicit raw caller inputs, not a claimed native handoff.
The genuine SPTM producers are already located: Args+0x60 at `75E74`,
image fields at `8911C/891C4/89268`, count at `892A8..892B8`, optional
SPTMDebug at `89380`; they require the actual DT and PA-to-VA source rows.

`checks.json` and `C2/checks.json`: **PASS_ARM_VM_IMAGE_OFFSETS**,
14 new ABIs, **3,501 retired original instructions**. Normal cold Aux,
partial Aux and the explicit non-fileset flag case reach the real pmap
boundary; present Aux reaches its original callee. Strict cases cover
missing live globals, debug links, command records, both caller stack
inputs, missing `__TEXT`, and the final max-walk command-size read.
All public ordered accesses, applicable RAM, architecture events,
status/PC/address/width, pending calls and defined arguments agree.

`C` retains the initial `-Werror=misleading-indentation` failure and source;
`C2` retains the corrected source, clean build and independent results.
Build flags: `gcc -std=c11 -O2 -Wall -Wextra -Werror -shared -fPIC`.
Existing results are cached; no older passed scopes are re-executed.

```
/home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/arm_vm_offsets_check.py --reference-name C2
```

The remaining resource boundary is actual pmap bootstrap at `8141ACC`;
AuxKC construction remains its own earlier conditional dependency.

## Original CPU6 caller continuation

`pmap_bootstrap_arm_vm_tail.inc` connects the structured algorithm to
the retained CPU6 Context. `pmap_bootstrap_arm_layout_check.py` resumes
each actor's own BootKC result at 8150F60. It adds only the missing
original cold AuxKC header/base declarations and output backing.

This current input executes 47 original instructions and 20 ordered
memory beats before the exact read at 81510E8, VA10/8B. Its
SPTMArgs carrier is FFFFFE00079D8E68 and field +60 is zero. Both actors
publish topology pointer 7A65238, kva_active=1, memory statistics and
kernel bounds before that read. The full RAM, known/opaque CPU, SP,
signed LR and architecture comparison passes at this partial boundary.
The checker records `continuation_complete=false`; these 47 instructions
do not cover the later SPTM/TXM image scans.

Saved input/guest/C/checks are under
`Q/pmap-bootstrap-defaults/phystokv/zero/thread/cpu-entries/linear/cpu-selection/arm-init/layout/vm-tail`.
The next dependency is the current SPTM producer of the debug header and
the Args+60 publication/copy into this AP carrier. The older independent
`sptm_debug_header` component uses S=FFFFFFF027000000 and an explicit
software ABI; its pointer is not an address in the current SPTM domain.

The saved continuation now consumes the current physical producer through
an explicit per-actor data projection and actual 8B memcpy. It executes
441 further image/rounding words to pmap_bootstrap@8141ACC with
X0=FFFFFE0042000000 and the same SP. The complete producer, projection,
image ranges and independent comparison are in
`pmap_bootstrap_arm_debug.md`; native mappings and the continuous guarded
constructor remain separate dependencies.
