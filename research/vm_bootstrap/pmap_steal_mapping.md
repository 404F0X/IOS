# Real stolen-page mapping predecessor — 21G93

`813CC90` is the compiled **`pmap_enter_options_internal`** body. The actual
`pmap_steal_memory@8106340` calls it at `8106464`, with LR=`8106468`:

| Input | Actual caller value |
| --- | --- |
| X0 | `&kernel_pmap_store@AB81820` |
| X1 | stolen page's aligned VA |
| X2 | `first_avail & 3FFFFFFFC000`, a physical address |
| W3/W4 | protection3 / fault type0 |
| W5 | flags80, `VM_WIMG_USE_DEFAULT` |
| W6/W7 | wired0 / options0 |
| byte at caller SP | mapping_type1E, restricted |

The public `pmap_enter` frontend takes a ppnum. The observed internal callee
takes a PA and the ninth argument above. It does not take the public
ten-argument `pmap_enter_options_addr` wrapper's unused argument. Its
prefetch/geometry/alignment/CPU-window/lock/expand sequence matches
`xnu-10063.141.1/osfmk/arm64/sptm/pmap/pmap.c:5534`. That public revision
guides the algorithm; the original21G93 /10063.142.1~1 words determine the ABI.
`source.json` binds complete LC_FUNCTION_STARTS extents
`[8106340,810651C)`, `[813CC90,813DC60)`, `[813DC60,813E284)` and
`[872723C,8727314)` plus the existing allocator's actual words.

The caller's actual sequence increments `first_avail@79D9270` by4000 and
decrements the early physical-page count before the mapping call. Only after
a zero return does it increment wire_count at `8106478` and publish
stolen_count at **`8106484 -> AB5DBFC/4B`**. Advancing the physical cursor
does not produce either count.

## Finite executable closure and its real successor

`pmap_steal_mapping.c/.h` implement the caller through that real BL, the
mapping prologue including the nonzero raw D9/D8 saves, actual best-effort
`sptm_prefetch_fte@872723C`, leaf geometry/alignment checks, early kernel-pmap
lock bypass, the original root-TTE lookup and its missing-table branch.
The cold FTE bounds/count execute the helper's real failure4 return; the
mapping function actually ignores it. This supplies no SPTM mapping result.

The missing-TTE arm calls **`pmap_expand@813DC60`** at `813CE78`, with
`(pmap,VA,options,leaf_level)`. Its implemented prefix reads the original
geometry/root TTE, reads TPIDR_EL1, prepares its real PA output slot, and
executes `813DDD4 -> pmap_page_alloc@814CDE8`, LR=`813DDD8`,
X0=`expand_FP-68`, X1=`options & 1`. This is the compiler-inlined
`pmap_tt_allocate` path. It reuses the existing `pmap_alloc_page.c` and
`vm_upl_lifetime/page_grab.c` implementations on the same Bus. Nothing calls
an opaque successful mapping/allocation service.

With a raw empty root TTE and explicit software thread/depth0/DAIF0, the
original continues through `814CE64 -> vm_page_grab_options@810C2F0` and
stops at **`810C364`, missing `AB481A0/8B`**, the current CPU's free-page
cache head. The next inventory producer is the real VM startup page
initialization/release path (`vm_page_init@810680C`,
`vm_page_release_startup@8106CCC`) and the associated native queue/CPU
storage. The accepted previous `pmap_alloc_page.md` experiment already
follows a separately declared software page through release/dequeue to
SPTM frame metadata; it was not rerun or imported here. A successful
allocation still needs its actual CPU/stack return tail, PTD/PVH state,
table initialization and SPTM table-map operation. Thereafter
`pmap_enter_pte` and its SPTM mapping transaction must really commit before
the `8106484` store becomes reachable. No count was published in this scope.

## Native startup order

The shortest missing predecessor for the native stolen-page caller is
**the continuation of `pmap_bootstrap@8141ACC` after its
`8141BE0 -> pmap_data_bootstrap@814CA24` call**. Its earlier accepted native
mem_size/IO-table boundaries remain dependencies. The exact later sequence,
saved in `bootstrap-producer-source.json` and
`bootstrap-producer-disassembly.txt`, is:

1. `8141C04` and `8141C44` call `phystokv@8726C8C` for the ASID bitmap;
   `8141C5C` calls the real `bzero@7FC0C00`.
2. **`8141C78` stores vstart to `AB81B48`** and **`8141C84` stores the VA
   upper bound to `AB819B0`**. These produce the first stolen caller inputs.
3. The stolen caller consumes `first_avail/avail_end`, the initialized
   kernel pmap/root, geometry and physical metadata. An absent table takes
   the expand/real-page path above; an existing table still needs the real
   PTE/SPTM mapping transaction.
4. A real mapping return permits `8106484`; that supplies the already
   identified `vm_map_init@87351A0` stolen_count read. The separate
   `vm_page_wire_count_initial@87364FC` dependency remains its own producer.

The native no-inventory control stops earlier at `8106368`, reading missing
`AB81B48`. Thus the bootstrap continuation is the next native call point;
`813DDD4 -> 814CDE8` is the next allocator call point once mapping's raw
software ABI has been supplied.

## Raw input ownership and saved comparisons

`Q/pmap-steal-mapping` is a junction to
`G:/Hackergame/research/apple-research-results-20261212/pmap-steal-mapping`.
Targets were saved before the C build. Inputs contain only new raw stacks,
explicit software VA/PA/pmap/thread records, actual immutable16K geometry,
actual cold FTE declarations and count output storage. The software
attribute record explicitly owns its decoded geometry pointer; it is not a
native fixup output. No completed target RAM, caller Frame, native inventory
or old LAB bytes enter C. The original and C each sign their own live frames
with the existing explicit active-PAuth software CPU/keys from
`pmap_pte_page_check.py`; this is a flat software VA domain, not the native
TTBR/MMU/VA-to-PA startup chain.

`C-v4/checks.json` passes all3 scopes, **512 newly retired original words**:

| Scope | Words | Ordered8B beats | Complete RAM | Boundary |
| --- | ---: | ---: | ---: | --- |
| caller, virtual-space producer absent |10|12|20736B|8106368, AB81B48/8B |
| raw software caller, root bytes absent |178|72|21189B|813CDEC, root TTE/8B |
| raw empty TTE -> expand -> real allocator |324|140|22477B|810C364, AB481A0/8B |

All RAM includes every compiler frame. All Q registers,8 PAC actions,
architecture events, accesses and strict PC/address/width match. The first
two scopes compare30 known GPRs plus NZCV; the unretired faulting LDR's
destination is excluded because Unicorn partially overwrites it while the
read hook escapes. The reused VM function-effect allocator exports no known
GPR/NZCV state at its strict boundary; its SP, Q state, complete RAM and
ordered effects are compared. This boundary remains explicit in the result.
There were0 old guest words rerun and0 successful mapping services.

`C-v1/build.log` retains the initial indentation build failure. `C-v2`
retains the first comparison's unretired-LDR observation; `C-v3` retains the
passing version before tightening an unexecuted translation arm to a strict
word boundary. `C-v4` holds the final build/results; `source-freeze/` holds
the four final new files. Existing checker/doc files were reused unchanged.

```sh
/home/researcher/apple-research/.venv/bin/python -u -B \
  research/vm_bootstrap/pmap_steal_mapping_check.py --targets-only
/home/researcher/apple-research/.venv/bin/python -u -B \
  research/vm_bootstrap/pmap_steal_mapping_check.py --reference-name C-v4
```
