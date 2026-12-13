# Real ASID carveout and virtual-space publishers — 21G93

The exact original slice **`8141BE4..8141C88`** now executes as structured
C: both `phystokv@8726C8C` calls (`8141C04`, `8141C44`), the real
`8141C5C -> bzero@7FC0C00`, map-pmap-list initialization and both stores:

| Producer | Destination | Produced software value |
| --- | --- | --- |
| `8141C78 STR X19,[X8,B48]` | `virtual_space_start@AB81B48` | `FFFFFE0042000000` |
| `8141C84 STR X8,[X9,9B0]` | `virtual_space_end@AB819B0` | `FFFFFE8FFFFFFFFF` |

The algorithm is public `xnu-10063.141.1/osfmk/arm64/sptm/pmap/pmap.c:1649..1665`;
original21G93 KC words determine its actual ABI, register effects and PCs.
The translation algorithm is the existing `arm_vm_handoff.c:translate`
24-byte PA/VA-row walk. The new adapter retains the original leaf's complete
volatile GPR/NZCV state as well as its actual output-slot accesses. It
accepts no successful `phystokv` or `bzero` service.

## Exact component boundary

`pmap_bootstrap_virtual.c/.h` add a new entry accepting all31 raw GPRs,
SP, Q0..Q31 and NZCV. **Existing pmap/bootstrap interfaces require no
extension and are unchanged.** Entry is `8141BE4`, endpoint is `8141C88`;
`returned` means this declared slice endpoint, not pmap_bootstrap's RETAB.

This is an explicit caller-owned **mid-function ABI**, with X19=vstart,
X23=kernel_pmap and X25=the ASID bitmap byte calculation. The previously
accepted ancestor remains stopped inside `pmap_data_bootstrap` at its first
missing carveout write. This experiment does not make that blocked callee
return or transfer its unfinished CPU frame into the slice. The new ABI
consumes the ancestor's already-produced avail_start, pmap and translation
inventory. Its two computed input fields have independent ownership:

* Original X19 uses the saved actual pmap caller's vstart. C derives its own
  X19 from its own `arm_vm_offsets` result, recomputed from raw ancestors.
* Both compute X25 from their own produced `pmap_max_asids@79D87B4` as
  `((num_asids+63)>>3)&1FFFFFF8`. Other raw caller GPR/Q values and the
  separate stacks are explicit new fixture inputs, not completed CPU state.

The finite function performs the real ASID cursor alignment/carveout and
both library translations. It writes `asid_bitmap@79D87D0`, zeros the
actual rounded extent, publishes the list and finally publishes the bounds.
The large bzero path executes its scalar stores and original DC ZVA loop;
the zero-length parent path executes `7FC0D00..7FC0D24`, including its real
epilogue/RETAB. All original PACIBSP/RETAB instructions execute on the same
explicit active-PAuth software CPU/key domain used by `pmap_pte_page_check`.
DC ZVA uses the explicitly declared64B/DCZID4 EL1 software profile. No
native TTBR/MMU or physical DRAM ownership is admitted.

After each successful publication the checker invokes a separate ordinary
`pmap_steal_memory(size=4000,alignment=0)` raw caller on the same memory.
The frozen `pmap_steal_mapping` implementation consumes the produced bounds
and reaches **`8106400`**, the missing read of **`first_avail@79D9270/8B`**.
Its new prologue and complete stack are compared. This call does not claim
that the remainder of pmap_bootstrap or arm_vm_init has returned.

## Raw ancestry and the explicitly changed input

The input is `Q/arm-vm-pmap-composed/producer-input.json.gz`. All accepted
SPTM publications, actual Args COPY, KC pointer-chain/292-member adjustment,
physical/layout/PE/BootKC/offset and pmap prefixes are reused on the original
side only after checking **every ordered read** against the same raw state
and applying their corresponding ordered writes. No old unchanged guest
word runs again. All receipts are under `ancestor-asids-0/` and
`ancestor-asids-2048/`.

For each raw variant, C independently executes that existing entire chain
from its raw producer input, using `arm_vm_sptm_composed_check.reference`.
Its own resulting Bus and own dynamic-memory result feed the new adapter;
no target blocks, target CPU frame or published virtual bounds enter C.
The established ancestors retain their separate component Frames and old
private-frame exclusions. Both new caller stacks are fully compared.

The accepted parent's original software Args has **num_asids0**. This is
retained as the first scope: its real rounded bitmap size is0 and its real
zero-length bzero returns. The separate nonzero scopes change only the
caller-owned raw software **SPTMArgs+68/8B (`09A01068`) to2048**, before any
producer executes. This is an explicit changed resource ABI, not a native
ASID observation or repair of the parent's completed state.

Every unchanged ancestor keeps its read proof. Exactly two affected original
scopes execute anew, with changed input/source receipts alongside them:

| Changed scope | First old read that differs | New original words |
| --- | --- | ---: |
| Args COPY | `7FC0ABC`, raw `09A01068` |442|
| pmap initialization | `8141BC8`, copied Args `79D8ED0` |967|

The positive nonzero scope additionally declares raw A5 write backing at
`K+40250000`, size10000, and the software DC profile. Both translation calls
independently compute bitmap VA `K+40254000` from the source-produced shared
rows. The rounded bitmap extent is4000; bzero writes it itself. Without that
raw backing, the new original call stops at `7FC0C20`,
`K+40254000/8B`, before either bound is published. No completed arena bytes,
free-page record, first_avail or successful mapping result is supplied.

## Saved results

`Q/pmap-bootstrap-virtual` is a junction to
`G:/Hackergame/research/apple-research-results-20261212/pmap-bootstrap-virtual`.
All changed-ancestor and new consumer original targets were saved before C
compilation. `C-v1/build.log` is clean under
`gcc -std=c11 -O2 -Wall -Wextra -Werror -shared -fPIC`.
`C-v1/checks.json` is **PASS_PMAP_BOOTSTRAP_VIRTUAL_PUBLICATION**:

| Scope | New prefix words | Prefix accesses | Compared RAM | Actual outcome |
| --- | ---: | ---: | ---: | --- |
| parent ASIDs0 |146|44|546003B|both bound stores, endpoint8141C88 |
| changed ASIDs2048, no backing |129|34|546003B|strict7FC0C20 write |
| changed ASIDs2048, raw backing/DC |1173|16316|611539B|4000B zeroed, both bound stores |

Each successful scope adds its actual41-word/18-access stolen-memory call,
ending at the same missing first_avail read. New consumer words total
**1530**, plus the separately counted **1409 changed-ancestor words**:
**2939 new original words overall**. There are7 active PAC actions and254
actual DC ZVA instructions. Every new ordered access, all applicable RAM
including both new stacks, all31 GPRs, SP, NZCV and all32 Q registers match.
Faulting accesses compare the saved before-instruction CPU frame. Native
admission, successful translation/zero services and unchanged old guest
reexecution are all0. The four new final files are frozen in `source-freeze/`.

```sh
/home/researcher/apple-research/.venv/bin/python -u -B \
  research/vm_bootstrap/pmap_bootstrap_virtual_check.py --targets-only
/home/researcher/apple-research/.venv/bin/python -u -B \
  research/vm_bootstrap/pmap_bootstrap_virtual_check.py --reference-name C-v1
```

## Next exact predecessor

The shortest native next slice is **`8141C88` onward**: populate/clear the
ASID bitmap, then the actual CPU feature read **`8141D70 MRS
ID_AA64MMFR1_EL1`**, BootArgs parsing and the real bootstrap epilogue at
`8141E70`. Earlier unfinished data-bootstrap IO/SPTM CPU/DRAM dependencies
remain required before this becomes a native continuation.

The missing stolen-memory physical cursor has an exact later producer:
**`arm_vm_init@815153C STR X8,[X9,270]` publishes first_avail**, after
aligning avail_start at8151534. The original source is
`osfmk/arm64/sptm/arm_init_sptm.c:1876`. Its saved static binding is
`first-avail-producer-source.json` / `first-avail-producer-disassembly.txt`.
Getting there requires pmap_bootstrap's real return to8151298, native
TPIDR/preemption state and the intervening real page-table walks and
`pmap_init_pte_page@814105C` calls at8151394/815151C. It cannot be replaced by
copying avail_start into first_avail at the new slice endpoint. Stolen-count
publication8106484 remains downstream of the real mapping transaction.
