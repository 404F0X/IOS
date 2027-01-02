# From physical BootArgs to the initial page tables

Both sides continue their own `88A78` endpoints in
`Q/sptm-entry-slot-copy/layout`. The original starts from the saved MMU
and the actual layout frame. The independent C side restores its own CPU,
translation registers, keys and memory from its C result. Both recipients
declare 425,984 initial software RAM bytes at the start of AVAILABLE.

## Inventory

`Q/sptm-entry-slot-tables/C-v1/inventory-checks.json` records 539,780
new original instructions, 475,534 ordered accesses, 33,352 PAuth events,
4,094 DC ZVA operations and 858,918 bytes of matching mutable RAM.
The root inventory reaches `88F14` with the actual layout frame active.

| Page | PA | Dense record PA | Kind |
| --- | --- | --- | --- |
| BootArgs | `300907C000` | `30090A41F0` | 11 |
| Last AVAILABLE | `300FFFC000` | `30090BFFF0` | 0 |

## Reserve and commit

The replay checks every incoming CPU frame, key bank, bound instruction,
translation path and ordered read. Buffered stores are visible to the next
read. A segment can reuse a journal only when all its fetch bytes and
translation slots remain immutable. Writes are applied to this recipient's
own physical memory. Adjacent backing spans may have different allocation
boundaries, so comparison merges contiguous bytes while retaining gaps.

All 34 reserve segments and 12 of 13 commit segments match their prior
inputs. At `89074` the original reads descriptor PA `3008729720`.
The new value is `300907C000`, replacing `300FFFC000`. This invalidates
commit segment 3. Its 172,344 instructions execute from the current
recipient's preceding checkpoint. The next segment's CPU, fetches and
ordered reads converge again. The complete manifests refer to the raw
journals under `sptm-main-source-tables` and `sptm-main-source-commit`
in the recovery package `20261213-main-commit-pmap-asid.tar.gz`.

The leaf barriers use the explicit synchronous, single-PE Normal RAM domain.
The model retains the software CPU profile, 424-byte caller trailer and
analysis device tree from the physical-entry experiment.

The first DMB checkpoint follows 34,798 reserves and the first 19 leaf
stores. At `89094`, the final walk resolves all 13,287 distinct leaf slots
to 13,287 distinct physical pages. The old and new slot decisions can be
compared directly in the two saved `page-inventory.json` reports. In this
run, VA `FFFFFE003E000000` resolves through slot `30090F0000` to
`300907C000`. The final AVAILABLE page retains PA `300FFFC000`.

`C-v1/checks.json` records `PASS_PHYSICAL_SLOT_TABLES`. The C execution
agrees on 2,577,598 ordered accesses and translations, 149,518 architecture
events, all 1,039,198 mutable bytes, the known CPU state and keys. Both
software epochs reach 20. Of the table instructions, 5,903,175 were
read-proved and 172,344 required a new execution.

## Region coalescing

The changed placement affects the real region producer. Both the virtual
and physical ends of BootArgs now equal the corresponding AVAILABLE starts.
The producer combines them into 7,137 pages beginning at `300907C000`.
The resulting 11 sorted regions cover exactly the 16,375 original page
pairs, including descriptor ranges excluded from the 20 commit calls.
The region comparison expands the 24-byte sorted records and the original
40-byte descriptors independently and compares every PA/VA pair.

`regions/C-v1/checks.json` records 27 comparisons, 14 swaps and two sort
calls. The sort and phase paths execute 5,490 instructions, followed by
eight instructions in `regions/C-v1/ordering/checks.json`. Both software
CPUs reach the context write at `893A4` after matching the two DSBs and
the current TTBR0 read. The region and ordering checks cover the entire
1,040,266-byte mutable image at that boundary.

The next executable, `sptm_entry_slot_context.py`, loads the separate
original and C ordering endpoints. In `Q/sptm-entry-slot-context` the two
software CPUs install TTBR0 `0x30086AC000` and TTBR1 `0x30086A8000`.
Each walk from the installed upper root resolves BootArgs and the last
AVAILABLE page to their distinct physical pages. Both stop before
`893C4` (`D503363F`). The backend's exception for that instruction is
recorded in `Q/sptm-main-source-context/backend-opcode-probe.json`.

## Running the continuation

Use the WSL project Python in `research/vm_bootstrap` and provide the
G-backed output directory `Q/sptm-entry-slot-tables`. The C runner can
start after the first command writes its input. Checkpoints permit
continuation of the original without repeating completed segments.

```text
python -B sptm_entry_slot_tables_check.py
python -B sptm_entry_slot_reference.py
python -B sptm_entry_slot_tables_check.py --compare-inventory
python -B sptm_entry_slot_replay.py
python -B sptm_entry_slot_compare.py
python -B sptm_entry_slot_regions.py
python -B sptm_entry_slot_context.py
```
