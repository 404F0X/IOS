# Actual vm_map_init: three continuous early crams

The experiment starts at the actual `BL@8735148 ->8731890` Frame produced by
`early_map_constructor`, after the real ID15/16/17/18 constructors and both
map-entry/holes callbacks. Its complete same-Bus RAM, registers, stack and
architecture are restored from `Q/vm-early-map-constructor/checkpoint.json.gz`.
The old independent ID15-cram result is not an input.

Before execution the hypothesis was that the original caller can consume
the three produced static pages and initialize all three zones, including
the512-element holes bitmap. The expected boundary is real stolen-page
accounting if no earlier same-Bus dependency is missing. Inputs explicitly
declare a software DCZID4/EL1 zero-block profile and the target's cold zero C
declarations for `zba_mtx` and `zone_pages_wired`, before their first use.
They supply no allocated elements, bitmap, metadata or successful callee.
The constructor's original native-IA unknown and earlier native-ZVA unknown
Frames remain in their parent artifacts. Native boot/CPU topology is incomplete.

## Executed result

`Q/vm-early-map-cram-sequence/checks.json` records
**PASS_EARLY_MAP_CRAM_SEQUENCE**, **4,278 newly retired original words**.
The direct-linked C matches138 reads,48,913 normalized writes,183,834B full
nonprivate RAM, all architecture actions and the exact stop/detail.

The real caller executes three crams continuously and produces:

| ID | Zone | Free/available elements | Backing pages |
|---|---|---:|---:|
|15|`AB61A80`, maps|78|1|
|16|`AB61B40`, entries|204|1|
|17|`AB61C00`, holes|512|1|

Each call executes real bzero, buddy bitmap allocation, metadata writes,
partial-list publication, availability/wired accounting and ticket unlock.
All three calls return to their actual original caller addresses
`873514C/8735164/873517C`. The third call executes the original all-ones SIMD
bitmap loop at `8087710`: two STP instructions produce eight64-bit memory
beats. There are762 actual `DC ZVA` instructions across the three calls.
Preemption and locks are released before the caller reaches accounting.

The actual next read is **`87351A0 -> vm_page_stolen_count@AB5DBFC/4B`**, absent
on this ancestor. The complete Frame/RAM at that strict stop is retained.
The following `vm_page_wire_count_initial@AB81D94` also needs its true earlier
producer. `VM_PAGE_MOVE_STOLEN` in `vm_page.h:1843` identifies these two
globals; the actual current wired counter is `ABA0FB4`.

`vm_page_bootstrap@8735988` calls `pmap_startup@810651C` at `8736484`, then
computes `(max_mem>>14)-free-lopage_free-secluded` and writes wired/current
at `87364F4` and wired/initial at `87364FC`. `pmap_steal_memory@8106340`
increments current wired and stolen at `8106478/8106484` only after its real
`pmap_enter` returns. Public correspondence is `vm_resident.c:1209,1326`.
This static-map ancestor lacks that complete physical-startup history.
Neither total is inferred from the three crammed pages.

`early_map_cram_sequence.c` directly links `early_map_cram.c` and the existing
`context_free.c` zero algorithm. It implements the actual remaining caller's
stolen accounting, malloc-no-cow branch and VM-mask update; execution and
validation in this experiment reach the first missing accounting read.
Later reads/calls remain strict until their inputs exist. The C API projects
function effects and retains pending calls; original execution saves the full
GPR/SIMD Frame. Only private cram spill storage below the actual caller SP is
excluded; saved caller storage and every other declared byte are compared.

Run with the existing WSL venv from repository cwd:

```
python -B research/vm_bootstrap/early_map_cram_sequence_check.py
```

The checker stores the raw target before C. Existing inputs/targets/C are
reused; unchanged older component scopes execute zero times.
`restore_checkpoint(directory)` performs host-only same-Bus restoration.
Secondary-page, partial-chunk, inline/percpu/tagged and SIMD zero-padding
paths retain their original strict boundaries in the linked cram algorithm.
