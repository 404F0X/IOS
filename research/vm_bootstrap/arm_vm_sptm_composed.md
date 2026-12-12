# SPTM publication through AP pmap bootstrap

`arm_vm_sptm_composed_check.py` connects the independently restored target
functions through one recipient byte-addressed memory state. The sources are
21G101 SPTM and the already established executable-identical 21G93 AP kernel.
The actors have explicit separate function Frames. Native monitor entry,
CPU/MMU/PAC banks and physical DRAM installation remain outside this experiment.

## Implemented chain

The first scope, `Q/arm-vm-sptm-composed`, executes:

1. SPTM `890A8..89384`: original DT lookup, PA/VA row search, three image
   publications in the original static `DEBG` header.
2. SPTM `75E6C..75E78`: actual `75E74` publication of the header at Args+60.
3. AP actual page-chain fixup, KC header setter and 292-member adjustment.
4. Actual Args COPY, physical prefix and kernel layout, PE/SecureDT publication,
   VM protection and BootKC ranges, then `8150F60..8151294` image-offset scans.
5. Original `8151294 -> pmap_bootstrap8141ACC`, LR8151298.

SPTM and AP traverse the **same serialized memory-map node**, inside the same
software ADT. BootKC-ro PA/length agrees between both actors. SPTM-ro and TXM-ro
are additional explicit raw software properties. The actual firmware Mach-O
headers supply their load commands and unslid image bounds; neither image
pointer is injected as a completed AP output.

This scope adds 8,800 original instructions, reuses 165,132 through full entry
CPU equality and every ordered read, and compares 42,422 public access beats /
501,695 applicable RAM bytes across 173,932 composed instructions. It reaches
the actual pmap call. `checks.json` is PASS. Earlier `missing-debug` in
`Q/arm-vm-offsets-composed` preserves the original47-word strict stop at
`81510E8`, address10/8B; that case is not rerun.

## Shared Args and pmap continuation

The `--pmap-shared` scope, `Q/arm-vm-pmap-composed`, additionally executes:

* SPTM `7604C..760F0`, publishing version3, count/row pointers, memory extents,
  root/dense/sparse metadata references and IO inventory references into Args.
* The actual 100-node compact-ID page chain at AB2C000, with the same restored
  `A8C8394` writer used for the earlier BootKC pointer page.
* AP `libsptm_init87268B0`, after COPY, reading **copied Args+D0** and publishing
  shared state, IO pointer/count and ready in the same recipient.
* The physical prefix and all following consumers using those actual AP
  publications, then the exact caller Frame at pmap entry, including real LR.
* pmap lock-group/name initialization, actual static compact-ID allocation,
  kernel_pmap root/attribute/lock initialization and the direct call to
  `pmap_data_bootstrap814CA24`.
* Actual PV defaults query, carveout calculations, IO-range lookup, physical
  translation, and first bzero store.

The former raw fixture's pre-published ready/count/row-pointer bytes are removed
before execution and replaced with unconstrained raw output backing. Their
values now come exclusively from the actual SPTM writer, COPY and AP initializer.
The C consumer takes layout's live physmap_end and pmap's dynamic-memory
argument from the independently computed C producers.

Its four raw software translation rows are disjoint: three image ranges and
the low4MiB bootstrap range at PHYS3000000000. This is a new explicit software
function input, unrelated to the excluded old PCIe-conflicting LAB. No physical
backing is installed. The SPTM source globals explicitly describe empty IO and
sparse inventories; the preceding native inventory producers remain required.

`C2/C-target.json.gz` and `checks.json` pass across **178,015 composed original
instructions**, with **27,421 new words**, 150,594 read-proof reused words,
43,092 ordered public access beats and512,439 applicable RAM bytes. Final state:

```
status2 (missing write backing)
PC      fffffe0007fc0c20  bzero
address fffffe0040200000
width   8
```

The missing write is retained, with all preceding publications and the
fault-before Frame. Successful callee services=0 and native_boot_admission=false.
Public SPTM writes are confined to its debug fields and the actual Args output
fields; AP writes preserve the raw shared DT and SPTM debug header. Escaping
caller slots and PV-query outputs are included in public comparisons.

`C/composition-boundary-difference.json` preserves an initial checker error:
a newly executed layout scope stopped at the explicit callee-entry boundary
after its BL, while the C fragment exported that same call as pending. The
comparison now checks actual8150E00/8151668/8150E04 call/target/return at this
known composition boundary. Original statuses and CPU evidence are retained;
the original target was not rerun for this correction.

## Running changed scopes

Use the existing WSL venv from the repo root:

```
/home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/arm_vm_sptm_composed_check.py
/home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/arm_vm_sptm_composed_check.py --pmap-shared --reuse-from ../../arm-vm-sptm-composed --reference-name C2
```

Cached target/C results are retained. Only changed full-CPU/ordered-read inputs
execute a new original scope. Component implementations and independent cases
are described in `arm_vm_offsets.md`, `sptm_debug_header.md`,
`sptm_shared_args.md`, `libsptm_initialize.md`, `pmap_initialize.md` and
`pmap_boot_data.md`.

The native loader/BootArgs, DT discovery/publication, monitor translation rows,
SPTM pool/metadata, original IO inventory, and DRAM/carveout ownership still
need their actual producer chain. The implemented cross-component software
scope is not a completed native boot or a completed system reconstruction.
