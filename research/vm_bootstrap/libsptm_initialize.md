# AP libsptm initialization — 21G93

`libsptm_initialize.c` implements the complete real leaf
`libsptm_init@87268B0..872698C` from the21G93 T8132 kernelcache.
The actual caller is `814F824 ADD X0,X20,#D0;814F828 BL87268B0`.
X0 points to the library subobject at complete `SPTMArgs+D0`.

Algorithm sources already present in this project are
`research/apfs_pageout/shared_metadata_readable.c:11..30` and its PC-aware
adapter `research/vm_upl_lifetime/owned_page_lifecycle.c:43..64`.
The public XNU source `osfmk/arm64/sptm/arm_init_sptm.c:620..643` copies
the complete arguments and calls `libsptm_init(&const_sptm_args.libsptm_state)`.
Its private field offsets below come from actual target instructions.

## Reusable same-Bus interface

```c
vm_libsptm_initialize_reference(bus, entry, x31, sp, return_pc,
                               profile, invoke, opaque, &result);
```

Entry is `K+87268B0`, where K=`FFFFFE0000000000`; X0 is the library
source pointer. `libsptm_initialize_result` has the shared `pending`,
`value/stop/missing/width/reads/writes/actions`, `status/returned` fields.
The leaf has no stack, PAC, MRS, allocator or callee dependency. It returns0
after publication or2 for a null argument. A missing read/write preserves the
first actual PC/address/width and all preceding stores.

`libsptm_initialize_check.py` exports `Result`, `bind(k)`,
`declare_inputs(k,c)` and `abi(c,args=...,sp=...,return_pc=...)`.
Only `libsptm_initialize.c` needs linking. `declare_inputs` supplies raw
output backing at7AD6468 and7AD6470..7AD64F3, preserving existing bytes on
overlap; it supplies no source arguments or computed globals. The root chain
can pass its actual exporter-produced object+D0 directly on the same Bus.

| Library offset | Complete Args offset | Original read | Output writer |
| --- | --- | --- | --- |
| 08/10 | D8/E0 | 87268BC LDP | 7AD6470/6478, region count/table pointers |
| 18/20 | E8/F0 | 87268D0 LDP | 7AD6480/6488, physical range |
| 28/30 | F8/100 | 87268E4 LDP | 7AD6490/6498, virtual range |
| 38/40 | 108/110 | 87268F8 LDP | 7AD64A0/64A8, root/dense metadata |
| 48/50 | 118/120 | 872690C LDP | 7AD64B0/64B8 |
| 58 | 128 | 872691C LDR32 | 7AD64C0 |
| 60/68 | 130/138 | 872692C LDP | 7AD64C8/64D0; IO pointer writer8726938 |
| 70 | 140 | 872693C LDR32 | 7AD64D8; IO count writer8726944 |
| 00 | D0 | 8726948 LDR32 | version gate |
| 78/80/88 | 148/150/158 | 8726958/8726968 | 7AD64E0/64E8/64F0 if version>=3 |

Each LDP reads both source words before either destination store. The final
`8726980` writes ready byte7AD6468=1 after all required reads/publications.
The C keeps this ordering.

## New isolated raw-input experiment

The source carrier is a new explicit software Args object at0B100000. Its
region, IO and version fields are distinguishable numeric caller inputs;
they have not been produced by SPTM. No old LAB RAM, completed array, physical
domain or successful callee return enters this experiment.

From R, in the existing WSL venv:

```sh
/home/researcher/apple-research/.venv/bin/python -u -B \
  research/vm_bootstrap/libsptm_initialize_check.py --targets-only
/home/researcher/apple-research/.venv/bin/python -u -B \
  research/vm_bootstrap/libsptm_initialize_check.py
```

All original targets were saved before writing/compiling the independent C.
`Q/libsptm-initialize/checks.json` records five PASS cases and170 newly
executed original instructions:

| Case | Words | Result |
| --- | ---: | --- |
| explicit version3 | 54 | return0;36 ordered accesses;525 RAM bytes match |
| missing IO pointer bytes | 31 | 872692C, source+68, read8B |
| missing IO count bytes | 35 | 872693C, source+70, read4B |
| version2, extension backing absent | 46 | return0; extension bytes remain unused |
| null source | 4 | return2; no access or output mutation |

Checks compare all source/output RAM without excluding a private stack,
ordered8-byte access beats, strict boundaries and return value/PC. No
architecture/device event or callee service occurs. The missing-field cases
leave ready unpublished and preserve the real partial-publication footprint.
Inputs, original targets, C results, differences, source binding and build log
are saved under `Q/libsptm-initialize/`.

## Real exporter connection

`research/sptm_startup_memory/shared_export.c:32..34` already implements the
upstream publication: SPTM760BC reads global59130,760C0 writes complete
Args138;760C8 reads global59138,760CC writes Args140.
`sptm_boot_args/continuation.c:69` calls that exporter.
Those source values must come from the current SPTM producer when composing
the new chain; this component only consumes its supplied source Bus bytes.
