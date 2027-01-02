SPTMArgs metadata export
=======================

`75e14` constructs the object at `B+a5018`. Its subobject at Args+`d0`
is the metadata ABI consumed by XNU. The memory remains owned by SPTM;
the ABI exports pointers and bounds for XNU's read-only queries. Args+`110`
points to the same dense 16-byte rows accessed by SPTM `8c08c`, rather than
a separately constructed shared copy.

| Args offset | Actual writer | Source/meaning |
|---|---|---|
| d0 (u32) | 76050 | version 3 |
| d8/e0 | 76064 | addresses a5a58/a5a60: region count / 24-byte region rows |
| e8/f0 | 76074 | *5bb40 / *5bb48: dense physical half-open range |
| f8/100 | 76084 | *59228 / *a5e20: mapped virtual range |
| 108/110 | 76098 | *5bb30: root PA / *594e0: dense rows VA |
| 118/120 | 760d8 | address 5c758 / zero |
| 128 (u32) | 760ac | *594c8: sparse row count |
| 130/138 | 760c0 | *594d0: sparse 16-byte rows / *59130: IO ranges |
| 140 (u32) | 760cc | *59138: IO range count |
| 148/150 | 760e4 | addresses 9c014 / 59280 |
| 158 (u32) | 760ec | count 10 |

`88770` already produces these tables in the accepted layout case. `88af8`
publishes the translated metadata allocation to `594e0`; `88bac` invokes
the checked zero routine `6dcbc -> 6b9e0`, whose actual stores in this case
are `6bac0/6bac4/6bae0/6bae4`. The dense table has one row per 16 KiB page.
`88c08` writes descriptor kind to row+2. `88c68/6c/70/74` or `88ca0` assign
kind 2 to pages holding metadata itself. `87334` changes allocated kind at
`87544`; root allocation `88da8` publishes `5bb30`, with root row+0a cleared
at `88db0` and row+09 released at `88dc0`. Mapping adds row+4 level and
row+6/+8 references at `87f58`, `87fa4`, `87f90`, `881ec`.
The sparse table is a real cleared allocator page published by `88d84` to
`594d0`; `88a20` resets its live row count to zero. Later alias writers are
`89428` for `594e0` and `89488` for `594d0`.

The exported row+0 halfword is the in-flight state consumed by XNU.
It starts at zero through the real clear above; all 256 rows remain zero in
this accepted boot layout. Runtime SPTM writers include `863e8` (LDADDAH +2
after `863dc ->8c08c`) and `864cc` (LDADDLH -2 on the saved row pointer).
Those runtime operations are static witnesses here, outside the new case.

`shared_export_check.py` reuses the saved 88770 Frame/RAM/domain and stages
the actual suffix at `76024`, declaring live address registers x8=`B+a5070`,
x19=`B+59000`, x20=`B+5b000`. All result fields come from original target
instructions. It produces Args+`d0..158`, compares full Frame/RAM/access
bytes to unchanged original words and independent readable C, then stops
at original `760f0` because CNTVCTSS_EL0 is unspecified. This is a suffix
ABI experiment. Full `75e14` additionally requires selected CPU+e38 and
the actual TXM-ro, BootKC-ro, BootKC-le loader properties.

Result: `runs/sptm-shared-export/20261210T091840.862618Z/checks.json`.
Its `continued.json` / `continued.ram.bin` contain the same experimental
physical domain `800000000..800400000`; root PA `800024000`, dense VA
`B+180000`, sparse VA `B+20000`, sparse count 0. The original loader ABI
remains recorded in that checkpoint. No physical address is taken from the
separate low-PA VM experiment.
