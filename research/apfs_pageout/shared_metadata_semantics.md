# Actual libsptm initialization from the same-domain constructor export

`shared_metadata_build.py` exposes the complete target
`libsptm_init@87268b0..872698c` and
`sptm_check_inflight@8726ff8..87270f8`, plus arm_init's actual
`814f824 ADD X0,X20,#d0; 814f828 BL libsptm_init` pair. These original
words were already present in the inherited VM map; the new behavior is
executing their real producer/consumer ABI with the newly produced source
object. No earlier check is rerun.

The public XNU10063.141.1
`osfmk/arm64/sptm/arm_init_sptm.c:620..643` copies its complete SPTMArgs,
then calls `libsptm_init(&const_sptm_args.libsptm_state)`. The private type
definition comes from an external `<sptm/sptm_xnu.h>` header. Offsets below
are bound to the target's accesses, rather than guessed private C names.

| Args offset / width | XNU initialized global | Actual meaning used here |
| --- | --- | --- |
| d8 /8, e0 /8 | 7ad6470, 7ad6478 | region count pointer,24B region rows pointer |
| e8 /8, f0 /8 | 7ad6480, 7ad6488 | dense physical start/end exclusive |
| f8 /8,100 /8 | 7ad6490, 7ad6498 | exported virtual start/end |
|108 /8,110 /8 | 7ad64a0, 7ad64a8 | root PA, dense16B frame rows pointer |
|118 /8,120 /8 | 7ad64b0, 7ad64b8 | exported constant object pointer, zero |
|128 /4,130 /8 | 7ad64c0, 7ad64c8 | sparse row count/table |
|138 /8,140 /4 | 7ad64d0, 7ad64d8 | I/O rows pointer/count |
|148 /8,150 /8,158 /4 | 7ad64e0,7ad64e8,7ad64f0 | version3 additional exports |

The target reads version at Args+d0 and includes the last row when
version>=3. It publishes ready byte `7ad6468=1` only at the actual final
store `8726980`, after all prior required reads and global stores.

The new source is
`runs/sptm-shared-export/20261210T091840.862618Z/continued.ram.bin`, with
its producer/checkpoint in the neighboring `continued.json` and
`fields.json`. The actual SPTM constructor suffix `76024..760ec` writes
the shared subobject at `fffffff0270a50e8` (Args=`fffffff0270a5018`).
It consumes the accepted88770 producer RAM in the same physical domain:
physBase `800000000`, end `800400000`, root PA `800024000`, dense pointer
`fffffff027180000`. Version3 is written by `76050`; the new suffix stops
at real `760f0 CNTVCTSS_EL0`, whose value remains absent. The full
constructor prefix still needs its real CPU/context and required loader
properties, and no cross-monitor entry/translation is supplied.

The isolated new ABI case directly invokes XNU's actual libsptm helper
with that fully produced shared subobject on the same supplied RAM.
The helper returns0 and publishes all globals above, including ready1.
The read-only query request uses the actual exported root PA, rather than
a newly manufactured VM page. Its dense record address is:

```
fffffff027180000 + ((800024000 - 800000000) >> 14) *16
    = fffffff027180090
```

`sptm_check_inflight` reads that record's first u16, returns status0,
and writes output byte0 to caller storage `310000` (initial A5).
For a PA outside the exported dense interval, the actual function uses
the separately exported sparse16B table: row+8 is a u32 initial ppnum,
row+c is a u16 count. The new case executes the dense query only.

`runs/apfs-shared-metadata/checks.json` records two original-word
comparisons, covering full GPR/SIMD/RAM/overlay and ordered accesses.
The independent readable C implements the initialization and query
semantics; all persistent RAM and outputs match. The retained kernel
map already covered these words, so new target-word count is0.
`shared-metadata-same-domain-state.json` is this isolated ABI case's
result, not an APFS continuation checkpoint.

The APFS lab page PA `48d4000` belongs to a different experiment domain.
Its pre-query page/wait state remains at
`runs/apfs-vm-page/vm-page-consumer-state.json`; its actual failure state
is `vm-page-monitor-error-state.json`. The original wakeup Frame is
preserved there. Connecting that allocation requires actual same-domain
physical resources and a complete SPTMArgs/XNU boot handoff. This case
does not install the SPTM-domain ready state into that live checkpoint.

```sh
"$PY" research/apfs_pageout/shared_metadata_build.py --artifact-root "$P" --run-root runs/apfs-shared-metadata
SHARED_METADATA_PRODUCER_ROOT=runs/sptm-shared-export/20261210T091840.862618Z \
  "$PY" research/apfs_pageout/shared_metadata_check.py --artifact-root "$P" --run-root runs/apfs-shared-metadata
```

`shared_metadata.initialize` and `.query` resume a caller-supplied real
Frame on its existing Bus. They do not create the missing caller/object
or change the physical domain.
