# SPTM boot allocator on a strict byte Bus

`sptm_boot_allocate.c` reconstructs real SPTM `87334..877A4`, using the
complete algorithm already recovered in `research/sptm_startup_memory/allocator.c`.
It preserves the original pool selection and cursor updates, per-page
metadata.kind stores, inline PA-to-VA searches, real zeroing and permission
or unmap call boundaries. The original payload is
`recovered-artifacts/firmware/sptm.t8132.release.im4p.payload`; addresses use
`S=0xfffffff027000000`. This component uses a fresh explicit software ABI.

## Fixed interface

```c
vm_sptm_boot_allocate_reference(bus, S+0x87334, x31, sp, return_pc,
                                 7, invoke, opaque, result);
```

Arguments are `X0=kind`, `X1=pages`, `W2=pool`; arithmetic uses the actual
32-bit or 64-bit target width at each operation. The private function frame
is 0x80 bytes. Profile7 uses the existing single-PE inactive-PAuth/opaque-return
software convention. Link only `sptm_boot_allocate.c`.

The checker exports `Result`, `bind(k=None)`, `declare_inputs(k,c)`,
`abi(c,kind=0,pages=1,pool=2,frame=None)`, `fixture(k=None,...)` and `cases(k=None)`.
`k` accepts the existing AP KC object, firmware directory or `sptm`/`txm` path
mapping through `sptm_debug_header_check.files`. `bind` reads the actual original
SPTM bytes and returns `(words,decoded,source)`; it does not import an old
execution Frame or RAM bank. `declare_inputs` admits only real immutable
allocator diagnostic strings and checks overlapping bytes. Pool cursors,
physical/virtual bases, metadata pointer/backing, translation flags/count/rows,
kind attributes and stack/backing are owned by upstream producers or fixture.

`fixture()` uses explicit software `PHYS=0x3000000000`, pool2 first128/used0,
raw metadata at `0xB300000` and raw zero destinations beginning `0xB600000`.
The raw metadata starts as CC and zero backing as A5. Its translation table
has an initial nonmatching row followed by the matching physical-base row;
the original/C lookup computes the VA rather than receiving a translation result.
Default stack is `0xB103F00..0xB107F00`, SP=`0xB107F00`.

Result `physical/value` is published on actual return; `virtual_address` and
`last_metadata` describe the latest successfully translated and written page.
Strict failures preserve all preceding cursor, metadata and zeroing writes.
The original permission target Frame is already past the BL:
`Q/sptm-boot-allocate/normal-MMU-permission-dependency-target.json.gz`,
`frame.pc=S+877A8`, `frame.sp=callerSP-80`, `LR=S+8767C`,
`X0=0xB600000`, `X1=0x2D`.

## Actual execution and boundaries

Pool0 is `59208/5920C`, pool1 `59210/59214`, and pool2 `59200/59204`.
The allocator reads flags `A53F8`, base `5BB40`, metadata pointer `594E0`
and, when bit8 is set, count `A5A58` and 24-byte rows `A5A60`.
The C translation helper shares the algorithm while retaining each inline
site's distinct count/physical/pages/VA/base access PC. Lower-PA rows skip
size/VA reads exactly as the original does. Missing rows retain the true
`8D558` dependency.

Each allocation page has exactly0x4000 bytes cleared by the real
`875B4 -> 6DCBC -> 6B9E0` path. The checked wrapper performs its real tail B;
the C zero routine preserves `6BAC0/6BAC4`, `6BAE0/6BAE4` and
`6BAF8/6BAFC` accesses as ordered8-byte vector beats, including initial and
final stores. The original DC ZVA path requires length at least0x8000 and
is unreachable from these fixed-size allocator calls. No default DCZID or
EL permission is assumed. The original-word wrapper retains an explicit
DCZID4/EL1 software-profile gate if that path is separately entered.

With bit8 clear the allocator returns actual PA at `87708`. With bit8 set
it clears the page before reading the kind attribute and reaching:

* permission: `87678 -> 877A8`, `X0=VA`, `X1=attribute`, LR=`8767C`;
* restricted kind: `8752C -> 8789C`, `X0=VA`, `X1=1`, LR=`87530`.

Neither dependency receives a successful callback in these checks. Exhaustion
preserves the original format/stack fields and `94A84` panic call. Invalid
pool or forbidden phase similarly retain `94A44`. Escaping panic vararg stack
bytes are compared as public accesses/RAM; other compiler spill bytes are
private.

## Saved evidence

`Q/sptm-boot-allocate/experiment.json` records the hypothesis and rejection
criteria before original execution. All16 original target files were saved
before independent C compilation. `source.json` contains actual firmware
words and file-offset receipts. `C/build.log` is clean under
`gcc -std=c11 -O2 -Wall -Wextra -Werror`; `C/checks.json` and `checks.json`
report **PASS_SPTM_BOOT_ALLOCATE**, 16 new scopes / 8,817 original words.

| New input | Original words | Exact outcome |
| --- | ---: | --- |
| MMU normal/restricted kind | 1,408 each | real permission/unmap pending |
| Linear two-page pool2 | 2,700 | returns `PHYS+200000`, clears both pages |
| Linear pool0 / pool1 | 1,395 / 1,396 | real PA return |
| Missing zero backing | 94 | `6BAC0`, destination write/8B after metadata commit |
| Missing flags / pool-used / metadata / row-count | 11 / 24 / 46 / 55 | first real load, exact PC/address/width |
| Matching translation row absent | 67 | real `875A8 -> 8D558` |
| Exhausted pool0 / pool1 | 60 / 62 | real panic `94A84` |
| Invalid pool / forbidden phase | 26 / 20 | real panic `94A44` |
| Zero-page pool2 | 45 | returns starting PA, no kind or zero stores |

Checks compare complete ordered public reads/writes (vector operations split
into8-byte beats), the complete zero destination ranges, applicable RAM,
architecture events, exact strict failure, pending PC/target/return/defined
arguments and actual return value. No old LAB RAM/CPU or successful callee
service is used. Already passed scopes are not rerun; targets and C results
are cached independently, and a changed C reference uses a new reference name.

```sh
/home/researcher/apple-research/.venv/bin/python -u -B \
  research/vm_bootstrap/sptm_boot_allocate_check.py --targets-only
/home/researcher/apple-research/.venv/bin/python -u -B \
  research/vm_bootstrap/sptm_boot_allocate_check.py
```

The next dependency for the default software input is the real permission
function. Native pool construction, metadata backing and page-table/permission
state must come from their actual producers when composing the native path.
