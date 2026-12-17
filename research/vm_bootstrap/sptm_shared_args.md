# SPTM shared Args publication

`sptm_shared_args.c` implements the actual SPTM constructor fragment
`S+7604C..S+760F0`, where `S=0xfffffff027000000`. Its 41 instructions
publish Args+D0..+158, then stop before the `CNTVCTSS_EL0` read. The containing
constructor starts at75E14; this fragment has an explicit software component ABI.
The source is the21G101 `sptm.t8132.release.im4p.payload`, independently of the
AP21G93 kernel. `Q/sptm-shared-args/source.json` binds every actual word to its
immutable file offset. The structured algorithm follows
`research/sptm_startup_memory/shared_export.c`, with target-PC Bus accesses.

At entry X8=Args+58, X19=S+59000, X20=S+5B000. All other GPRs, SP, NZCV and Q
are explicit ABI values. X0 stays unchanged. Only X9/X10/X11 change; there are
no stack accesses, calls or architecture actions. The C result exports all GPRs
and SP. Profile7 is serialized software execution with inactive PAuth and opaque
returns. The fragment reaches its boundary rather than returning to X30.

| Args offset | Actual producer/source | Meaning |
|---|---|---|
| D0 |76050: constant3 | shared interface version |
| D8 / E0 |76064: ADR S+A5A58 / S+A5A60 | pointer to row count /24-byte PA, VA, page-count rows |
| E8 / F0 |76068:S+5BB40 /76070:S+5BB48 →76074 | physical half-open interval |
| F8 /100 |76078:S+59228 /76080:S+A5E20 →76084 | virtual mapped interval |
|108 /110 |7608C:S+5BB30 /76094:S+594E0 →76098 | root PA / dense16-byte metadata rows pointer |
|118 /120 |760D8: S+5C758 / zero | exported static object / reserved |
|128 |760A8:S+594C8 →760AC | sparse row count |
|130 |760B4:S+594D0 →760C0 | sparse16-byte rows pointer |
|138 |760BC:S+59130 →760C0 | IO ranges pointer |
|140 |760C8:S+59138 →760CC | IO ranges count |
|148 /150 |760E4: S+9C014 / S+59280 | static object / preallocated slot table |
|158 |760EC: constant10 | slot table count |

The later j717ap phase supplies backing for the second pointer.
`monitor_slots_check.py` follows the actual publication into both saved
images, recovering the values written by the allocation loop for all ten
slots. The TXM startup list length is independently supplied. See the
[single-record and ten-record comparisons](../txm_log/README.md#shared-slot-table-and-caller-owned-startup-records).

### j717ap caller

The saved debug publisher leaves a main-frame X19. The initial continuation
from `75e78` produced the physical-base translation and three image lookups,
but retained that earlier X19. The new `75e3c` component entry uses each
actor's own published CPU record, executes the X19 initialization and reaches
`76024` with all three required registers produced. Its 2,653 instructions
and 553 accesses include the three real DT lookups. The following 51
instructions and 34 accesses emit the shared object. Intermediate counts
from the shorter entries overlap this run. The earlier register selection,
prologue, timer and native control transfer remain external.

```sh
python -B research/vm_bootstrap/monitor_preamble_check.py
python -B research/vm_bootstrap/monitor_image_args_check.py
python -B research/vm_bootstrap/monitor_caller_check.py
```

Args+130 is the sparse-table pointer. AP's ready state is produced by its own
`libsptm_init`, which receives the copied Args+D0. The real sparse allocator
producer88D84 owns S+594D0;88A20 owns S+594C8. IO source globals59130/59138
belong to the preceding8A064 chain. This component consumes those globals as
explicit software inputs. Their original runtime production remains a dependency.

Integration API:

```python
import sptm_shared_args_check as shared
g = shared.declare_inputs(k_or_files, recipient, args=0x9a01000,
                         stack=0xa100000, values={"io_ranges": ptr, "io_count": n})
w, decoded, source = shared.bind(k_or_files)
stage = shared.abi(recipient)  # entry7604C, stop_pc760F0, independent SPTM Frame
```

`declare_inputs` returns `args`, `shared`, `sp`, `entry`, `boundary`,
`source_globals` and `private_ranges`. It adds only ten raw SPTM global inputs,
raw188-byte Args storage and a private stack. Existing recipient bytes retain
ownership. The `values` keys are `physical_start`, `physical_end`, `virtual_start`,
`virtual_end`, `root_pa`, `dense_table`, `sparse_count`, `sparse_table`,
`io_ranges`, `io_count`. `fixture()` and `inputs()` expose standalone inputs.
The declaration supplies no table backing or pointed-to static object contents;
downstream consumers must obtain these from their actual input/producer chains.
`D8/E0` point to the same SPTM translation count/rows as the debug-header producer.
No AP global or completion flag is initialized here. Args outside the actual
written fields remains the recipient's original software input.

`vm_sptm_shared_args_reference` uses `sptm_shared_args_result` and the common
Bus/Invoke ABI. `Result` is the matching ctypes structure. `returned=0` at the
boundary; a missing byte stops at its exact load/store PC with prior writes
preserved. Successful callee services=0.

Run from the repository:

```powershell
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_shared_args_check.py
```

Results in `C:/Users/Color_Fox/apple-research-generated/20261210/sptm-shared-args/`:

* `software-shared-globals-{input,target}.json.gz`:41 new original words,
  28 ordered accesses,4560 applicable RAM bytes; boundary760F0.
* `missing-IO-pointer-global-{input,target}.json.gz`:28 new original words,
  18 accesses,4552 bytes; strict read760BC of S+59130,8 bytes.
* `checks.json`, `C/checks.json`: both PASS, all ordered public accesses,
  all declared RAM, strict status/location, full GPR/SP/NZCV/Q and boundary X0.

The experiment was declared before execution; both raw targets were saved before
compiling/running C. A first C comparison exposed Unicorn's failed-LDR destination
being zeroed by the memory-hook exception. The saved `strict_before_frame` is used
for strict architectural comparison; the untouched raw target retains both Frames.
The corrected comparison reused all saved targets and C results. Existing passed
scopes were not executed. Native boot admission and native loader handoff remain false.
