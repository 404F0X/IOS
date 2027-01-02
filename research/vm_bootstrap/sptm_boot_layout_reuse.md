# Reusing the real pre-MMU SPTM layout data algorithm

The new normal case executes original SPTM `88770 -> 88F14` on fresh explicit
software inputs and independently calls the existing
`sptm_boot_layout_prefix` in `sptm_startup_memory/boot_layout.c`, linked with
the existing `allocator.c`. No new layout C algorithm is introduced.
`Q/sptm-boot-layout-reuse/C/checks.json` reports
`PASS_SPTM_BOOT_LAYOUT_DATA_REUSE`: **40,505 newly executed original words**,
**307,166 applicable RAM bytes equal**, no missing backing or callee service.

This is the existing C API's **data algorithm semantic boundary**. C does not
export the original complete CPU state or per-PC ordered-access interface.
The original target retains its full Frame/trace/accesses for later use;
those fields are not claimed as independently reproduced by this C API.

## Fresh input and reuse API

`sptm_boot_layout_reuse_check.py` exports:

* `bind(k=None) -> (words,decoded,source)`;
* `fixture(k=None) -> complete raw input dictionary`;
* `abi(c)` for the exact independent original entry;
* `Services`, `Result`, `reference(lib,c)` for the existing data C interface;
* `products(c)` for semantic inspection of each independently produced Bus.

The input dictionary uses the established `blocks=[{address,data:hex}]`,
`registers`, `sp`, `initial_q`, `initial_nzcv`, `entry`, `stop_pc` format.
`k` accepts the existing AP KC object, firmware directory or firmware paths
through `sptm_debug_header_check.files`.

The single explicit software ABI is:

| Input | Value/source |
| --- | --- |
| virtual base / physical base | `S=fffffff027000000` / `3000000000` |
| first available / memory size | `PHYS+180000` / `400000` |
| private stack | `C0FFF00..C107F00`, SP=`C107F00` |
| entry phase | explicit bits0/1 set, flags=`3`; MMU bit8 clear |
| PHYS_SLIDE descriptor | kind11, PA=`PHYS`, 64 pages, flags0 |
| BootKC-rs descriptor | kind2, PA=`PHYS+100000`, 16 pages, flags0 |
| AVAILABLE descriptor | kind0, PA=`PHYS+180000`, 160 pages, flags0 |
| BootKC-rs workspace | `59250=S+104000`, `59218=S+140000` |

Each descriptor is the raw 40-byte input inventory that the upstream883D4
producer owns in a composed run. Assigned-VA fields start as A5; this function
produces them. Entry phase3 and workspace values are explicit independent ABI
preconditions. Their actual earlier writers belong to the separate upstream
scope. Descriptor labels are immutable bytes from the current firmware.
The isolated-group cursor is the original cold-zero declaration. Other output
carriers and page backing begin as A5, including pool globals, metadata/root
pointers, metadata backing, root/table pages and free-list nodes.

`input_sources` records byte ranges and their software/cold/file provenance.
Backing covers the declared software pool0 pages, first-available metadata
span, ten following pool2 pages, free-list/scratch arrays and private stack.
It supplies storage rather than any initialized root, metadata, pool cursor,
record table or allocated-page result. No old LAB RAM, Frame, PAC key or hook
is imported. Original execution uses the existing inactive-PAuth CPU3 oracle.

## Produced state

The actual original/C data paths both produce:

| Output | Value |
| --- | --- |
| root PA at5BB30 | `3000024000` |
| root VA/backing | `S+24000`, cleared by the allocator |
| root metadata | at`S+180090`, kind8, byte9=2, byteA=0 |
| dense metadata pointer594E0 | `S+180000` |
| record pointer594D0 | `S+20000` |
| secondary PA at5BB38 | `3000028000` |
| pool0 first/used | `8 / 3` |
| pool1 first/used | `65 / 0` |
| pool2 first/used | `96 / 11` |
| phase flags | `73`, with MMU bit8 still clear |

The root is the result of actual `88DA0 -> 87334(8,1,0)`, published by88DA8;
88DB0/88DC0 initialize its metadata. The record allocation and phase-bit6
release precede it. The metadata buffer is cleared and kinds are filled from
the declared descriptors before these allocations. Initial raw pool/global
bytes are replaced by the real writers inside88770.

The prefix stops exactly at88F14. It does not execute mapping or the later
8909C publication of MMU bit8. The resulting root page is zero backing ready
for the next real page-table construction stage.

## Evidence and downstream ownership

Artifacts under `Q/sptm-boot-layout-reuse/`:

* `experiment.json`: hypothesis, expected outcome and rejection criteria,
  written before original execution;
* `input.json.gz`: the fresh raw software ABI;
* `source.json`: current firmware instruction bytes checked against the
  existing bound word inventory;
* `target.json.gz`: original Frame, trace, accesses and original-produced RAM;
* `C/C-result.json.gz`: independent C-produced RAM from the raw input;
* `C/build.log`: clean `-std=c11 -O2 -Wall -Wextra -Werror` build;
* `C/checks.json`: all applicable RAM and root/pool/metadata products equal.

The target is saved before compiling/running C. Final RAM comparison excludes
only the declared private compiler stack. Both semantic product views are
computed separately and compared. Successful callee services and imported old
states are zero; no existing passed scope is reexecuted.

For a downstream original stage use the original's `target['blocks']` and,
where its CPU continuation applies, `target['frame']`. For the downstream C
stage use `C-result['blocks']`; do not transfer target output RAM or a completed
global into the C recipient. This data API requires its own explicit next
component CPU ABI rather than claiming an original Frame return.

```sh
/home/researcher/apple-research/.venv/bin/python -u -B \
  research/vm_bootstrap/sptm_boot_layout_reuse_check.py --targets-only
/home/researcher/apple-research/.venv/bin/python -u -B \
  research/vm_bootstrap/sptm_boot_layout_reuse_check.py
```

The commands reuse saved targets and C results when present. Actual native
BootArgs/descriptors/workspace production and the mapping continuation remain
upstream/downstream work outside this one-case prefix boundary.
