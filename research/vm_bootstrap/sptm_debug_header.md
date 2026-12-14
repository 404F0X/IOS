# Actual SPTM debug-header producer and Args+60 publication

This component executes and independently models SPTM21G101's actual
`890A8..89384` loader-region block, its actual `72858` required-property
wrapper, `726A0` property parser, and `6DC94 -> 6BE10` string comparison.
It then executes the exact `75E6C..75E78` ADR/NOP/STR fragment that writes
`SPTMArgs+60`. SPTM addresses use `S=fffffff027000000`; the AP21G93 source
and function Frame remain a separate component domain.

## Integration ABI

`vm_sptm_debug_header_reference` uses the unchanged shared header and dispatches
on `entry`. Link only `sptm_debug_header.c`; there is no dependency on XNU DT
helpers, old monitor callback services or imported monitor runtime state.

* `REGIONS=S+890A8`, `BOUNDARY=S+89384` are the real inline block boundaries.
* `PUBLISH=S+75E6C`, `PUBLISH_END=S+75E78` are the shortest real Args+60 writer.
* `PROPERTY=S+726A0`, `REQUIRED=S+72858`, `STRCMP=S+6BE10` are complete function
  entries (the `6DC94` veneer is also accepted).
* Inline fragments report `returned=0`; complete helpers return normally.
  `Result.value` matches boundary/return X0. `header` is `S+65000`, and `args`
  is the caller's Args pointer for PUBLISH. `images_published` counts fully
  written mandatory image entries, preserving partial progress at a fault.
* C profile7 is Unicorn MAX CPU3, inactive PAuth, opaque returns, and a
  serialized same-backing software Bus. Original LDAPR instructions actually
  execute in Unicorn; no host replacement or fabricated acquire result occurs.

The Python checker exports:

* `bind(k_or_files)` -> words/decoded/source receipt. A KC object selects the
  sibling firmware directory; a directory or explicit sptm/txm path dictionary
  also works. Every original word is bound to its actual file offset, and
  existing `sptm_startup_memory/dt_words.py` definitions are checked where used.
* `declare_inputs(k_or_files,c,node=None,node_address=0x1950000,
  stack=0x9f00000,args=0x9a01000,rows=None)` appends source constants and missing
  raw ABI storage. Immutable source overlap is checked; raw caller-owned Args
  bytes are preserved. It returns geometry and stores
  `c['sptm_debug_geometry']`. Default stack is9F00000..9F04000, SP9F03E00.
* `abi(c,REGIONS/PUBLISH)` returns complete GPR/SP/NZCV/Q and exact stop PC.
  For direct helper tests the optional `arguments` sequence fills X0 onward.
* `fixture` and `inputs` construct new raw software ADT/translation inputs.
  No query result or resolved debug-header image pointer is installed.
* ctypes `Result` matches `sptm_debug_header.h`.

REGIONS starts with X0 pointing to the actual SPTM-ro literal, X21 to the
explicit flags carrier, and X27 to S+A5000. The caller provides a raw
memory-map node, a raw region wrapper and the corresponding node/wrapper
function-environment pointers at S+586F8/S+589A0. This is the explicitly
selected node ABI: DT root discovery and native DT publication remain
predecessor dependencies. The raw node is serialized by the ADT encoder;
its address is a caller input, not a completed property lookup.

The three public24-byte translation rows contain explicit software PA,
VA, and page count inputs. Real target instructions search them and compute
PA-base+VA. Default raw ranges are PAs700000000/700100000/700200000, mapped
by the software row inputs to the original SPTM/KC/TXM header VAs. Flags100
select the actual row-search branch. Missing coverage stops at real8D558;
there is no successful physical fallback. Native memory/translation admission
is false.

PUBLISH uses X9=9A01000, directly matching the AP handoff's raw software Args
source. Its actual STR75E74 writes only8 bytes at9A01060. The remaining188B
object belongs to the caller; these fragments do not construct its other
fields. AP can subsequently execute its real COPY188B on this same shared
software Bus with an independent AP Frame. No bank/MMU/PAC state is imported.

## Actual bytes and writers

The debug header at S+65000 is original SPTM file61000: bytes `DEBG`, u32(2),
then initially zero output fields through+2F. The component preserves that
original initializer and performs the real image byte stores:

* Required SPTM-ro / BootKC-ro / TXM-ro16B properties are queried by72858,
  which really calls726A0 and the SPTM string routine. Required checks and
  size validation remain target code.
* Translated image pointers are written at debug+10/+18/+20. First-byte PCs
  are8911C/891C4/89268, with original byte order0,5,3,2,1,4,7,6.
* 892A8..892B8 write the image-count field3 at+8.
* The actual optional SPTMDebug lookup writes its translated pointer or0 at
  +28 through89380. No optional pointer is manufactured on the host.
* Original75E6C ADRs S+65000;75E74 stores it at caller Args+60.

Only original file bytes supply the downstream image headers: SPTM file
[0,738) at FFFFFFF027004000, TXM file[0,790) at FFFFFFF017004000. Both assets
are21G101, as recorded in `firmware/restore-21G101.json`. Their unslid highest
segment ends are FFFFFFF0270C4000 and FFFFFFF017064000. These headers are
input templates; target consumers compute image offsets from them.

## New execution and evidence

Artifacts are `../../sptm-debug-header-producer/` relative to the repository.
`experiment.json` precedes execution; `source.json` binds exact original
SPTM words. Each stage INPUT and original target is saved before C execution.
The default reusable original files are:

```
inputs.json.gz[0]
three-images-optional-absent-regions-input.json.gz
three-images-optional-absent-regions-target.json.gz
three-images-optional-absent-publish-input.json.gz
three-images-optional-absent-publish-target.json.gz
```

`checks.json` and `C/checks.json` pass four new cases:

* Three images, optional absent:1191+3 original words,197 public ordered
  accesses,4652 applicable RAM bytes. All images/count/Args+60 are produced.
* Optional debug present:1318 new original words; the three-instruction
  publication is reused by complete ABI/ordered-read proof. Its raw PA is
  translated through the real first row.
* Missing required SPTM-ro:216 words, exact unknown diagnostic call at94A44;
  escaped diagnostic stack arguments are included in comparisons.
* Missing TXM translation row:858 words, exact8D558 dependency, with the first
  two image entries already written and retained.

Total new original execution is3586 words. Independent readable C matches
public ordered read/write beats, applicable RAM, strict stop, pending call
arguments, boundary X0 and architecture events. Private scratch stack is
excluded except escaped diagnostic arguments. Successful callee services=0;
old passed scopes are not rerun. `write-footprint.json` records the observed
public write ranges for the reusable positive stages.

Run under the established WSL environment from the repository:

```
/home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_debug_header_check.py
```

Full native SPTMArgs construction, root-node publication, active PAC signing,
monitor transitions and native BootArgs remain separate dependencies. Existing
algorithm references are `sptm_startup_memory/loader_regions.c` and
`sptm_boot_args/continuation.c`; this component replaces their old external
query service with actual SPTM query execution on the new caller Bus.

## Current physical-main data and publication fragment

The current physical-main branch has already produced a different live table,
at VA FFFFFE00186E9000 / PA30086E9000, with image count 3. Its SPTM, BootKC and
TXM pointers are FFFFFE0018688000, FFFFFE0038688000 and FFFFFE0028688000.
The optional debug entry is zero. Their 29 real writes come from the same
890A8..89384 block in `sptm-entry-slot-tables/regions/phase/target.json.gz`
and the independent C phase result. The header initializer remains the
original file61000 DEBG/version2 bytes.

`sptm_debug_publication.c` and its checker execute the three actual
75E6C..75E78 instructions on each actor's own current physical RAM and
page tables. This explicit constructor-fragment ABI supplies X9 from the
static Args address encoded by the real preceding ADR75E40. The actual
STR75E74 publishes the debug pointer to Args+60 at VA FFFFFE0018729078 /
PA3008729078. Three original instructions, one ordered 8B store and
2130722 mutable RAM bytes match the independent C state.

These results are at
`sptm-entry-slot-cpu/j717ap-cpus/reservation/permissions/serial-cpu/cpu-init/stacks/all-stacks/debug-publish`.
The fragment forks the saved main at 74F90; `actual_main=false` records its
scope. The continuous main proceeds independently through SPRR to 74F94.
The guarded constructor entry and complete Args production still need their
continuous predecessors. The AP consumer must receive a readable projection
of this current table and its image headers before dereferencing the link.
