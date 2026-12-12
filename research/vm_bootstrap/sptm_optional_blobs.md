# SPTM optional runtime-blob descriptor producers

`sptm_optional_blobs.c` implements the real six inline property consumers in
the `S+73638` main caller, entry `S+74664`, internal boundary `S+74A6C`,
S=`0xfffffff027000000`. The original firmware words are bound byte for byte
against `sptm_startup_memory/boot_caller_words.py`. Property traversal and
strcmp directly call existing `vm_sptm_debug_header_reference` at `726A0`;
there is no successful query/callee service.

| Property | Original query BL | Missing-property next block |
| --- | --- | --- |
| RTBuddySeg | 74690 | 74710 |
| SEPFW | 7473C | 747BC |
| SEPPatches | 747E8 | 74868 |
| uStuff | 74894 | 74914 |
| preoslog | 74940 | 749C0 |
| SPTMDebug | 749EC | 74A6C |

The optional lookup's status must equal1 to consume its result. Missing
properties and NULL payload pointers skip the descriptor. An existing
property must have exactly16 payload bytes: little-endian `(PA, length)`.
The actual unsigned64-bit addition and low32-bit page-count test are retained:
`pages = (uint32_t)((length + 0x3fff) >> 14)`. Zero pages skip publication.
Phase bit7 is checked before this zero-page test. No blob content or physical
backing at the returned PA is read by this slice.

This differs from the pinned public loader's policy:
`proxyclient/m1n1/hv/__init__.py:2112..2158` unconditionally lists and copies
RTBuddySeg, SEPFW and preoslog from its host live ADT. The loader copies these
regions; it does not construct their original contents. Their absence from
the explicit source-prefix analysis ADT is known for that analysis object.
Native live-ADT presence and native bytes remain unknown.

SEPFW has an IPSW SEP candidate, but the live boot region's personalization,
wrapper and exact PA/length have not been bound to that file. RTBuddySeg has
no strictly corresponding IPSW region identified. preoslog is produced during
boot: public XNU `bsd/sys/preoslog.h:36..58` defines its header and ring fields,
and `osfmk/kern/debug.c:2138..2144` accepts an absent loader log. File names
alone do not supply the corresponding native runtime regions.

The structured loop retains each original instance's PCs. It reads phase at
the actual LDAPR PC, checks the `S+A5410` count against40, increments count,
then writes fields into `S+A5418 + old_count*40` in the real order: name+0/8B,
kind11+8/1B, PA+16/8B, pages+32/4B, flags2+36/1B. Padding and the future assigned
VA remain raw storage. A later missing field retains all earlier real writes.
There is no call to the separate883D4 publisher: these are actual inline stores.

The explicit input is the complete source-loader committed prefix from
`Q/sptm-loader-plan/large-prefix.json`. All21 `memory_map` pairs are serialized
with `secure_dt_check.encode_node`, preserving source order. This is a raw
analysis-function ADT ABI. Its node/wrapper globals, main-caller frame,
phase/count and supplementary property bytes are explicit software inputs.
The source loader stopped before RTBuddySeg commits; its DeviceTree row is
reserved storage, and final boot DT, BootArgs and late fields remain unpublished.
The supplemental present-property case supplies raw PA/length bytes without
any blob backing. No target output RAM, Frame, descriptor or property pointer
is used as a C input; the reference path independently reserializes the raw
prefix fixture before calling C.

The C API is `vm_sptm_optional_blobs_reference`, declared in
`sptm_optional_blobs.h`. Profile7 means inactive PAuth, opaque returns and the
serialized single-PE software memory ABI. Status0 with stop74A6C is an internal
boundary and `returned` stays0. `queries/appended/skipped` count completed
operations; `count` and `descriptor` report only values actually reached,
without adding observation reads. A fault after increment can therefore have
count1/appended0. Unknown callees retain the original call/target/return PC,
defined arguments and strict status.

The Python module exports:

```python
plan = load(plan_path)
c = fixture(plan, firmware, properties={"RTBuddySeg": raw_16_bytes},
            count=0, phase=5)
w, decoded, source = bind(firmware)
lib = build(output_directory)
got = reference(lib, c)
```

For a recipient Bus, `declare_inputs(firmware, c, stack=..., sp=...)` supplies
only original immutable literals and missing raw descriptor/stack storage;
existing bytes are retained, and immutable overlaps are checked. Node/wrapper,
phase and count remain upstream. `abi(c, frame=actual_main_frame)` preserves the
actual caller's registers/SP/Q/NZCV; the fresh default ABI has
X20=X22=S+58000, X28=S+A53F8, FP=SP+C0. The property scratch outputs are
FP-58 and SP+60. C links only `sptm_optional_blobs.c` and `sptm_debug_header.c`.

Evidence is `Q/sptm-optional-blobs/checks.json` and `C/checks.json`:
`PASS_SPTM_OPTIONAL_BLOB_DESCRIPTORS`, six cases, 22272 new original words,
3194 ordered public8-byte beats. Targets were saved before compiling/running C.
GCC `-std=c11 -O2 -Wall -Wextra -Werror` passed with an empty build log.

| Fresh scope | Original words | Public beats | Result |
| --- | ---: | ---: | --- |
| Source prefix, six missing | 7661 | 1056 | six skips to74A6C; phase/count storage absent |
| Six present, one zero length | 9155 | 1351 | five rows, count2→7, page counts1/2/2/5/1 |
| First property length8 | 1356 | 194 | 75194→94A84, return75198 |
| First property, phase bit7 | 1361 | 197 | 75154→94A44, return75158 |
| First property, count40 | 1368 | 197 | 7516C→94A84, return75170 |
| Missing first descriptor PA slot | 1371 | 199 | write fault74700, width8; count/name/kind already written |

Every applicable RAM byte, strict failure, defined pending argument and
architecture event matches. Only private property-callee stack memory below
the main SP is excluded. The caller frame, both query scratch outputs and
escaped diagnostic argument areas (24/16/8 bytes) are compared. Architecture
events are empty, successful callee services0, old passed scopes rerun0.
Inputs, complete original traces/Frames, C results, source-word bindings,
source snapshots and comparison records are retained in that directory.

Run from the repository in the existing WSL venv:

```sh
/home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_optional_blobs_check.py
```

Existing targets and C results are cached. A changed C/header uses a new
`--reference-name`; a changed raw fixture uses a new output directory. The
predecessor73638..74664 remains unjoined. The next actual main-caller query is
74A7C→72858 for required **BootArgs**, beyond this internal boundary.
