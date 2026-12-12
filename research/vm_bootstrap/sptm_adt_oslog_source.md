# Original m1n1 OS_LOG DeviceTree transformation

The actual fixed `HV._remove_oslog` method now runs on the original ADT object
before final serialization/publication. Its complete AST method body, including
the nested helper and traversal, is selected without rewriting from
`P/sources/m1n1-1c6e5d8914628250709350418546f6bdc426f8cd/proxyclient/m1n1/hv/__init__.py:1804-1821`.
Source pin is GPL-2.0-or-later; the original loader calls it at2242, before
BootArgs writer2252. Original ADT parsing/building and publication use the
existing `sptm_adt_source` adapter.

## Actual source behavior

The method processes `/arm-io` children in order, each followed immediately by
its direct nubs. It processes neither arm-io itself nor deeper descendants.
For each candidate it removes only the first exact `__OS_LOG` token from the
semicolon-separated names. The source updates `segment-names` first, then
looks up and slices `segment-ranges` at `idx*32 .. (idx+1)*32`.

There is no name/range-count validation. Byte slices clamp to available data:
a40-byte range with idx2 remains40 bytes; a10-byte range with idx0 becomes
empty. If the token is absent, even a missing range property is never read.
A missing range property raises actual AttributeError after names assignment;
an empty property parses as None and raises actual TypeError during slicing.
Earlier node changes and the current names update remain in the live object.

## API and C reuse

`source_transform(raw)` returns the live original `tree`, transformed or
partial serialized `raw`, exact pending error, original before/after state
observations and stdout. Its raw snapshot is diagnostic on pending, not a
boot publication. `source_publish(result,address=...,capacity=...)` publishes
only successful transformation through original HV.start2327-2330.

C `vm_sptm_adt_oslog_transform(raw,size,snapshot,context,&result)` computes the
same transformation from the original caller input. A nonzero status forbids
using a partial diagnostic snapshot as a successful loader result.
`vm_sptm_adt_oslog_source_reference` optionally receives the existing layout
and publication callback, and builds/publishes after successful transformation.
The checker exports `reference(raw,lib,layout=None,recipient_write=None)`.

C reuses `sptm_adt_source.c`'s existing private Node/Prop parser, lookup and
serializer through a local include bridge; its exported base entry is renamed
inside this translation unit. This changes no common file/API and also links
beside the existing C producer without symbol conflict. Only transformation
logic and partial-retirement state are new. Publication consumes C's own
serialized tree through the existing C producer, not original completed output.

The checked range mode is raw bytes. Scalar/None source slicing failures are
explicit;16-byte tuple-typed ranges stop unsupported before any fabricated
snapshot. Existing high-level typed-codec responsibility remains with original
Python ADT, as in the prior raw-tree component.

## New results

`Q/sptm-adt-oslog-source/checks.json`: **PASS_SPTM_ADT_OSLOG_SOURCE**, five
new scopes,8 attempted removals,5 complete retained-object snapshots and
3 successful boot publications. Complete snapshot and publication bytes match.
The actual full T8132 template contains no matched OS_LOG token; it still runs
the real method and preserves the whole299284-byte tree. Software cases cover
actual deletion, repeated tokens, traversal depth, short ranges and both
partial-failure orders described above.

All original methods/objects/serialized results were saved in
`source-original.json` before C execution. An initial diagnostic observer used
upstream `walk_tree`, which omits nub levels; the observer was corrected and
assertions used the already saved complete raw snapshot. The original method
was not rerun and the already passing real-template C case was reused.
`observer-correction.json` records that harness correction.

```text
wsl -d Codex-AppleResearch -u researcher --cd <R-under-/mnt/c> -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_adt_oslog_source_check.py
```

Results/builds use root's Q-to-G junction. No old scope was rerun. This is an
explicit source/raw-input component; native finalDT and missing runtime blobs
remain unknown. No LPOL work is included.
