# SPTM /arm-io compatible consumer

`sptm_boot_arm_io.c` reconstructs the actual internal main-caller block
`S+74D38..S+74DB0`, S=`0xFFFFFFF027000000`. It clears the caller output
slots, reads the DT wrapper at `X20+9A0`, calls the real SPTM directory
lookup `72440` for `/arm-io`, and calls property `726A0` for `compatible`.
These helpers link directly to `sptm_io_ranges.c` and
`sptm_debug_header.c`; no successful service substitutes for their work.

The returned payload and length feed the actual bounded `strncmp`
veneer `6DCA4 ->6BF10`. Its structured implementation retains the original
scalar alignment, bounded vector, mismatch/terminator and lane-vector
reads, with the original PCs. `74DAC` writes byte `S+58810`: one when the
payload compares equal to the original `arm-io,t8140` literal, zero
otherwise. This block stops at `74DB0`, before CTRR gathering. Lookup or
property failure reaches the real diagnostic call `75138 ->94A44`,
return `7513C`, format `S+6A47`. The call remains pending.

## Callable interface

`vm_sptm_boot_arm_io_reference(bus, entry, x, sp, return_pc, profile,
invoke, opaque, result)` uses the common PC-aware mapper Bus and profile7
(serialized CPU3 software execution, inactive PAuth, opaque return).
Entry is `S+74D38`; the actual live caller inputs are X20, X29 and SP.
X20 supplies the DT-wrapper global page, X29 is the main frame pointer.
The caller slots `[X29-58,8]`, `[SP+5C,4]`, `[SP+60,8]` and output58810
must have raw storage. Callee stack below SP is private; caller scratch
is public and compared. The internal block does not return through LR.

Result reports exact status/stop/missing/width, pending call, access counts,
lookup/property call counts, observed node/payload/length, return value
and compatibility flag. A fault preserves preceding writes. Result is
not a complete architecture Frame; the checker compares the defined
return value at the normal boundary and all architecture events.

The checker exports `bind(k)`, `Result`, `declare_inputs(k,c)`, `abi(c)`,
`fixture(k,tree=...,proof=...)`, `reference(lib,c)` and `build(out)`.
`declare_inputs` adds only original immutable literals/configuration and
raw flag storage, checking every immutable overlap and preserving existing
recipient storage. A recipient with `optional_geometry` obtains matching
main-caller geometry automatically. A standalone `fixture` contains a whole
DT region, explicit wrapper/global pointer and raw scratch/output storage.
These are software function inputs, not final-DT/native admission.

## Saved experiments

Artifacts: `Q/sptm-boot-arm-io/experiment.json`, `source.json`,
`inputs.json.gz`, individual original inputs/targets and `C/checks.json`.
Original targets were saved before compiling/running C. Source receipts
bind the real firmware words and immutable byte ranges.

| Case | New original words | Actual boundary | Flag |
|---|---:|---|---:|
|runtime same Bus, missing /arm-io|128|75138 ->94A44 pending|A5 retained|
|full T8132 template projection|14030|74DB0|0|
|explicit t8140 compatible|1443|74DB0|1|
|compatible property absent|2060|75138 ->94A44 pending|A5 retained|
|flag storage absent|1442|74DAC strict write, width1|absent|

The first case reuses the saved `software-three-present` runtime target
after identical entry CPU/profile, every executed word and all768 ordered
accesses pass read replay (`runtime-read-proof.json`). Its4484 original
words are not executed again. The original alone resumes its own actual
74D38 Frame and RAM (`runtime-arm-io-suffix-input.json.gz`). C begins with
the saved raw software runtime input, independently produces its three
descriptors, and then executes this block on that same Bus object.

The full template comes from
`P/firmware/DeviceTree.j717ap.im4p.payload`, projected only by clearing
property-length bit31 through the existing `project_template` helper.
The two small trees retain the actual original arm-io node properties,
prune its children/unrelated nodes and explicitly replace or remove only
`compatible`. They do not model a native final DT or an empty arm-io node.

Five cases PASS: **19103 new original words, 4484 reused words and2948
ordered public access beats**. All applicable RAM, strict/pending
boundaries and architecture events match; normal boundary X0 also matches.
Applicable RAM totals are4754/300121/2877/2825/2876 bytes respectively.
All successful callee-service counts are zero. Original and C snapshots,
including failures/partial writes, remain in the artifact directory.

Run from R with WSL Python:

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_boot_arm_io_check.py
```

The source-loader continuation still lacks its required BootArgs property
at `72904 ->94A44` in `Q/sptm-boot-runtime-blobs`; that passed scope was
not executed again. Native BootArgs/final DT publication and the next
CTRR block remain the upstream/downstream dependencies.
