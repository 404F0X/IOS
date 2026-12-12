# SPTM BootArgs and ExclaveOS runtime range descriptors

`sptm_boot_runtime_blobs.c` implements the actual internal main-caller slice
`S+74A6C..S+74D38`, S=`0xFFFFFFF027000000`. It consumes one required BootArgs
range and two optional ExclaveOS ranges, directly linking the existing
`vm_sptm_debug_header_reference` required/property/strcmp implementations.
It stops before the next `/arm-io` discovery block. No successful callee
service replaces traversal or descriptor publication.

| Property | Actual query call | Published kind / flags |
|---|---|---|
|BootArgs|74A7C ->72858|11 /0|
|ExclaveOSIntegrityCatalog|74C0C ->726A0|51 /6|
|ExclaveOSTrustCache|74CB8 ->726A0|51 /6|

These properties contain exactly16 bytes of raw little-endian `(PA,length)`.
This scope reads that metadata, not bytes at the returned physical addresses.
It constructs neither a complete BootArgs object nor runtime blob contents.
BootArgs missing/incorrect property length uses the real required-wrapper
diagnostic. After reading the pair, phase bit7 is tested before page counting.
`pages=(uint32_t)((length+0x3fff mod2^64)>>14)`. BootArgs zero pages panic;
optional zero pages skip. Optional properties absent, with unsuccessful
lookup status or NULL payload pointer skip. Original40-row capacity checks,
count increments and actual inline field-write order are retained. Padding
and assignedVA bytes remain caller-owned raw storage. A late write fault
retains count/name/kind and all other preceding writes.

## Unchanged source-prefix continuation

The new default experiment starts with the raw image input underlying
`Q/sptm-boot-descriptors-composed/input.json.gz`, adding only immutable query
literal bytes from the same firmware. The saved original composed target is
reused after proving identical entry CPU/software profile, every executed
word and every ordered read against the new recipient. Its26737 words are
not executed again. Only the original continues its own actual74A6C Frame
and independently produced inventory19.

The new original suffix executes1410 words and stops at the real missing
BootArgs dependency: required wrapper's call72904 ->94A44, return72908,
with24 escaped diagnostic stack bytes retained. The source loader remains
stopped before RTBuddySeg, so its BootArgs row and final DT remain unpublished.
This case preserves all19 original image descriptors.

C independently reserializes the initial21-field analysis ADT from the saved
source plan and executes image -> six optional consumers -> new runtime
consumers on **one Bus object and mutable memory store**. It receives no
original Frame/RAM, property pointer, completed row or cross-stage count.
The runtime seam uses unchanged declared X20/X28/FP/SP and the actual74304
ADRP's X22=S+58000, equal to the declared X20. Volatile query arguments are
overwritten before their use; unknown incidental caller values are not
promoted to known outputs.

## Explicit software function-ABI cases

Nine additional cases start directly at74A6C with raw software count/phase,
A5 output rows and full21-field source-prefix analysis ADT plus explicitly
named supplementary property bytes. They exercise the new module alone;
the old image/optional original scopes are not repeated for those inputs.
All PAs/lengths in the supplementary properties are explicit software inputs.
No backing is supplied at those PAs. The supplied `BootArgs` range metadata
does not supply the object's fields or a final boot DT.

| Fresh case | Original words | Public8B beats | Outcome |
|---|---:|---:|---|
|Source-prefix continuation|1410|4328 including reused prefix|72904 ->94A44; count19 retained|
|Three software properties present|4484|682|three descriptors, count3,74D38|
|BootArgs only|4142|592|one descriptor, two optional skips,74D38|
|Zero-page BootArgs|1513|235|74AA8 ->94A84|
|BootArgs property size8|1504|235|72920 ->94A84|
|BootArgs phase bit7|1513|237|75154 ->94A44|
|BootArgs count40|1520|237|7516C ->94A84|
|Missing BootArgs descriptor PA slot|1523|239|write74BD4/8B; count1/name/kind retained|
|First optional property size8|2914|438|75194 ->94A84; BootArgs descriptor retained|
|Optional lengths0 andFFFFFFFFFFFFFFFF|4450|668|both zero-page skips; BootArgs descriptor retained|

`Q/sptm-boot-runtime-blobs/checks.json` and `C/checks.json` report
**PASS_SPTM_BOOT_RUNTIME_BLOBS**:10 cases, **24973 newly executed original
words**,26737 reused words and7891 total compared public8-byte beats. Every
applicable RAM byte matches (4389B for the composed missing case; up to4521B
for fresh successful software cases). Caller query scratch is public;
only private callee stack is excluded, with all escaping diagnostic argument
areas restored to the comparison. Strict failures, pending call/return PCs,
defined arguments and architecture events match; successful services0.
The all-present software rows have `(kind,pages,flags)` values
`(11,1,0),(51,2,6),(51,2,6)`.

## API and evidence

The C signature is declared in `sptm_boot_runtime_blobs.h`, following the
common Bus/entry/registers/SP/return/profile/invoke/result ABI. Profile7 is
inactive PAuth with opaque returns in the explicit serialized software domain.
Live caller inputs are X20/X22 global pages, X28 phase address, X29 original
main FP and existing SP. Result contains pending, value/stop/strict fields,
actual access counters and completed/attempted query/publication observations.
Status0/stop74D38 is an internal boundary and `returned` stays0.

Python exports are `bind(k)`, `declare_inputs(k,c)`, `abi(c,frame=None)`,
`fixture(plan,k,properties=...,count=...,phase=...)`, `build(out)` and
`reference(lib,c)`. The default `run_prefix_C=True` input enables the full
independent C chain. Standalone fixtures set it false. `declare_inputs` adds
only original immutable literal bytes, checks every immutable overlap and
preserves existing storage; the recipient supplies node/wrapper/count/phase.

Artifacts under `Q/sptm-boot-runtime-blobs/` include experiment/source/plan,
all raw inputs, `prefix-read-proof.json`, `source-prefix-proven-target.json.gz`,
the new actual `source-prefix-runtime-{input,target}.json.gz`, composed target,
nine standalone input/target pairs and C snapshots/results/differences. All
original targets were saved before C compilation/execution. GCC
`-std=c11 -O2 -Wall -Wextra -Werror` passed with an empty build log.

```powershell
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_boot_runtime_blobs_check.py
```

Changed fixtures require a new output directory; changed C/header snapshots
require a new `--reference-name`. Existing original targets are retained.
The next actual block74D38 discovers `/arm-io`, queries `compatible` and
compares against `arm-io,t8140` before74DB0 CTRR gathering. Native runtime
BootArgs/blob/DT publication and the earlier73914 validation remain upstream.
