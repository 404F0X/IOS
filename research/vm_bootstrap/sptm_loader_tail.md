# Source loader allocation tail

`sptm_loader_tail.py` implements the pinned m1n1 allocation tail as a data
algorithm with recipient-owned byte and publication callbacks. Source pin:
`1c6e5d8914628250709350418546f6bdc426f8cd`, GPL-2.0-or-later.
The reference source is `proxyclient/m1n1/hv/__init__.py:2117..2161` and
its actual `_reserve_sprr_pool:1778..1796` callee.

## Continuation and API

```
run_tail(c, read, write, *, publish=None, service=None) -> result
```

`c.prefix` is the unchanged `Q/sptm-loader-plan/large-prefix.json` source21
plan, with its committed rows/map and used0x7058000. The continuation starts
at guestBase+used =0x3009058000. `runtime_properties` maps exact raw names to
16-byte little-endian PA/length hex or explicit None; inventory completeness
is a separate required Boolean. `raw_blob_blocks` belong to the checker byte
provider; an integrating caller supplies its own `read(PA,n)` and
`write(PA,bytes)` instead. No original completed output enters that recipient.

The caller explicitly provides mode0/1/2, optional raw file inputs and pool
size when emulation uses it. Missing mode/inventory remain missing inputs;
an incomplete inventory never silently turns unknown properties into absent.
`publish(name,(PA,length))` is called after the real cursor commit and before
the component object's map commit; callback errors preserve that ordering.
Write callbacks preserve any retired partial bytes when they raise.

The independent algorithm scans the true source `BOOT_BLOBS` order, honors
explicit-file precedence and emulation's SPTMDebug exclusion, copies the
three unconditional runtime rows plus selected extra rows, reserves BootArgs,
then handles the conditional pool. File-option order is ExclaveOSTrustCache
before ExclaveOSIntegrityCatalog. Stored lengths remain unrounded; cursors
advance by16KiB-rounded lengths. BootArgs reserves0x4000 without filling it.

Pool size rounds to2MiB, with an additional0x4000 leading page. The leading
page is zeroed and the SPTMDebug property is committed before `unmap`.
Service requests are `unmap`, `add_tracer`, `hv_sprr_set_pool`, in actual source
order. Without a caller implementation the first request is strict. No test
acknowledges these hardware-facing operations.

`result` retains every per-row cursor commit, copied/map-written rows, current
cursor/image_size, source-line pending error and complete observable event
order. Success means `ALLOCATION_STAGE_COMPLETE`, exposing an
`allocation_end_candidate`; `top_of_kernel_data` stays None and
`final_bootargs_published` stays false. Late fields2163..2205, conditional
LPOL2214..2240, oslog2242 and the real2252 BootArgs publication remain next.

## Original source baseline

The checker executes unchanged AST nodes from the fixed source, including
the original MemoryMapEntry class, BOOT_BLOBS constant and pool method.
It first executes the optional-file/inventory setup2117..2139. The original
for-loop node2143..2158 then consumes its remaining iterator suffix, with
the already committed21 prefix entries omitted and image_size supplied from
that explicit continuation ABI. The old zero initializer and old21 copies
are not executed. This is an analysis continuation, not a claimed native
suspended Python frame.

The earlier source-prefix checker had not run the optional inventory scan.
Consequently a complete source continuation can expose an earlier unknown
mode at2126, or unknown SEPPatches inventory at2131, before the mandatory
RTBuddySeg lookup2153. The prefix's saved RTBuddySeg frontier remains intact.

Storage/property/service adapters provide the same explicit callback ABI to
both runners. The original AST computes its own row order and image_size;
the new implementation computes these independently. This does not execute
the guest memcpy8 machine code or enforce hardware mappings.

All seven original source results were saved before the independent runner.
The first capture supplied the equal pure alignment expression through the
adapter. `source-alignment-read-proof.json` binds every recorded increment
and pool size to the actual original `utils.py:25..26 align_up` function,
without reexecuting any tail scope. The current original adapter directly
uses that original helper. Python-v1 is retained; Python-v2 records the
explicit alignment binding and reuses all seven saved source results.

## Results

`Q/sptm-loader-tail` is a junction to
`G:/Hackergame/research/apple-research-results-20261212/sptm-loader-tail`.
`experiment.json` and `inputs.json` precede the original source results.
Each case has `source-original.json`; `Python-v2/checks.json` and top-level
`checks.json` report **PASS_SPTM_LOADER_TAIL**, seven new source scopes.
All chronological effects, published maps/rows, partial state and262144B
of explicit destination RAM per case agree (1,835,008B total).

| Input | Actual result |
|---|---|
| unchanged source21, mode unknown |2126 missing sptm_mode, cursor0x3009058000|
| explicit mode2, runtime inventory unknown |2131 missing SEPPatches inventory|
| explicit complete empty software inventory |2153 RTBuddySeg AttributeError|
| raw small software inventory, mode2 |9 new rows, allocation-end candidate0x3009080000|
| explicit SEPFW byte-provider failure |2155, RTBuddySeg committed;7 SEP bytes retained, cursor0x300905C000|
| explicit SEPFW map-publication rejection |2158, SEP copy and cursor0x3009064000 committed; only RTBuddySeg map row published|
| emulation, raw pool size0x210001 |aligned size0x400000; zero/header property retired;1793 unmap pending; pool cursor not advanced|

The normal software inventory exercises unaligned0x4001-byte SEPFW,
zero-length uStuff exclusion, sentinel ExclaveOSTrustCache exclusion from the
dynamic scan, and an explicit-file TrustCache taking precedence. The pool
case excludes the native SPTMDebug copy and publishes its new0x404000 range.

No prior guest instructions or C checks were rerun. Native runtime blobs,
resolved live ADT/LPOL, native mode/heap/RAM and completed pool services remain
missing. The positive small byte providers are explicit software inputs.

```
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_loader_tail_check.py --reference-name Python-v2
```
