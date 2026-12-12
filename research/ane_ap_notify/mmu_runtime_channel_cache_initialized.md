# Ordered cache, alignment, pools and channel consumer

`runtime_channel_cache_initialized_reference` executes the actual cache
producer `94AC0..94C24`, then calls the existing published-initialized API:
alignment -> Resource/Semaphore/Signal pools -> callback publication -> host
and object construction. Every stage operates on one initial Bus. The wrapper
routes real `959AC/A53B8/93060/95974` pending calls into the cache component
and propagates its exact strict boundary. Existing initialized, objects and
connected implementations are unchanged.

The explicit software cache profile is CLIDR=`09000004`, selected CCSIDR
bank0=`2`, CTR=`80040004`, loader override0. Real target writes produce:

| Field | Actual computed value |
| --- | ---: |
| `D9D70` LoC / `D9D74` LoUU | 1 / 1 |
| `D9D68` capacity/maintenance threshold | 64 |
| `D9D78` D-line / `D9D80` I-line | 64 / 64 |
| `D9D7C` maximum cache line | 64 |
| `508710`, actual `2B874` alignment publication | **64** |

The preceding channel profile published8 from cold DATA. This profile retains
the old initial4B source8 until the real cache writer overwrites it, then
executes the alignment writer on its new input. Cache descriptor storage,
literal constants and loader input are declared in `input.json.gz`; the API
itself admits no bytes. No payload storage is added. The existing independent
64B first-record software ABI storage is inherited unchanged.

## Input-independence proof and new original words

`Q/ane-channel-cache-initialized/experiment.json` precedes execution.
`prefix-input-independence.json` validates **every successful recorded read,
including private stack reads**, on the new ordered Bus before applying only
the corresponding original writes. Finite Device observations and writes are
also validated against the same original plan; architecture receipts are
recomputed against the same DAIF and selected cache banks. A completed target
RAM snapshot is never installed as a stage input.

The proof permits reuse of the retained197-word cache producer,44,574-word
all-pools producer,30-word callback publication and4,869-word host/object
prefix. These unchanged original instructions execute zero times in this
batch. The first changed consumer input is the **unretired `11BE8` read of
`508710`**, so execution resumes from that literal before-Frame on the new
computed Bus.

Only **437 new target words** execute:12 words of actual alignment publication
and425 words of the affected `11BE8` suffix. Original targets are saved before
C execution. The full ordered retained trace contains **50,107 words**.
The first combined C execution passes:

- 7,644 ordered nonstack read/write beats;
- all21,536 declared nonstack RAM bytes;
- all21 architecture actions, selected cache banks, Device state and DAIF;
- exact strict PC/status/operand and producer/callback/consumer completion.

`checks.json` reports `PASS_ORDERED_CACHE_ALIGNMENT_POOLS_HOST`. `C.json.gz`
retains the first C result. C starts at the complete **initial** software Bus
and actually executes the cache producer, alignment, all three pool producers,
callbacks and host/object consumer. Its input contains no computed pool,
alignment or cache output from a target. Comparison is function-ABI/nonstack
effects; complete original Frames are retained separately for every declared
CPU handoff.

The authoritative ordered target is `target-ordered-frame.json.gz`. It records
the initial cache Frame and all five distinct incoming ABI Frames. Initial
`target.json.gz` had the suffix Frame under its aggregate `initial_frame` key;
it is retained, and only that aggregate metadata was corrected in the new
file. The correction used cached raw/C results, with zero instruction or C
reexecution. The initial proof harness was also adjusted to validate the
existing finite Device accesses instead of assuming the host prefix had none;
the already saved12-word alignment target was reused.

## Current real boundary

The consumer reaches the actual first record and calls `61D0 -> 95974` with
length64. The real computed threshold is64, so the original branch selects
**`959A8 -> A53B8 -> 93060` whole-cache clean**, rather than the line loop.
The wrapper invokes the implemented cache algorithm once and stops at
**`93068 DMB SY`, status3, operand0**, because this software profile declares
no DMB request receiver. No successful maintenance or physical cache effect
is manufactured. The original after-Frame and earlier committed record/object
writes are retained in `actual-affected-suffix.json.gz`.

The old no-backing `3C0EC` failure remains at
`Q/ane-channel-initialized/published/composition-target.json.gz`. Main native
`88F4` and its unknown AP input remain independent. CLIDR/CCSIDR/CTR here are
explicit software parameters; native register observations remain unknown.

Link the new wrapper/cache-state units with the existing initialized chain;
the exact unit list is in `mmu_runtime_channel_cache_initialized_check.py`.
Saved-result comparison uses that checker with `--cached-reference`.
