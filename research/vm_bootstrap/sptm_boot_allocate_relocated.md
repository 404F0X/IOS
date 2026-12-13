# Relocated SPTM boot allocator

`vm_sptm_boot_allocate_at_reference` and
`vm_sptm_boot_allocate_state_at_reference` reconstruct the real87334 allocator
at an explicit image base. The original linked-base API remains a wrapper;
profile7 retains its inactive-PAuth behavior. Profile8 executes actual
PACIBSP/RETAB actions against its own independently produced software CPU keys
and16KiB page tables.

The existing pool selection, capacity checks, cursor commitment, metadata.kind
store, repeated PA-to-VA translation and one-page zero algorithm remain
structured C. Every data/global/diagnostic/callee PC is relocated. No word
interpreter or allocator-success service is involved.

## API

The unchanged shared header declares both explicit-base entry points and
`sptm_boot_allocate_state { x[31], known_mask, sp, nzcv, sp_known,
nzcv_known }`. The state API appends `(Result*, State*)`; the data API appends
only `Result*`. The checker exports these ctypes names plus:

- `build(out) -> lib`, `bindlib(lib)`, `bind(c)`;
- `fixture(pool=0, missing_metadata=False)`, `declare_inputs(k,c,...)`, `abi(c)`;
- `rawcall(lib,h,frame=None,base=None,ret=None) -> (Result,State)`;
- `reference(lib,c,stages,out,continuation=None)` on its own live raw-to-MMU
  ancestor. Continuation receives `allocation_result/allocation_state` and
  the ordinary helper Bus/reader/domain/callbacks.

Building links only `sptm_boot_allocate.c`, with
`-std=c11 -O2 -Wall -Wextra -Werror -shared -fPIC`.

The successful state mask is`0x7ff80301`: X0/X8/X9/X19..30. X0 is the actual
returned PA, X8 physical base, X9 starting page index, X19..29 are restored
from the real saved stack, and X30 retains the actual signed caller LR.
SP and final NZCV6 are defined. Fault state exposes the accurately tracked
callee registers and SP; unknown NZCV/volatile registers are excluded.
State does not contain a complete SIMD result. The target records Q0 becoming
zero and all remaining SIMD registers retaining the declared input values.

## Actual signing and clearing path

87334 signs the incoming LR with the caller SP, then8733C..87350 save all
six register pairs in the actual private0x80-byte frame. The allocator's
875B4 BL sets LR875B8 and enters the checked6DCBC veneer, whose tail-B goes
to6B9E0. A second PACIBSP signs this child LR with the allocator's local SP.
The size is exactly0x4000, selecting the6BAC0/6BAC4 head,6BAE0/6BAE4 loop
and6BAF8/6BAFC tail vector stores, all represented by ordered8-byte beats.
6BB00 authenticates/returns to875B8; the allocator restores its saved signed
LR and87708 authenticates/returns to the declared88D20 caller boundary.
Action17 is signing; action18 executes RETAB. Both use actual original
Unicorn instructions. This path executes no DC ZVA.

## New actual-MMU evidence

Results are under `Q/sptm-boot-allocate-relocated`, an NTFS junction to
`G:/Hackergame/research/apple-research-results-20261212/sptm-boot-allocate-relocated`.
The inputs are explicit function ABIs after the existing source-derived
MMU/full438 ancestor. Raw pool cursors, phase3, metadata storage, page storage,
stack/GPR/SIMD values and linear translation globals are declared independently.
The C ancestor is recomputed from raw input; original target RAM, CPU state
and keys never enter that computation.

`inputs-v3.json.gz` is the selected input batch. Each case target was saved
before independent C. `C-v2/checks.json` and top-level`checks.json` report
**PASS_SPTM_BOOT_ALLOCATE_RELOCATED**:

| New selected case | Retired words | Ordered accesses | PAuth events | Result |
| --- | ---: | ---: | ---: | --- |
| pool0 kind2/pages1 |1395|2091|4|PA`0x300864c000`, return88D20 |
| pool2 kind2/pages1 |1379|2086|4|PA`0x3008654000`, return88D20 |
| pool0 missing metadata provider |64|23|1|87544 strict write, pool used=1 retained |

All accesses are checked without private-stack exclusions: the exact
sum is4200. Both successful cases compare102100 mutable physical bytes each;
the partial case compares102084. Complete overlays, ordered VA/PA accesses,
page-walk paths, original PAuth events/keys, strict errors, actual returns and
all claimed known GPR/SP/NZCV values match. Successful callee services=0.

The selected scopes execute2838 new original words. Two retained provider
controls execute1395 words each, giving5628 total newly executed original
words. Their original targets remain under
`pool0-counter-committed-missing-metadata/` and
`pool0-counter-committed-unbacked-metadata/`; neither target is overwritten.
These controls showed that LoaderBacking's default writable reservation
policy accepts a store into previously unknown metadata bytes. They are
retained original controls, outside the three independent-C PASS cases.

The final partial case therefore explicitly opts into
`metadata_write_requires_raw_backing`: its metadata output provider admits
writes only to caller-supplied raw storage. Provider admission is not an
extra architectural memory read. The normal fixtures supply raw CC storage;
the missing-provider fixture omits it. The original store is refused at
PC`base+87544` / VA`0xfffffe001865c002` / PA`0x300865c002`, width1, after the874DC pool-counter store.
This is a software provider boundary, separate from a native MMU fault.

The original oracle recorded this failure and64 retired words before
Unicorn surfaced the callback refusal as UC_ERR_WRITE_UNMAPPED. Its complete
failure artifact is preserved. `failure-recovery.json` reconstructs only
this original recipient from its parent, raw declarations and logged retired
writes; the failed STRB has no writeback, so its saved Frame is also the
before-Frame. The signing result comes from the saved original X30, and the
scope executes no key writes. Recovery executes zero guest words.

`C-v1` is retained. The only later C change moves tracked X21 updates to the
actual pool-start and87530 points so a fault after zeroing preserves the
proper live page index; `C-v2` recompares the same three saved targets.
The final strict diagnostic-format assertion was fixed offline, without
rerunning target or C. The two historical ancestors,24945+7289=32234 words,
are reused by full read proofs, with zero old guest instructions executed.

```text
python -u -B research/vm_bootstrap/sptm_boot_allocate_relocated_check.py --reference-name C-v2
python -u -B research/vm_bootstrap/sptm_boot_allocate_relocated_check.py --reference-name C-v2 --compare-only
```

This scope covers linear pool0/pool2 allocation and metadata-provider refusal.
Bit8 permission/unmap dependencies retain their real877A8/8789C pending calls;
active-PAuth coverage for those branches, pool1 and exhaustion is not added
in this batch. The function ABI is independent of the native loader inventory
and of a continuous main/layout caller; root owns the same-main integration.
