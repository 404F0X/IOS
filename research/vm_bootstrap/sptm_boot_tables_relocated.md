# Relocated SPTM boot table reserve and leaf commit

The explicit-base/profile8 APIs in `sptm_boot_tables.c` now reconstruct
87DE4 reserve and8810C commit on the actual-MMU/full438 software ancestor.
The existing linked/profile7 API remains a wrapper. The algorithms retain
actual allocator calls, private saved registers and signed LR slots, dense
metadata/refcount updates, PTE publication and strict hardware boundaries.

## Interfaces and actual frames

The shared header is unchanged. Both data/state APIs take
`(bus,image_base,entry,x31,sp,return_pc,profile,invoke,opaque,Result*)`,
with `State*` appended for the state API. `State` has
`x[31],known_mask,sp,nzcv,sp_known,nzcv_known`.

The checker exports `Result`, `State`, `fixture`, `declare_inputs`, `abi`,
`bind`, `bindlib`, `build(out)`,
`rawcall(lib,h,frame=None,base=None,ret=None)`, and
`reference(lib,c,stages,out,with_commit=False,continuation=None)`.
The continuation receives the same live Bus/reader/domain plus
`tables_result/tables_state`. `products(c,data)` reads a saved recipient's
final bytes for reporting. Building links only these three existing units:

- `sptm_boot_tables.c`;
- `sptm_boot_allocate.c`;
- `sptm_page_permissions.c`.

Reserve signs its raw caller LR at87DE4, saves six actual register pairs in
its0xA0-byte frame, and restores them at88060..88074 before8807C RETAB.
87F30 invokes `vm_sptm_boot_allocate_state_at_reference` with the actual
current caller GPRs, kind9/pages1 and selected pool; its actual result state
supplies the saved-register/return seam. The87F78 and87F7C calls execute the
real87A74 and8C08C private frames, signed LR stores/loads and RETAB actions.
The parent PTE is published before the actual parent/child halfword atomic
increments. LDADDH is compared as a read then write at the same VA/PA.

Commit signs at8810C, saves its0x80-byte frame, and calls the existing
`vm_sptm_page_permissions_state_at_reference` at87100. Its selector16 uses
the actual metadata.kind and immutable kind-attribute byte. After the leaf
store and parent refcount update,88208 DMB ISH invokes action11. The default
policy is unknown, so this instruction is not retired and8820C ISB is not
reached. An explicitly admitted hardware policy could continue through the
real88210..88224 restore and8822C RETAB; this batch supplies none.

Success reserve state defines X0/X19..30 with mask`0x7ff80001`, caller SP and
NZCV6. X30 retains the actual signed caller LR. The strict scopes compare
their precisely tracked callee registers, X0/SP and known NZCV at the failed
operation. Volatile GPRs outside the mask and complete SIMD state are not
exported. PAuth uses actions17/18 and actual Unicorn instructions on the
independently produced standard CPU keys/page tables.

## New executable evidence

Q=`sptm-boot-tables-relocated` is a junction to
`G:/Hackergame/research/apple-research-results-20261212/sptm-boot-tables-relocated`.
`experiment.json` and raw`inputs.json.gz` precede execution. Each original
`target.json.gz` is saved before independent C. `C-v1` freezes all three C
units and headers and the `-std=c11 -O2 -Wall -Wextra -Werror` build receipt.

`checks.json` and `C-v1/checks.json` report
**PASS_SPTM_BOOT_TABLES_RELOCATED**:

| New scope | Retired words | All ordered accesses | PAuth events | Result |
| --- | ---: | ---: | ---: | --- |
| reserve two table pages |3049|4287|18|returns88F94 |
| commit one metadata-selected leaf |193|83|7|strict3 at88208 DMB |
| missing root PTE bytes |48|22|1|strict read at87EF4 |

Total3290 new original words,4392 ordered accesses and26 PAuth events.
There are134964 mutable physical bytes in each positive-stage recipient and
118580 in the missing-root recipient. All private stacks, whole physical
RAM overlays, VA/PA/page-walk paths, actual PAuth events/keys, known GPR/SP/
NZCV, strict diagnostics and real return values match. Successful callee
services and hardware-completion services are zero. The32234 old ancestor
words are reused by complete CPU/word/ordered-read proofs; old guest words
are not reexecuted. C independently recomputes those raw producers.

The raw function ABI declares an empty16KiB root, two rawA5 table pages,
raw dense metadata and initial pool counters/phase3. The real MMU ancestor
is independently produced before these function inputs are declared; none
is a borrowed root/PTE/metadata product. The normal original and C reserve
use their own recipient throughout. Commit consumes each side's own reserve
RAM, with a separately declared raw caller GPR/SP/SIMD ABI for that function
call. This is a same-memory component composition, not a continuous main
caller claim. Native admission remains false.

`products.json` is extracted offline from the saved original/C RAM:

- Raw root PA`0x300864c000`; allocated L2=`0x3008650000`,
  L3=`0x3008654000`; pool0_used=1 and pool2_used=1.
- The new table pages are zeroed by the allocator, kind9; their table-level
  metadata bytes are2 and3, and their child reference counts are both1.
- After reserve, parent entry counts are root1/L2=1/L3=0 and the leaf is0.
- Commit publishes leaf PTE`0x006000300865c603` for PA`0x300865c000` and changes
  the L3 parent entry count to1. All these writes precede the unknown DMB.

The missing-root original failed its physical backing read before Unicorn's
unmapped-read callback could append the normal strict row. Its48 retired
words, original Frame, accesses and fetches remain in
`MMU-main-Unicorn-failure.json.gz`. `failure-recovery.json` records offline
recovery: LDR X19,[X23] has no writeback; reconstructing only that original's
parent/raw declarations/logged writes yields the same unknown PA
`0x300864ff00`, width8. The saved actual X30 supplies its one signing result;
this scope writes no keys. Recovery executes zero guest instructions.
The resulting target is saved before C. The original failure is retained.

```text
python -u -B research/vm_bootstrap/sptm_boot_tables_relocated_check.py --reference-name C-v1
```

## Remaining boundaries

This batch covers linear translation, two real table allocations, parent/
child metadata counters, a missing source-backed PTE read and one leaf commit
before DMB. Published-row reserve branches and the subsequent87B68 permission
helper retain their exact unimplemented operation boundaries. Counter-overflow
and invalid-entry diagnostics are not expanded here. The metadata helper's
out-of-RAM search remains at its first unimplemented operation. Native
inventory and continuous main-caller integration belong to upstream producers.
