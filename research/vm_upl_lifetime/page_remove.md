# VM page removal, target 10063.142.1~1

`page_remove.c` restores `vm_page_remove` at
`FFFFFE000810A9F8..FFFFFE000810AE7C` and its resident-list helper
`FFFFFE000810AE7C..FFFFFE000810AFC8` from the M4 iPadOS 17.6.1 21G93
kernelcache. The public naming/control-flow baseline is
`xnu-10063.141.1/osfmk/vm/vm_resident.c:2121..2330`; target words and
disassembly are preserved in `Q/vm-page-remove/source.json`.

## API and state production

`vm_page_remove_reference(bus, entry, page, remove_from_hash, return_pc,
profile, invoke, opaque, result)` accepts the real page pointer and reads its
packed owner, hash chain, resident queue, hint, counters and thread state from
the current Bus. The caller holds the object lock. Entry `810AE7C` performs
only the list/hint helper; entry `810A9F8` performs normal complete removal.
`remove_from_hash == 1` selects the target's hash-removal branch.

The full path computes the target hash, takes/releases the hash spin lock,
unlinks the bucket chain, clears hashed state, updates the resident list and
hint, decrements resident/global accounting, clears tabled/owner state, and
sets the removed offset to `UINT64_MAX`. Packed direct and indexed pointer
decoding follows the target. Profile 1 explicitly serializes CASA/LDADD for
this single-PE software oracle; TPIDR is read through the architecture action
callback at the original MRS. An absent bank stops at `810AA90`.

The C API models the function ABI and ordered nonprivate effects. Its private
prologue spills are excluded from comparison over `SP-0x100..SP`; all other
declared RAM, ordered reads/writes, strict stops and architecture requests are
compared. It does not model a complete callee GPR/SIMD return frame.

## New execution evidence

The input ancestor is the saved, actually executed insert stage in
`Q/vm-page-lifecycle/02-insert-page0-target.json.gz` or
`03-insert-page1-target.json.gz`. Each removal starts with that stage's RAM,
architecture and caller state, under a new explicit function ABI. A second
removal and lookup consume the immediately preceding new original target's
Bus. No completed removal fields are supplied as inputs.

All new original targets were saved before running independent C. Results are
in `Q/vm-page-remove/C/checks.json`:

| New scope | Retired original words | Result |
| --- | ---: | --- |
| Single page, then lookup | 208 | removal returns; lookup misses |
| Two-page head, then lookup | 225 | survivor chain retained; removed offset misses |
| Two-page tail, then lookup | 245 | survivor chain retained; removed offset misses |
| Two-page complete drain, then lookup | 376 | two real removals; final lookup misses |
| List-only helper on tail | 53 | list/hint effects match target |
| Same input with TPIDR unknown | 38 | exact strict MRS stop `810AA90` |

All six independent C cases passed on their first execution: **1,145 new
retired words**, identical applicable RAM, ordered accesses, strict results
and architecture requests. Lookup is the existing real `810B0B0` C algorithm,
with its new original executions saved beside the removal targets. No old
insert/lookup scope was rerun and no RAM or CPU value was added. The unknown
TPIDR case removes the inherited bank declaration to test the strict boundary.

## Remaining branches

Contended spin acquisition retains the actual `802F9CC` invoke and `810AE64`
wait boundary. Empty cached-object accounting retains the real `80EAF14`
invoke. Wired accounting (`810ABF0`), specialized ledger accounting
(`810ACC8`), purgable accounting (`810AD90`) and cache-attribute maintenance
(`810ADC0`) stop at their first unimplemented original instruction. These
paths have not been supplied with success results. This component consumes
the lifecycle producer's explicitly declared pages; native physical-page
allocation remains the upstream dependency.
