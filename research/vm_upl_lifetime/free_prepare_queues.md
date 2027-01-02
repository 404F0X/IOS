# VM page queue preparation, target 10063.142.1~1

The M4 iPadOS 17.6.1 21G93 kernelcache provides these bound functions:

| Entry and text extent | Function ABI |
| --- | --- |
| `FFFFFE000810A688..FFFFFE000810A8EC` | `vm_page_free_prepare_queues(page)` |
| `FFFFFE00081088DC..FFFFFE0008108F78` | `vm_page_queues_remove(page, remove_special)` |
| `FFFFFE0008109FB8..FFFFFE000810A188` | `vm_page_remove_from_specialq(page)` |

The naming/control-flow baseline is public
`xnu-10063.141.1/osfmk/vm/vm_resident.c:2908,4127,8779`.
Target instructions and the immutable jump table are preserved separately in
`Q/vm-free-queues/source.json`.

## API and real effects

`vm_page_free_prepare_queues_reference(bus, entry, page, arg1, return_pc,
profile, invoke, opaque, result)` supports all three entries. The calling
contract holds the page-queue lock and, for an owned page, its object lock.
`arg1` is `remove_special` for `81088DC`. Profile 1 declares single-PE
serialized CASA/LDADD semantics; no CPU-bank value is supplied by the C code.

The `result` layout is fixed in `free_prepare_queues.h`:

* `service_table_call pending`;
* words `stop, missing, width, reads, writes, actions, page, object, next,
  previous, queue, state, special`;
* unsigned `status, returned, unqueued, special_removed`.

At `810892C`, C reads the actual signed 32-bit table entry from
`8108F78 + qstate*4` and adds it to `8108930`. The 60-byte table is explicitly
declared immutable file data, outside the executable windows. Missing table
bytes stop the call at the real read.

Queue removal decodes packed links, updates both queue neighbors or the
sentinel, clears links and qstate, removes the special queue when requested,
and adjusts pageable/internal/external accounting. The active head/tail path
uses the actual `AB5FE80` sentinel and `ABA0FAC` counter. Other normal dispatch
paths retain their target-specific counters and genuine balance/purge calls.
Local queues use their actual inventory, spin-lock/thread operations and
per-queue counts, with strict Bus access throughout.

The outer preparation implements realtime removal, wired count/wire-tag
accounting, purgable wired accounting, and gobbled accounting. Special queue
1 implements donate unlink and owner accounting; queue 2 implements
background unlink and threshold reset. Empty special links follow the target
early return rather than fabricating neighbors.

## New execution results

`Q/vm-page-lifecycle/03-insert-page1-target.json.gz` is the preserved actual
two-page insertion ancestor. Its ownership, hash, listq, hint and resident
state are consumed directly. The unchanged ancestor's qstate is 2; an
additional explicitly declared not-on-Q ABI sets qstate 0. Active/wired/
gobbled/special fixtures declare the named queue states and counters as new
software function inputs around these same inserted pages. Native queue
inventory production remains upstream.

Every new original target was saved before its C execution. The checker
compares all declared RAM except private function spill storage
`SP-0x200..SP`, all nonprivate ordered reads/writes, architecture requests,
return/strict status and address, and the defined arguments of pending calls.
It models a function ABI rather than a full GPR/SIMD callee frame.

`Q/vm-free-queues/C/checks.json` reports **16 passing new cases, 1,138 new
retired original words**:

| Path | New words | Outcome |
| --- | ---: | --- |
| Actual inserted qstate 2 | 58 | returns |
| Explicit not-on-Q | 70 | returns |
| Active head/external | 107 | unlinks and updates counters; returns |
| Active tail/internal | 106 | unlinks and updates counters; returns |
| Active plus donate special | 145 | both real unlinks; returns |
| Wired, tag zero | 88 | decrements wired accounting and clears wire state |
| Wired, positive tag | 96 | actual 64-bit atomic tag accounting; returns |
| Gobbled plus realtime | 89 | decrements all reached accounting; returns |
| Background special threshold reset | 44 | unlink/reset writes; returns |
| Missing immutable jump table | 37 | strict `810892C` read |
| Active, missing active count | 62 | strict `8108D70`, prior unlink retained |
| Donate, missing next storage | 24 | strict `810A070` write |
| Local active, missing inventory | 26 | strict `81089CC` read |
| Explicit bit31 passthrough | 70 | returns |
| Actual laundry bit23 | 19 | genuine `80F36AC` callee pending |
| Volatile wired owner | 97 | genuine `80EA78C` ledger callee pending |

All C cases executed once. Subsequent checker runs consumed their saved C
results. The missing-special-destination original emits two identical failure
hook receipts for one failed store; comparison folds adjacent duplicate
receipts and preserves the original receipts in a separate JSON. The ledger
case's cached result holds the strict boundary directly, so comparison derives
its stop receipt from that result. Neither adjustment reexecutes C or target
instructions. The first-batch historical filename `laundry-real-callee`
actually supplies bit31; its original input is preserved and the genuine
bit23 laundry case is a separate supplement.

## Remaining dependencies

Laundry retains the actual `80F36AC` call. Purgable wired objects with a task
retain `80EA78C` at callsite `810A844`, return `810A848`; only X0 is defined in
the current pending ABI because the helper's five by-reference private-stack
outputs require a context-capable continuation. It is not given successful
ledger output. Local-queue inventory, contended locks, purge/balance helpers,
wire-tag final release and panic paths retain their genuine strict reads or
calls. No existing insert, remove, lookup or native run was repeated.
