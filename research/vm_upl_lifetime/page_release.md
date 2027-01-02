# Actual vm_page_release and mutex unlock

The public source is `xnu-10063.141.1/osfmk/vm/vm_resident.c:3700..3880`,
`vm_page_release`. Target21G93 `LC_FUNCTION_STARTS` confirms the complete
function **810736C..8107B48**. The `810A520 vm_page_free_unlocked` ordinary
physical-page path reaches it via `810A5B4(page,0)` after object preparation.
The fictitious path is a separate callee, not this physical free queue.

`vm_page_release_reference(bus,page,page_queues_locked,return_pc,profile,
invoke,opaque,result)` restores the ordinary colored global free-queue path:

- Reads the actual current thread and compact owner token; increments its
  preemption count and executes the real eight-byte CASA against `AB81E48`,
  acquiring the spin-owned free mutex with token OR30000000.
- Reads low-page/secluded selection policy, clears special/low-page hints,
  changes q_state to3, computes color/packed page and queue-header identities,
  and appends through actual header/tail links. Both direct and indexed packed
  encodings follow the original target arithmetic.
- Updates free count, waiter selection and pages-freed statistics, attempts
  the actual 32-bit CASL unlock, and executes the actual `802CA00`
  `lck_mtx_unlock_contended` spin-owned/no-waiter algorithm. That helper performs
  STLR owner release and decrements the real current thread's preemption count;
  CPU/AST reads are genuine Bus requests.
- Follows the actual wakeup interface when required, computes available pages
  and directly calls the existing
  `upl_memorystatus_pages_update_reference` implementation for its `848001C`
  tail. No successful allocator/queue/unlock/pressure service is supplied.

This entry uses the global color free queue; the CPU fields here control lock
preemption/AST, rather than a separate per-CPU page-cache allocator.

`vm_page_release_unlock_reference(bus,mutex_base,thread,observed_W2,return_pc,
profile,invoke,opaque,result)` separately exports the real `802CA00` helper.
Observed W2 is required by its real owner/spin tests. Both plain-owner
interlock acquisition and already-spin-owned fast paths are implemented.
Contention, priority/waiter/panic and special-page paths preserve real strict
PCs/callees. Profile1 is the serialized single-PE memory ABI; failed CAS emits
the same-value write observed in this Unicorn MAX oracle.

## Same-Bus source and explicit software receiver

The initial page state is **only** the actual
`Q/vm-free-object/real-two-inserts-to-object-drain-prepare1-target.json.gz`
ancestor. Those pages were inserted on the lifecycle Bus, removed from their
actual object/hash/memq, and initialized by the real `free_prepare_object`
and `page_init` instructions. Page owner, PPN, offset and init bytes are not
filled in by this checker, and its ancestor instructions are not replayed.

`Q/vm-page-release/inputs.json.gz` contains two new call ABIs:

1. **Native free-stock missing** preserves the original thread bank/token and
   adds no free queue globals. The actual first missing eight-byte read is
   `81073BC → AB81E48`; the prior preemption increment survives in its target.
2. **Explicit one-color software receiver** declares an empty self-linked
   `AB5DE40` header, mask0, idle free mutex, free_count0/reserved1, zero waiter
   counts, pages-freed0 and finite pressure counters/policy. These are method
   inputs, not observed native VM inventory. The compact token is explicitly
   `02345678`: the earlier software token `12345678` used mutex-reserved bit28.
   Current thread/CPU backing is inherited; no other Bus's bank is imported.

The complete additional input list is in `page_release_check.py:cases`; callers
may use those declarations before executing their own real producers. They
must not import this experiment's completed queue outputs into another Bus.

The second release consumes the first release's exact saved RAM. The target
therefore genuinely exercises both an empty-header insertion and an append
through the first page's link, resulting in
`head→page0→page1→head`, free_count/pages-freed2, each q_state3, free mutex0 and
preemption0. The tail's available-page results are17 and18.

## New original/C evidence

`Q/vm-page-release/checks.json`:

| Scope | New retired original words | Ordered applicable accesses | Applicable RAM | Result |
|---|---:|---:|---:|---|
| Native stock missing | 20 | 4 | 9928B | strict81073BC, missingAB81E48/8B |
| Two actual prepared pages, software receiver | 405 | 98 | 10009B | both return110000; free count2 |

The explicitly requested exported helper has one additional new function ABI,
`unlock-inputs.json.gz`: observed owner82345678, matching compact thread token,
nonspin/no-waiter state. The actual function takes its interlock, clears the
owner and restores preemption. `unlock-checks.json`: **43 new original words,
12 ordered accesses, all10009B applicable RAM/architecture PASS**, return110000.

Total **468 new retired original words**, all new original targets saved
before independent C, all applicable RAM/order/architecture compared, old case
executions0, successful callee services0. Original execution uses the target
KC words in Unicorn. Private function spills at `SP-200..SP` are excluded
from the C projection; the rest of the admitted memory is compared.

Outputs retain full inputs, source words/LC bounds, `*-target.json.gz`,
`*-C.json.gz`, build log, base checks and separate unlock checks. Commands:

```text
python -B research/vm_upl_lifetime/page_release_check.py --targets-only
python -B research/vm_upl_lifetime/page_release_check.py
python -B research/vm_upl_lifetime/page_release_check.py --unlock-only --targets-only
python -B research/vm_upl_lifetime/page_release_check.py --unlock-only
```

Native free-queue/header/counter/policy inventory remains the actual initial
gap. Special low-page/secluded/realtime processing and contended waiters retain
their original boundaries. This component returns pages supplied by the real
software lifecycle; it does not create physical RAM or native BootArgs values.
