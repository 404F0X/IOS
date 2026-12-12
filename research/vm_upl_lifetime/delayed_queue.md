# UPL records → page-queue lock → processing → memorystatus tail

`upl_delayed_queue_reference` (`delayed_queue.h`) directly calls the existing
`upl_delayed_work_reference` for the full `811097C` method. Its internal invoke
executes the actual `848001C` memorystatus tail, including the tested real
`80F78BC` and `8489B88` policy branches. Unknown policy fields fault on the
precise read; unsupported policy internals stop at their original PCs. Other
VM/pmap/free/wakeup callees are forwarded through the strict invoke interface.

Public algorithm: XNU10063.141.1 `vm_resident.c:6736..6892`,
`vm_page.h:1645` (`VM_CHECK_MEMORYSTATUS → memorystatus_pages_update`). Target
bindings are 21G93 `811097C..8110E08`, `848001C..84800FC`, initial
`80F78BC..80F793C`, and `8489B88..8489C78`.

## New same-Bus input and real record production

The new two ABIs use `Q/vm-page-lifecycle/04-object-unlock-target.json.gz` as
their actual common ancestor. Both pages' owner, offsets, hashed/table flags,
hash buckets, memq links and resident count are the previous real insert's
output. No old case is executed again.

This is a newly declared UPL method input with existing active/absent page
state (`+24=A0000`, `+2c=840D`), abort error4, and a fresh 520B context argument.
It has the existing software TPIDR/thread token and explicit empty page-queue
lock backing. Active state is an input condition, not a claim that an active
queue producer has been executed. The real UPL context writer publishes its
thread/work area; real lookup and page handling then write **two records with
mask308**. Record pointer, count, page identities and masks are not filled in
by the host. The supplied context is a postallocator function argument, not
an allocator-success service.

The target executes `81109B0` TPIDR read, takes `AB81E08` with the actual thread
token12345678, processes both records, skips activate because the pages are
already active, clears busy/waiter state and releases the queue lock. The
original native-TPIDR-unknown target in `Q/upl-delayed-work` remains preserved.

The available-page inputs16/8/4, dynamic-paging flag1 and purgeable999 are an
explicit finite software counter ABI. Target arithmetic produces28; flag1
excludes the purgeable term. The actual tail writes `AB35B60=28`.

## Saved result

`Q/upl-delayed-queue/checks.json`: **2 new ABIs, 1,226 retired original words,
all applicable RAM, ordered data accesses and architecture events PASS**.
The original KC words execute in Unicorn and are saved before independent C.
Old passed-case executions and successful callee services are both zero.

| New ABI | Original words | Ordered applicable accesses | RAM bytes | Actual boundary |
|---|---:|---:|---:|---|
| Policy absent | 519 | 119 | 9372 | `80F78DC`, missing `AB5D8D8/4B` |
| Explicit disabled software policies | 707 | 157 | 9381 | `808D6A0`, real context-free callee |

In both branches the queue lock writes **token→0**, both records retain308 and
page flags end at2080C. The first branch preserves the held object lock and
all prior mutations at the unknown pressure flag. The second provides three
explicit software policy fields (pressure-update enabled0, critical threshold0,
shortage enabled0). Their actual instructions select the quiet policy paths;
`84800F8` genuinely returns from the queue method. The original UPL then runs
its real object unlock and cleanup to the typed-context free call
`8100584 → 808D6A0(view=K+7AD7D60, context=K+16800000)`. The object lock is
unheld at this boundary. No context-free return is supplied.

Unknown pressure policy is retained as the first strict branch. The explicit
policy branch is not a native jetsam/physical-memory observation. Native queue
inventory, physical-page allocation and unimplemented VM helpers remain their
real dependencies.

The output directory retains `experiment.json`, `inputs.json.gz`, original
`*-target.json.gz`, independent `*-C.json.gz`, full `source.json`, build log and
`checks.json`. CPU/function-private spills are excluded from the C projection;
all admitted nonprivate memory and the escaped UPL caller ABI are compared.

Run only this new scope with the existing WSL environment:
`python -B research/vm_upl_lifetime/delayed_queue_check.py`.
`--targets-only` saves missing original targets before C execution.
