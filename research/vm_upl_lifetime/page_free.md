# Actual vm_page_free_unlocked composition

`page_free.c` implements **810A520..810A688** on T8132/21G93,
`vm_page_free_unlocked(page, remove_from_hash)`. Public context is
XNU10063.141.1 `osfmk/vm/vm_resident.c`; target XNU is10063.142.1~1.

The exported C entry directly executes the existing real C implementations:

1. Read this Bus's thread token/preemption depth and acquire the actual
   page-queue mutex `AB81E08` with target CASA.
2. `free_prepare_queues@810A688`, including actual queue removal/accounting.
3. Failed CASL passes its **observed W2** to real `802CA00` spin unlock.
4. `free_prepare_object@810A8EC` calls actual `vm_page_remove`, unlinks the
   page from its hash/object, and executes the target page-init template.
5. The ordinary tail branch calls actual `vm_page_release@810736C`, which
   appends the page to its color's physical free queue, updates counts,
   releases its mutex, and executes real memorystatus policy code.

These supported callees are linked C functions. The harness's external
invoke rejects every remaining callee; it supplies no success response.
The C result contains the queue, object, unlock and release results. Slow
locking, page wakeups and fictitious-page typed release retain real dependencies.

## Same-Bus provenance

The starting RAM is the existing **actual two-page insertion target** with
the original object lock still held. Page owners, offsets, hash/list links,
hint, flags and resident count all come from those instructions.

The complete function ABI declares a compact software thread token02345678,
an idle page-queue mutex and the original 60-byte KC jump table. It reuses
only the explicitly declared empty free-queue **input** from
`vm-page-release/inputs.json.gz`: one color, self-linked empty header,
free_count0/reserved1, no waiters, idle free mutex, finite counters and disabled
pressure policies. Receiver blocks are admitted only when absent in full
from the original Bus. Page records, existing CPU/thread storage, prepared
outputs and completed release RAM are never imported from that receiver.

Each new original call starts from the previous actual call's retained
RAM/frame. Object preparation and physical release happen inside the original
810A520 call, rather than as host-supplied completed page state.

## Evidence

`Q/vm-page-free/C-linked/checks.json`: **4 new ABIs, 1,579 retired original
instructions**, applicable RAM/order/architecture/strict boundaries PASS.

| Input | Instructions | Result |
|---|---:|---|
| Existing insertion, queue mutex missing | 16 | 810A560 reads missing AB81E08 |
| Queue ABI present, physical free stock missing | 354 | Real removal/init, then 81073BC reads missing AB81E48 |
| Two actual inserted pages, explicit receiver ABI | 1,092 | Two complete original free calls return110000 |
| New AST request on queue unlock | 117 | Actual815E44C dependency, original return810A684 retained |

The complete path compares **283 ordered nonprivate accesses and9,821 RAM
bytes**. Resident count and hint end0, object memq becomes self-linked, both
pages' owner becomes0, offset becomes-1, both pages become free qstate3.
The physical free queue is `head -> page0 -> page1 -> head`; free_count and
pages-freed both become2, both mutexes and preemption depth end0. The caller's
object lock remains its responsibility.

The AST case found and repaired a real reuse defect: generic802CA00's final
tail branch had a return address hardcoded to the page-release caller.
`page_release.c` now passes the actual caller continuation into that helper.
The new AST target proves the retained LR is810A684. The earlier quiet AST0
scopes were reused unchanged. Original targets are cached; this integration's
first external-invoke C evidence remains in `C/`, followed by the directly
linked implementation's saved results in `C-linked/`.

Native BootArgs, physical-page initialization and free-queue production remain
upstream work. The complete receiver is a declared software function ABI.
Special low/secluded/realtime release, contention, ledger and fictitious
typed-zone return remain their exact component dependencies; this round does
not claim those branches validated. Callee-private spills below incoming SP
are excluded; admitted nonprivate data and the original caller area agree.

```sh
/home/researcher/apple-research/.venv/bin/python -B \
  research/vm_upl_lifetime/page_free_check.py
```

Only newly missing original/C artifacts execute; unchanged saved scopes are
read. `--targets-only` saves new original evidence before the independent C.
