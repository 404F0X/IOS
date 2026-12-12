# Actual TASKTERMINATOR entry and first wait

The current reset's selected9C254 trampoline calls X1 directly. X1=9DD6C
and X0 is the worker receiver; this is TASKTERMINATOR, rather than the
A3D18 service worker. The old `bootstrap_eret` exercised this original
entry, but its independent C covered ERET arithmetic and one ready-list
invariant, not the full worker algorithm.

`runtime_task_terminator_reference` takes the current full Frame and Bus.
It privately reuses `mmu_runtime_worker.c`'s already implemented real IRQ
accounting/clock, registry-spinlock, ready unlink and scheduler-request
algorithms. It adds9DD6C's actual once/TLS registration and semaphore wait.
All GPR and ordinary stack traffic are modeled; SIMD is preserved. No old
WorkerState, current thread, TLS key, ready head or constructor RAM is loaded.

The entry calls9FF30 with guard50AC98/callback9DF44. That callback invokes
9FFE0 to allocate a real free TLS slot from50A9D0 under mutex50A9E0, writing
the key to50AC32. The original9C4BC checks that allocation and stores the
worker receiver in this Bus's current thread's TLS. The first wait uses
receiver+18. Its zero event path publishes the actual current thread,
creates the wait record on the live stack, sets thread state3, removes it
from its actual ready list, releases the actual scheduler lock and issues
the real9B6C0 request. Pending9B764 SVC is reported as status3 with raw
D4000001; no SVC delivery or wait return is supplied by this C component.

Pure Text windows:9C254..9C268,9DD6C..9DF50,9FF30..A0060,
9C4BC..9C5B0,9AAAC..9AC74,A51A0..A51B8,A557C..A558C,
A5880..A5888,A5120..A512C,A51D8..A51F4. Existing mutex9BAA8/9B964,
A56F8..A5704, scheduler9BA40/9B6B4/9B6C0, IRQ-mask/clock and shared
epilogues remain dependencies. These windows contain code, with literal
loads referring to the separate live D9E28/D9CB0 data slots.

The root's new `Q/ane-mmu-runtime-task-terminator/actual-TASKTERMINATOR.json.gz`
contains the actual9C254..9B764 path:664 retired instructions plus the
pending SVC fetch. The first whole C execution passed against that saved
target:164 ordered reads,141 writes,13 architecture operations, full
Frame/SIMD and all6418096 RAM bytes, architecture/input ledger/domain and
unchanged Device. The comparison includes every private stack access.
The escaped wait record at2000685F50 is additionally checked explicitly:
it contains event50AA20/zero, is published through current thread+18, and
that event points at the actual thread200056A9A8. The actual TLS key0 maps
that thread's TLS to worker50AA08. New guest/Unicorn/parent replay is0.

Evidence: `Q/ane-mmu-runtime-task-terminator/C/checks.json` and the complete
saved `C-target.json.gz`, written before assertions. Run the checker with
`--cached-reference` to consume that result without another C execution.
Missing architecture/counter/RAM stops at its real access. TLS keys above3,
an already populated wait chain and subsequent signalled-event callback
processing remain strict original branches. SVC delivery belongs to the
root's following actual same-Bus stage.
