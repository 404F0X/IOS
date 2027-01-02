# Same-reset service-worker state transition

The original entry is A3FC4, called at A3F20 with receiver DA1D8,
old state 1, new state 0x21 and notify 1. The receiver and callback vector
come from this reset Bus. A3F50 walks sixteen-byte callback records and writes
the active vector index before invoking a non-null function.

The C function ABI takes this Bus, the four arguments, the actual return PC,
DAIF and an explicit serialized single-PE CAS profile. It reuses the real
scheduler priority/inheritance/ready-list algorithm and executes the mutex
owner CAS and state writes. Callback 98530's actual state1-to-21 branch
returns without Device access. Callback 9EC3C calls the real
`runtime_worker_records_reference`: ten records, twelve empty-channel sender
failures, six logger calls and one actual heap-backed registry node. Callback
8830 calls `runtime_worker_boot_callback_reference`; its new-state0x21 branch
returns directly. Null vector entries execute the original null branch.

The observer A10E4 traverses the current DA278 list; its empty-list branch
returns 0x80000008. A3F80 executes the protected region and the timer module's
actual IRQ accounting. Priority3F-to0 removes/reinserts the current worker,
requests deferred scheduling while the region is active, then exits the
region and reaches the real scheduling SVC. The SVC is an architectural
handoff: `status=3,stop=9B764,missing=D4000001,width=4,returned=0`. The state
transition has not returned to A3F24.

`Q/ane-mmu-runtime-worker-transition/state-tail/checks.json` records the new
combined cached-target C comparison: **570 ordered non-stack reads,156
ordered writes,6346416 bytes of complete non-stack RAM,27 architecture
actions**, with full architectural bank/events/input ledger/domain equality.
It uses the first A3FC4 target's initial RAM/Frame/bank only and stops at
`actual-worker-code-a10e4`'s SVC. New guest and Unicorn runs are zero.

Produced state: DA1D8+10/+14/+18 are0x21, +28 is the zero-extended
0xFFFFFFFF, +6C is0x100, and the object mutex DA1E0 is released. Worker
D8AC0's base/effective priority are0. Scheduler request50AC28 is1;
protection50AC29, deferred flag50AC2A and scheduler lock50AC34 are0.
DAIF is0x80. The existing explicit counter ledger advances8-to13, consuming
100000800 through100001200; its final two samples stay unused.

Run the new C scope (requires the cached targets):

```text
python research/ane_ap_notify/mmu_runtime_worker_transition_check.py --last-stage actual-worker-code-a10e4
```

`--cached-reference` consumes the saved C output without executing it again.
Omitting `--last-stage` checks only the already saved historical vector-prefix
result. Its original18 reads/6 writes remain cached; it does not rerun that
earlier C input after the implementation has gained the remaining callees.

The function ABI excludes this actual worker's own0x800-byte stack, whose
base/length come from its current record, plus the image's original stack
sections. Its selected context above the owned stack stays compared. C local
scratch does not claim preservation of the native GPR/SIMD/live stack; the
root runner retains those in its original native target/checkpoint.

Unknown vector targets retain an explicit strict invoke. Unreached reverse
transitions, hardware state branches and nonempty observer/transport paths
retain their original strict boundary. The next operation is root's actual
same-Bus SVC/context save and scheduler; this C function supplies no trap
return or worker context.
