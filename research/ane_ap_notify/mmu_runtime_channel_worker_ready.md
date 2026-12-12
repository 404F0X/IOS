# Channel worker ready/wait continuation

`runtime_channel_worker_ready_reference` consumes the **actual** `27D88` registration return Frame at `11FA0`, its existing Bus and architecture interfaces. The parent is `../../ane-channel-irq/checkpoint.json.gz`; the earlier `88F4` main-thread/AP-handshake boundary remains its saved ancestor.

The `11FA0..11FE8` worker body retains the returned registration identifier in X20, reads channel semaphores `+78/+50/+88`, and places the real wait set on its current stack. It posts the `+50` ready semaphore through `9A97C`, accepting the target's return states 0/`20001`, then waits on `+58` through `9AB1C`. `+58` is the semaphore acquired by the genuine `11D3C` caller. Its first unsatisfied wait stores a current-thread pointer in the semaphore, publishes the escaped wait record in `thread+18`, marks the thread blocked, removes it from its ready queue and reaches the real scheduler/SVC boundary.

The C implementation directly reuses `channel_semaphore_post`, `tt_semaphore_wait` and their existing clock/accounting, IRQ, ready-queue and scheduler algorithms. All accesses/actions use this call's Bus. Its interface preserves the complete Frame and escaped stack, and returns the existing `worker_result` strict read/write/action/code status conventions. The scope ends at the first pending `9B764` SVC, a missing current-Bus input, or the next worker wait boundary `12094` if the semaphore was already signalled. The `9AF00` multi-wait loop after `12094` is a subsequent scope.

`mmu_runtime_channel_worker_ready_check.py` waits for a real IRQ-producer checkpoint at `11FA0`; it does not provide an IRQ-return service. Each new target is saved before C/Unicorn checking. There are no new RAM, counter, register or Device observations, and no parent-word replay. Inputs and all results are written to `../../ane-channel-worker-ready/`.

```
python -B research/ane_ap_notify/mmu_runtime_channel_worker_ready_check.py --targets-only
python -B research/ane_ap_notify/mmu_runtime_channel_worker_ready_check.py --oracle-only
python -B research/ane_ap_notify/mmu_runtime_channel_worker_ready_check.py --compare-only
```

`original-checks.json` records the new original-word/full-Unicorn result. `checks.json` records complete Frame/RAM/architecture and ordered-access comparison, as well as the real ready/wait semaphore state, current thread and escaped wait record. The C output is retained in `C-target.json.gz` before comparing it with the target.

## Actual continuation

The real registration returned identifier `31006`. The subsequent target reached the first normal pending wait, `9B764`/`D4000001`, without added inputs. The channel remains `2000679710`; its ready semaphore `200069B2B8` is now1. Its start/wait semaphore `200069B258` contains the blocked current thread `200056A518`, whose mode is3. `thread+18` points to the actual live stack record `2000679580`, containing `[200069B258, 0]`. The thread was actually unlinked from its ready queue by the reused scheduler algorithm.

The **430 new retired original instructions** passed full Unicorn GPR/SIMD/stack/RAM and ordered-write comparison. The first C run passed **213 ordered data beats, all 6,418,096 RAM bytes including both stacks and the escaped record, complete GPR/SP/PC/NZCV Frame, architecture and Device state**. It consumed three already-declared counter observations (position193→196), supplying no new observations. This scope ends before executing the pending SVC.
