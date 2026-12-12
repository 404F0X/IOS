# Real channel start returns

Input: `../../ane-channel-worker-ready/checkpoint.json.gz`, the same-reset worker's real pending `9B764/SVC`. The ancestor already contains channel `2000679710`, its actual IRQ registration, TaskPool record and ready-semaphore publication. No producer or registration prefix is replayed.

The original code executes three complete SVC/context-save/selector/ERET cycles:

1. The blocked worker selects the System Thread. Its actual `9B768` context resumes the outstanding TaskPool semaphore post at `9AA00`, restores the `389A8`/`38684`/`38394` stacks and reaches `11DA8`. That instruction publishes the actual Task pointer at `channel+48`; `11DB4` publishes priority `20` at `+80`. `11DBC` consumes the worker's ready semaphore `+50`, and `11E9C` posts `+58`, making the worker runnable and requesting its real preemption SVC.
2. The worker's saved context resumes its start wait. It enters `12094→9AF00→9AC74`, reserves from the Bus's already-produced multiwait inventory, takes three real nodes through `9A950`, and attaches them through `9AE30` to the `+78/+50/+88` semaphores. Its live stack publishes the actual multiple-wait record, the thread becomes blocked again and the scheduler requests SVC.
3. The System Thread resumes the outstanding `+58` post, unwinds `11EB4..11EC0`, and **returns naturally to the existing method ABI caller `7CAC`, W0=0, SP=EA410**.

The original `88F4` AP-handshake wait remains its separate saved ancestor. This result completes the actual `11D3C` method in the explicitly established channel function branch.

## Implementation and result

`runtime_channel_start_return_reference(bus, actual_restored_frame, result)` accepts only the genuinely restored `9B768` Frame. The retained stack return address selects the System Thread's outstanding post or the worker wait. It reuses the existing scheduler request/unwind, IRQ/accounting, semaphore and ready-queue algorithms; all memory/actions come from this Bus.

The additional C implements the real TaskPool/caller stack unwind, start-return writes, ready-token consumption and multiwait node handling. `9A890` uses the available-inventory path on this input (2048→2045 nodes); inventory expansion, an already-signalled multiwait fast path and insertion behind an existing priority waiter remain strict at their actual first unsupported PCs. None is needed by this saved input.

**4,457 new retired original instructions** across nine execution slices passed complete Unicorn Frame/SIMD/RAM and ordered-write checks. The six exception transitions passed exact Frame/bank comparison. The fifteen C scopes passed **1,815 ordered data beats** and architecture/Device comparisons. Context/caller scopes also match complete RAM including stacks and escaped records and complete GPR/SP/PC/NZCV Frames. Selectors retain the existing private-stack function ABI; their full stack/SIMD state is covered by each original-word Unicorn check.

No RAM, CPU, counter or hardware input was added. Already-declared counter observations advanced196→217. The first selector comparison used a wider private-stack scope than its existing C API; its saved diagnostic is retained in `actual-selector1-access-difference.json`. Comparing the cached C output using the established selector ABI passed, with no C or guest re-execution for that slice.

Final actual state (`connection.json`, extracted read-only from the final saved target):

| Field | Value |
|---|---|
| Current thread | `D8948` System Thread |
| Channel Task / record | `200056A518` / `2000688150` |
| Record callback / opaque | `11F2C` / `2000679710` |
| Channel published Task / priority | `+48=200056A518`, `+80=20` |
| Worker state / escaped record | mode3 / `2000679580` |
| Escaped record words | `[20006795C8, 2000572460]` |
| Channel `+58` semaphore | `200069B258`, state0 |
| Channel `+78/+50/+88` states | `2000572462 / 2000572482 / 20005724A2` |

The low bit1 on those three semaphore words marks their actual registered multiwait nodes. The channel worker is waiting for a real event after the start method has returned.

Outputs: `../../ane-channel-start-return/`, especially `checkpoint.json.gz`, `actual-caller3.json.gz`, `connection.json`, `original-checks.json` and `C-checks.json`. Every target and exception transition is saved before checking; each new C output is likewise retained before comparison.

```
python -B research/ane_ap_notify/mmu_runtime_channel_start_return_check.py --targets-only
python -B research/ane_ap_notify/mmu_runtime_channel_start_return_check.py --oracle-only
python -B research/ane_ap_notify/mmu_runtime_channel_start_return_check.py --compare-only
```
