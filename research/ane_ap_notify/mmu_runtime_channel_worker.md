# Real channel context → TaskPool → worker

This component uses the T8132 `h16_ane_fw_leto_j7x` image and the saved same-reset Bus at `88F4`, waiting for the AP's GPIO7 response. The original main-thread Frame is retained in `ane-channel-worker/native-waiting-caller.json`. The new branch is an explicit function ABI on that Bus; it constructs an independent base `CChannelManager` with one initially empty row. It does not resume the AP handshake or attach a shared payload.

## Producers and actual consumers

1. `940B4(0xA8)` computes a fresh object address through the existing real allocator, `2000679710` in this input.
2. `11840(object, B5BB8, D9638, 1)` executes the named base constructor, row allocation, SemaphorePool and SignalPool operations. `B5BB8` is an image-backed class/source string supplied as this function's name argument; `D9638` is this Bus's existing CEnvironment parent.
3. `11BA4(object, 0, object)` executes the real optional-callback setter. No optional callback is installed.
4. `11D3C(object, 0x20, 0x70)` writes the tag at `object+84`, acquires the semaphore at `object+58`, and reaches the actual `38268` TaskPool caller. Priority `20`/tag `70` follow the `6B38..6B54` tag0/variant0 setup, here supplied as a method ABI. The request contains callback `11F2C`, stack units `180`, and **opaque argument = the produced channel object**.
5. The actual `9B224` option-aware factory, `38644` publication, three SVC/context-save/selector/ERET cycles and semaphore wait/post execute on this Bus. Their initial states differ from the earlier independent pool-context experiment; no earlier successful output is imported.
6. `11F2C` calls `38088(TaskPool, 0)`. The implementation performs the actual current-thread registry lookup and locks the pool, scans records from index1, compares each record's `+48` thread with current, and returns its `+60` opaque context. The subsequent tag read uses that channel object's `+84`.

The saved target `actual-worker-context.json.gz` reaches the real `27D88` call with arguments:

```
X0 = 2000684720   existing ISRManager
W1 = 70           channel tag
X2 = 12458        target callback
X3 = 2000679710   the genuinely constructed channel
X4 = 0
X5 = 0
return = 11FA0
```

`27D88` is the next strict callee interface. This module retains that call and its defined arguments; it supplies no successful registration result. The body after `11FA0` is outside the current implemented worker slice.

## API and checks

`runtime_channel_worker_reference` accepts the caller's `mapper_bus`, entry, register arguments, SP, return PC, DAIF and serialized single-PE profile1. Entries are `940B4`, `11840`, `11BA4`, `11D3C`, and `11F2C`. Existing object/heap/pool, environment mutex-hook, IRQ and accounting algorithms are linked on the same memory interface. Other callees remain strict `service_table_call` boundaries.

The C API checks function effects, ordered nonstack accesses, RAM, architecture and actual outgoing call arguments. Original-word Unicorn checks cover the complete Frame/SIMD/stack. The worker's heap-owned stack is excluded only from the C function-effects comparison. No RAM, register, counter or hardware observation is added to the ancestor.

Artifacts are under `../../ane-channel-worker/`: each `actual-*.json.gz` is saved before checking, including every exception transition; `source.json` binds the original words and stage order. The initial `A00CC` code-gap target is retained and only its continuation is executed after adding the known strcmp window. `schedule-C/same-Bus-stage-aliases.json` documents comparator reuse: aliases redirect filenames to this branch's targets, never copy prior RAM or results.

Run only newly missing stages/checks:

```
python -B research/ane_ap_notify/mmu_runtime_channel_worker_check.py --targets-only
python -B research/ane_ap_notify/mmu_runtime_channel_worker_check.py --continue-targets --targets-only
python -B research/ane_ap_notify/mmu_runtime_channel_worker_check.py --oracle-only
python -B research/ane_ap_notify/mmu_runtime_channel_worker_check.py --compare-only
```

The new input passed **14,980 original instructions across 18 saved target slices** with full Unicorn Frame/SIMD/RAM comparison, plus six exact SVC/ERET transition comparisons. Eight producer/worker C scopes and fifteen exception/scheduling C scopes passed, matching **3,900 ordered nonstack beats**, each scope's complete applicable RAM, architecture and Device state. The worker C scope also recovers exactly `2000679710` and matches all six actual `27D88` arguments.

`connection.json` is a read-only extraction of the saved final target: current thread `200056A518` matches TaskPool record1 at `2000688150`, whose callback is `11F2C` and opaque field is `2000679710`. The channel row storage is `2000679650`; its four semaphore fields `+50/+58/+78/+88` contain real same-Bus pool resources. `3751C` reserves SignalPool capacity rather than returning a signal-object pointer.

`original-checks.json`, `C-checks.json`, and `schedule-C/C-checks.json` record the corresponding results. Valid cached targets/C outputs are reused; an unchanged successful original-word case is not replayed.
