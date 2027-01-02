# Published IODeviceMemory consumed by target IOService/AVD

Target: T8132 kernel 21G93 AP implementation, previously bound to 21G101 target
revision 198. All offsets below use kernel base `fffffe0000000000`.

## Hypothesis and ABI

`Q/avd-registry-memory-consumer/experiment.json` was written before execution.
The existing `avd-registry-object/completed-registry-component.json` is restored
directly: the fresh concrete IOService carrier `630000`, its real registry-base
initialization, property dictionary `640000`, produced symbol `620000`, OSArray
`5d0000`, and IOSubMemoryDescriptor `5b0000` stay in the same component Bus.
Prior constructor, symbol-pool, software PAC/thread/lock, and fresh allocation
ABIs retain their recorded provenance. No producer from the 1194-instruction
experiment is rerun.

The new method-entry ABI supplies X0=`630000` and the index/options arguments.
The existing software TPIDR_EL1 value `690000` services the real recursive-lock
thread read. The actual CAS, owner/depth bookkeeping, dictionary lookup,
metaclass comparison, authenticated dispatch, and array bounds check execute.
No new metaclass body or object vptr is injected; the previously executed OSArray
meta constructor's parent identity and actual object constructors are reused.
Four additional authenticated read-only method fixups come from target format-8
chained fixups, saved with the exact words in `target-bindings.json`.

## Executed results

The completed new paths contain **739 original A64 instructions**. Independent
C compiled with `-Wall -Wextra -Werror` agrees with all three lookup results.

| New call | Actual result | Instructions |
|---|---|---:|
| getDeviceMemoryWithIndex(0) | `5b0000` | 136 |
| getDeviceMemoryWithIndex(1) | NULL | 132 |
| getDeviceMemoryWithIndex(UINT_MAX) | NULL | 132 |
| mapDeviceMemoryWithIndex(1,0) | NULL; no VM access | 152 |
| Original AVD resource dispatch, index/options 0 | actual IOSub `map`, missing kernel_task | 187 |

The public implementations are local pinned XNU sources:
`IOService.cpp:8287..8318`, `OSArray.cpp:394..401`, and
`IOMemoryDescriptor.cpp:5720..5727`. OSArray compares count/index as unsigned;
index equal to count and UINT_MAX both return NULL. getDeviceMemoryWithIndex
borrows the stored element without retaining it. Dictionary count/update stamp
remain 1/2, array/child packed refcounts stay `10001`, and the recursive lock
returns to owner/depth/lock-word zero.

Actual target chain:

```
89646d8  AVD call block, X0 = constructed carrier (component entry ABI)
89646f8/46fc  actual MOV W1,0 / MOV W2,0
8964708  BLRAA service vtable+3d0 -> 8601284 mapDeviceMemoryWithIndex
86012c0  BLRAA service vtable+3c8 -> 860130c getDeviceMemoryWithIndex
8601324  read real gIODeviceMemoryKey@aba23d0 -> symbol620000
8601350  actual getProperty -> actual dictionary getObject -> array5d0000
860137c  array getMetaClass; exact OSArray identity at aba1680
86013e8  BRAA array+118 -> 85814d4 getObject(index)
85814f4  actual indexed storage load -> descriptor5b0000
86012fc  BRAA descriptor+e8 -> 865e39c IOMemoryDescriptor::map
865e3b8  LDR X20,[kernel_task@7ad2790] -> strict missing input
```

The AVD component entry follows the original `89646d4 LDR X0,[X19,#128]`.
The native driver/service publisher and native AppleARMIODevice receiver remain
absent. Inherited nonargument registers at this component entry are opaque;
in particular they do not supply an AVD driver at X19 for the later map-result
store. Completing VM also requires a real driver context before resuming the
original caller's `896470c STR X0,[X19,#100]`.

## Resumable boundary

`avd-resource-to-map-native-stop.json` contains the complete pre-read Frame/RAM
at `865e3b8`, X0/X19=`5b0000`, X1=0. Each numbered stage records its incoming
Frame, final Frame, exact target instruction trace, architecture events, and
ordered loads/stores. `services.json` records every software thread boundary.
The known IOSub physical segment `3a0004000 + 1400000` remains a physical
address/length interface inherited from the completed producer; no VA exists.

The next dependency is native kernel_task and its VM/locking lifecycle. This
path stops at its first read and does not replay the previous failing mapping
allocator/VM cases. A future real map will be consumed by AVD's store at
`896470c`, map getter at `8964740`, then the provider+10 mapped-base producer.
The previous native receiver, allocation and publication Frames remain in the
source checkpoints. `resumption-contract.json` states the missing inputs.

Run only this new consumer:

```
python -B research/avd/registry_memory_consumer.py
```
