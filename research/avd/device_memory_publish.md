# AVD collection publication: experiment hypotheses

Inputs are the already accepted functional subrange checkpoint at PC `85f4544`, child `5b0000`, parent `590000`, and archived J717AP DT scalar cell counts. Existing checks are not rerun.

H1: the exact factory-return Frame executes `MOV X26,X0; CBNZ` to `85f4478`. Its inherited X22 (`7608c0`) is a previous component's range buffer, not a produced array. Preserve this original Frame at the collection boundary; do not interpret that buffer as OSArray.

H2: target OSArray vtable `7a90c18`, getMetaClass `8582724` -> `aba1680`, constructor allocation function `8582924`, initWithCapacity `8581da8`, setObject `8581bb0` -> indexed overload `85819ec`, and ensureCapacity `8582370` implement the pinned public OSArray.cpp. An explicitly separate fresh allocation of 0x28 zero bytes can execute the constructor's postallocation tail. Preserve the native allocator/cache pause before supplying that new component address.

H3: initWithCapacity(1) can complete with an explicit software allocation function ABI: kalloc_ext(type-tag `7aef3c1`, requested 8 bytes, flags `412c4`, no site) returns new 8-byte zero-backed storage and actual-size 8. Preserve its native allocator metadata pause. Separate component accounting cells seed OSArray instance count=1 and container-byte count=0; neither is a native kernel counter. Target code must write the signed storage pointer, capacity, increment and zero count. No element pointer/count is prefilled.

H4: the real DT successor can append the child, perform collection-tagged retain, then release its caller reference. Execute target ensureCapacity(1) separately on this new array to cover its no-growth return. The real append should require no growth because capacity is 1. Its element slot must be written by target STR and count incremented by target code.

H5: the saved Frame lacks DT loop state. A separately named resolver-tail ABI obtains addressCells=2,sizeCells=2,regByteLength=16 from archived DT (one resource); execute original `85f4400..4410` arithmetic to produce cells=4,count=1. A software read-only reg-byte buffer provides only the cursor value, and is not a live OSData/registry object. Substitute only this declared array and scalar loop state into the preserved factory-return successor. Expect the actual publication tail to stop at `85f4418`, missing `gIODeviceMemoryKey@aba23d0`. Registry receiver X20 and native key remain absent; no setProperty success is supplied.

Falsifiers: target fixup/words differ, authentication fails, any undeclared load occurs, array/count/retain differ from source C model, or execution reaches a registry call without a produced key. Save each strict preinstruction Frame and full sparse state.

## Result (new behavior only)

**PASS: 295 original A64 instructions.** `85f4544` advances exactly two instructions to `85f4478`; its preserved X22=`7608c0` is not treated as an OSArray. A named new allocation component then produces array `5d0000` (40 bytes), storage `5e0000` (8 bytes), and the real DT successor appends the already produced child `5b0000`.

| Produced field | Value | Actual writer / consumer |
|---|---:|---|
| signed OSArray vptr | target `7a90c18` | `8582984..858299c` |
| object retain count | 1 | `858297c..8582980` |
| signed storage pointer, +20 | software backing `5e0000` | `8581e04..8581e14` PACDA/STR |
| array count, +14 | 0 -> 1 | init `8581e1c`, append `8581b84..8581b8c` |
| capacity / increment, +18/+1c | 1 / 1 | `8581e1c..8581e2c` |
| collection update stamp, +c | 0 -> 1 | `8581dc0`, `85848ac..85848b4` |
| storage element[0] | `5b0000` | indexed STR `8581b1c` |
| child packed refcount, +8 | 1 -> `10002` -> `10001` | tagged retain CASAL `8580934`, caller release CASAL `85807c4` |
| parent retain count | 2, unchanged | complete parent byte comparison |

Real `OSArray::setObject(object)` at `8581bb0` tail-dispatches authenticated `+f0/div354b` to `85819ec`. The entire selected append path executes, including the indexed storage read/write, `OSCollection::haveUpdated`, authenticated child taggedRetain, and DT caller release through `8580b2c -> 85808c4 -> 8580774`. The separate real `ensureCapacity(1)` no-growth call returns 1 in 11 instructions. The independent readable C branch agrees on all 40 object bytes, the 8-byte slot and packed child refcount.

The target DT scalar calculation `85f4400..4410` executes on archived `addressCells=2,sizeCells=2,regByteLength=16`, producing W27=4,W28=1. This uses the archived DT only for resource count and cursor backing; the child descriptor remains the prior accepted parent+4000/length1400000 functional input. Actual `85f44cc..85f4418` increments the cursor by16, decrements W28 to0, then pauses before reading the missing **gIODeviceMemoryKey@aba23d0** at **PC85f4418**. The pending Frame contains the populated array in X22; X20 remains the missing registry receiver (zero in the inherited component Frame). No property call has run.

## Explicit new component ABI

1. Fresh OSArray address `5d0000`, size28, initial zero bytes, new private stack `765000..765fff` (SP765e00), software return `7fff9900`. Constructor postallocation entry is `858297c`; preceding actual allocator prologue is used for its saved registers. This is an independent allocation precondition.
2. Component instance-accounting cell `aba16a4` starts1 and target LDADD makes2, avoiding the parent-metaclass zero-to-one recursion. Component container-byte cell `aba38b8` starts0 and target LDADD makes8. Native accounting histories remain missing in their saved Frames.
3. Software buffer function at the original `8026c54` call interface accepts X0=`7aef3c1`, X1=8, W2=`412c4`, X3=0 and returns X0=`5e0000`, X1=8 with eight zero-backed bytes. It resumes the saved caller boundary; the separate original allocator Frame remains stopped at its runtime metadata read. Actual init code produces count/capacity/signed storage pointer.
4. Software PAC keys and inherited parent/subrange functional inputs are reused from the accepted checkpoint. New vtable method pointers are materialized from exact format8 authenticated fixups. The constructor itself signs the object vptr, and init signs its storage pointer.
5. Collection continuation sets saved successor X22 to the produced array, X23 to an archived-reg software byte buffer `5f0000`, X27/W28 to the values produced by actual DT arithmetic. The original successor Frame is retained separately. Registry X20 and key are not supplied.

## Preserved strict boundaries and artifacts

All paths below are under `Q/avd-device-memory-publish/`:

- `preserved-factory-return.json`, `real-factory-successor.json`: original input/real successor before collection adaptation.
- `native-array-metaclass-allocation.json`: PC85f43a4, missing live metaclass vptr `aba1680`.
- `native-array-zone-allocation.json`: PC8582938, missing native zone/cache `7a90d50`.
- `fresh-array-constructor-prefix.json`: PC85829ac, missing native instance counter `aba16a4`.
- `native-storage-allocation.json`: PC8026c88, missing runtime typed-view flags `7aef408`.
- `fresh-array-constructor-complete.json`, `fresh-array-init-complete.json`, `actual-capacity-no-growth.json`: completed new components.
- `real-dt-append-and-release.json`: completed actual insertion, storage and retain/release state.
- `pending-device-memory-publication.json`: full reusable sparse Bus, target Frame and strict missing key read.
- `array-object.bin`, `array-storage.bin`, `target-bindings.json`, `results.json`: actual collection bytes, exact original words/fixups and checks.

The accepted native `866c024` allocation stop remains at `Q/avd-subrange-memory/native-allocation-stop.json`; prior native parent/registry/provider/getter Frames remain in their original outputs. The collection above belongs to the explicit fresh-allocation branch. Native property publication now needs the real OSSymbol key producer and an IORegistry receiver/property table lifecycle.

Public implementation correspondence uses local pin `P/sources/xnu-xnu-10063.141.1/libkern/c++/OSArray.cpp`: initWithCapacity 56, ensureCapacity 205, setObject overloads 247/259; `OSCollection.cpp`: init54, haveUpdated66; `OSObject.cpp`: taggedRetain152, taggedRelease163, release234. Target applicability is T8132 21G93/21G101 AP implementation; no firmware or hardware input is introduced.

Run from R:

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -B research/avd/device_memory_publish.py
```

This command executes only the new collection behavior. Accepted reset/IRQ/copy/packet/provider/constructor/segment/subrange cases are read as inputs and are not rerun.

