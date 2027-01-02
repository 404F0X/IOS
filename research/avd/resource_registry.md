# AVD resource key and registry continuation

Result: **218 original A64 instructions in the saved successful paths; PASS**. The fresh-allocation / finite-pool branch produced a real target OSSymbol object, the original global writer stored its pointer, and the exact previous DT caller consumed that pointer. The next native stop is the missing registry receiver. Public source is the existing local pin `P/sources/xnu-xnu-10063.141.1`; all code bytes come from the existing target kernel payload. Applicable implementation: T8132 21G93/21G101 AP.

## Actual owner and produced data

`IOService.cpp:451 IOService::initialize()` owns `:510 gIODeviceMemoryKey = OSSymbol::withCStringNoCopy("IODeviceMemory")`. Its target function boundaries are `861a2a0..861b510` (LC_FUNCTION_STARTS); the relevant actual sequence is:

```text
861a574 ADRP X0,70a3000
861a578 ADD X0,X0,68d
861a57c BL 85c17b0                  OSSymbol::withCStringNoCopy
861a580 ADRP X8,aba2000
861a584 STR X0,[X8,3d0]             gIODeviceMemoryKey
```

The native lookup `85c0828` receives pool `abf7878`, literal `70a368d`, length14. On the inherited functional guard it performs the real short-string copy, then stops before `MRS TPIDR_EL1@85c08ec`. Native symbol allocation separately stops reading zone `7a92a78@85bfea0`; native insertion stops on the same zone at `85c0be4`, and a separately marked post-zone-log component executes the Hashed flag writer before stopping at `MRS TPIDR_EL1@85c0c18`. Thread/SMR/lock inputs remain absent.

The functional branch's new symbol is `620000`, 32 zero-allocated bytes, whose dynamic class is authenticated by the original constructor and metadata:

| Field | Actual result | Target writer |
|---|---|---|
| vptr +0 | signed target `7a92ad0` | `85bfeb8..85bfed0` |
| refcount +8 | 1 | `85bfeb0..85bfeb4` |
| packed length/flags +c | `0003c003` (length15 including NUL; NoCopy+Hashed) | `85c18a8..18b0`, `85c0bf0..bfc` |
| string +10 | authenticated pointer to immutable `70a368d` | `85c18b4..18d4` |
| SMR chain +18 | initial zero, no native chain published | new allocation ABI |
| gIODeviceMemoryKey@aba23d0 | `620000` | **real STR@861a584** |

`7a92ad0+38` fixup targets actual getMetaClass `85bfe60`, returning `aba1968`. Target metaclass initialization `85c0394..03c0` names OSSymbol and declares size20. The actual virtual getCStringNoCopy callsite `867b1ac..1d0` authenticates `+a8/div2987 -> 85be548`; that getter authenticates the target-produced string pointer with `+10/div1f0e` and returns `70a368d` in 18 instructions. The independent readable C source model matches all32 object bytes.

## Service/allocation ABI boundaries

- New private stack `766000..766fff`, caller SP766e00, separate constructor SP766b00, canonical component return7fff9a00. Inherited software PAC keys are used by the existing executors.
- Read-only bounded strnlen service computes14 directly from the exact target literal, limit3fffe. It returns to the real symbol caller. The previously accepted strlen implementation case is not replayed.
- Finite empty-pool find service returns MISS. Native find retains its own TPIDR/SMR stop. The real caller subsequently reaches missing native read-only-region configuration `7a92e04@85c1824`.
- Explicit post-permanence-classification component enters `85c1830` and produces nonpermanent W21=0. Native policy/frame remains retained; no target policy globals are synthesized.
- Fresh symbol32-byte zero allocation is a new precondition. The native zone method remains paused. Actual inline constructor writes vptr/refcount; a separate component metaclass accounting cell `aba198c` starts1 and real LDADD makes2. Native metaclass count history remains absent.
- Finite insert service owns exactly the local host mapping `{"IODeviceMemory":620000}` recorded in `services.json`. The actual target Hashed flag writer ran in its named post-zone-log component. This service completes a software table insertion and returns to **the saved actual NoCopy caller**, which performs the actual symbol return and global store. No native pool buckets, zone, thread state or locks are supplied.

The first implementation attempt placed the separate constructor at the caller's SP and overwrote its saved return slot. The final branch uses constructor SP766b00; completed stages are restored from their saved writes when unchanged. `results.json` counts the successful saved path, excluding that discarded attempt.

## Actual DT and registry boundaries

Restore the previously accepted Frame unchanged at `85f4418`, on the same new branch Bus. Its actual LDR reads `620000` from the target-written global; **PC85f441c** then stops reading `[X20=0]`. Populated array remains X22=`5d0000`, count/capacity1, child=`5b0000`. The original key-missing checkpoint remains in `preserved-native-publication-stop.json`.

The actual IORegistryEntry base setProperty method is bound by authenticated slot `+b8/div4578`, e.g. fixup `7a94768 -> 85fb120`. An independent method ABI invokes this actual body with X0=0 (missing receiver), X1=produced symbol, X2=produced array. It executes the real collection cast/getMetaClass and stops at **85fb184 reading missing parent-metaclass link aba1690**. This component has not dispatched through a native receiver. Once class ancestry is available, the method reaches inPlane, the registry property lock via receiver+10, and its actual dictionary via receiver+20; source `IORegistryEntry.cpp:759..780` specifies that lifecycle.

Registry publication remains pending. Next concrete inputs are the native IORegistry receiver/lifecycle and collection metaclass ancestry. Full native key production also needs zone, accounting, thread/SMR and intern-pool initialization. No registry success result was supplied.

## Saved artifacts and command

Under `Q/avd-resource-registry/`:

- `experiment.json`: hypotheses/ABIs written before the new paths.
- `native-find-thread-smr-stop.json`, `native-symbol-zone-stop.json`, `native-pool-insert-zone-stop.json`, `actual-symbol-hashed-flag-to-lock-stop.json`: strict native preinstruction Frames, full RAM and write order.
- `actual-nocopy-symbol-fields.json`, `actual-symbol-return-and-global-store.json`: actual producer and global publication sequence.
- `actual-dt-key-consumer-registry-stop.json`, **`publication-continuation.json`**: pending real DT Frame and full same-component RAM. The latter also includes the subsequently materialized symbol getter binding and completed consumer's own stack writes.
- `actual-registry-setproperty-entry.json`: actual base method and missing ancestry read.
- `actual-symbol-virtual-string-consumer.json`, `symbol-object.bin`, `services.json`, `target-bindings.json`, `results.json`: original getter execution, typed object, service provenance and checks.

Every execution checkpoint includes incoming/output Frame, sparse memory, original instruction trace, architecture events, ordered accesses and component ABI. Saved successful new stages are reused; old295/1073/594/191/etc cases are not invoked.

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -B research/avd/resource_registry.py
```

Source counterparts: `IOService.cpp:451,510`; `OSSymbol.cpp:199 findSymbol`, `:244..263 insertSymbol`, `:493..529 withCStringNoCopy`; `IORegistryEntry.cpp:759..780 setProperty`. Source and target binding receipts are kept in `target-bindings.json` and this document; existing accepted outputs remain their own evidence.
