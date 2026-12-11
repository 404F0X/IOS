# Fresh registry component for the AVD IODeviceMemory resource

**PASS: 1,194 original A64 instructions in saved successful paths.** A target-constructed concrete receiver, two target-constructed/initialized OSDictionaries, and the actual IORegistryEntry methods now write, read and replace the produced IODeviceMemory property. This is a new fresh-object functional component; the original native receiver and pool/allocation stops remain separate.

## Actual completed behavior

The receiver is a new **IOService carrier `630000`, size0x88 (136 bytes)**, whose inline constructor writes authenticated vptr `7a946b0` and reference count1 (`8616ac8..8616b0c`). We execute **IORegistryEntry::init(OSDictionary*)@85fb490**, with the freshly produced property dictionary as its explicit argument. The additional IOService-specific init method is outside this component; the native AppleARMIODevice remains missing.

Two real OSDictionary constructors (`8589d94..8589ddc`) write vptr `7a912d0`, and full selected `initWithCapacity(4)@8588eec` executions generate count0, capacity/increment4, and authenticated storage pointers. Property dictionary=`640000`, registry dictionary=`641000`; backing buffers=`650000`/`651000`, 64 zero-backed bytes each. The actual init/caller instructions produce all element counts and dictionary pointers; no key/value pair is prefilled.

The actual base init produces:

| Receiver field | Actual value / operation |
|---|---|
| +10 reserved | `660000`, published by STR@85fb4d0 |
| reserved+0 fLock | target-initialized lock `670000`, stored@85fb4dc |
| +20 fPropertyTable | `640000`, published@85fb648 after actual dictionary retain (ref1->2) |
| +18 fRegistryTable | `641000`, published@85fb6e4 after actual init(4) |
| base init return | true at85fb800..80c |

Restore the prior actual DT Frame at85f441c and substitute the **constructed receiver** as the declared component X20. The real authenticated `+b8/div4578` dispatch reaches **IORegistryEntry::setProperty@85fb120**, which dispatches authenticated dictionary `+f0/div8d9e -> OSDictionary::setObject@8588584`. The actual target appends `(key620000,value5d0000)` to its buffer, performs collection-tagged retains, increments count and returns true. The original DT caller then executes its real array release and reaches **85f4470**.

Next, actual **getProperty@85fa8ac -> dictionary getObject@8587dcc** returns `5d0000`. A second actual setProperty with the same key/value runs the existing-key replacement branch (`8588964`), retaining the new value before releasing the old value. A second actual getProperty returns `5d0000` again.

Final fields:

| Field | Result |
|---|---:|
| property dictionary count / capacity | 1 / 4 |
| property dictionary updateStamp | 2 |
| slot0 key / value | `620000` / `5d0000` |
| registry dictionary count | 0 |
| array packed retain count | `10001` |
| symbol packed retain count | `10002` |
| recursive lock owner / recursion depth / mutex state | 0 / 0 / 0 |

The real lock/unlock CASA/CASL and owner/depth stores execute on the fresh lock. The new readable C model independently models first insertion, collection-bucket retains, original caller release, and same-value replacement; its key/value/count/stamp/two packed refcounts match target state. Constructor/field publication and lock balance are directly checked against the new target traces.

## Metaclass and service ABI sources

The OSArray ancestry gap is advanced with **real OSMetaClass constructor code@857d86c**, using upstream arguments from `OSArray.cpp`'s `OSDefineMetaClassAndStructorsWithZone(OSArray,OSCollection)`: X0=`aba1680`, X1=exact target `"OSArray"@709ccb3`, X2=`aba1940`, W3=0x28. **STR@857d8b8 writes parent link `aba1690=aba1940`**. The constructor remains paused before missing native type flags at857d8bc; the subsequent dynamic cast consumes precisely that produced parent field and compares the parent identity. No parent vptr or completed metaclass object is inferred from a fixup address. This constructor prefix also writes its actual +20/+24 class-size/accounting fields; the older component instance-count seed was never native history.

Explicit new ABIs, recorded before execution in `experiment.json`:

1. Fresh zero allocations for carrier0x88, two dictionaries0x28, ExpansionData0x20 and recursive lock0x28; separate software buffers return the requested64 bytes at the real `kalloc_ext@8026c54` interface. The target ctor/init code writes vptrs, counts, capacity, signed backing pointers and receiver fields. Native allocator metadata reads remain stopped.
2. Component metaclass counts start1 for the concrete carrier and dictionary constructors, allowing each actual ctor's accounting LDADD. These are functional counters, with no native accounting-history claim.
3. The recursive lock is **target initialized at85edf60..85edfb4**, on a fresh postallocation object plus software group680000 with group flags/count0. The real initialization writes its type, mutex state, group, owner0 and depth0. Base init receives this actually constructed lock through its lock-allocation function ABI.
4. Software TPIDR_EL1 returns local thread record690000, whose `+4a0` ctid=11 is explicit. Every MRS first saves a strict Frame; the adapter resumes with that software result. All subsequent target CASA/CASL, lock owner/depth updates and releases execute normally. No native thread or hardware register value is imported.
5. Actual inPlane(NULL) executes, including its real shared RW lock call sites. A finite detached-registry RW-lock service handles calls802dcbc/802e72c. The native iterator allocation remains paused at85f8b40 (missing meta vptraba16d0); a separately recorded finite iterator allocation **failure** returnsNULL to the real caller at85f8b64, whose real failure branch returns false and unlocks. There is no fabricated inPlane success or attached-registry state.
6. The optional-name bootstrap global `gIONameKey@aba4298` is an explicit software NULL input, with its native value unresolved outside this branch. Actual base init passes it through the real getProperty(NULL)/dictionary getObject(NULL), which returnsNULL. The accepted IODeviceMemory key remains the already produced typed OSSymbol. No string address is used as a symbol/vptr.
7. Private stack767000..769fff, SP768e00, software return7fff9b00, inherited software PAC keys. An adapter reuses `device_memory_segments.raw_target` and adds only its missing PACDA/AUTIBSP architecture handling; guest code bytes are never patched.

## Preserved native boundaries and continuation

All paths below are under `Q/avd-registry-object/`:

- `preserved-original-registry-stop.json`: original Frame with X20=0, untouched original ancestry/key provenance.
- `actual-array-metaclass-parent-producer.json`: actual parent store and remaining metaclass allocator input.
- `property-dict-native-alloc.json`, `registry-dict-native-alloc.json`, `receiver-native-alloc.json`: original allocator/cache/type metadata reads.
- `native-dictionary-buffer-allocation-stop.json`: actual kalloc metadata read at8026c88 before switching to the software function ABI.
- `native-recursive-lock-group-stop.json`, `native-registry-init-expansion-stop.json`: original group and ExpansionData typed-allocation stops.
- `actual-lock-and-property-dict-publication-0.json`: later native registry-dictionary meta-allocation stop, after real property dictionary publication.
- `actual-dt-property-write-and-release-*.json`: real DT dispatch, inPlane/iterator/RW-lock/thread boundaries, actual insert/retain and caller release.
- `actual-property-read-*.json`, `actual-same-value-replacement-*.json`, `actual-property-read-after-replacement-*.json`: complete target methods with each strict stop and software continuation split explicitly.
- **`completed-registry-component.json`**: reusable same-component full RAM plus the actual DT post-publication Frame at85f4470. It includes subsequent successful read/replacement state, as labelled by the component provenance.
- `services.json`, `target-bindings.json`, `results.json`: ordered service provenance, exact code/fixups, successful-path instruction count and checks.

Each execution checkpoint retains the incoming/output architecture, sparse RAM, ordered reads/writes and original instruction trace. Unchanged successful new stages restore their own recorded writes; old218/295/1073/594/etc cases are not executed. Initial unbound-method/allocator attempts are strict discovery boundaries; the saved successful selected paths total1194 instructions.

Native deployment still needs the actual AppleARMIODevice receiver/init history, completed metaclass/typed allocation/zone state, native thread/lock and iterator/RW-lock lifecycles, and native IOName/intern globals. The produced software component already supports actual property write/read/replacement and is ready for a downstream consumer; mapping/DART remains a separate producer.

Source basis: pinned `iokit/Kernel/IORegistryEntry.cpp:289..345` init, `:759..780` setProperty, `:2616` property table; `libkern/c++/OSDictionary.cpp:84..114` init and its setObject/getObject implementations; `OSObject.cpp` tagged retains/releases. Target implementation applies to T8132 21G93/21G101 AP.

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -B research/avd/registry_object.py
```

