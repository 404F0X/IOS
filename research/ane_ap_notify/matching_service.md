# Target 861f9f4 is IOService::nameMatching

KC21G93, base `fffffe0000000000`; offsets below are relative to that base.
The complete function `[861f9f4,861fb20)` is
`IOService::nameMatching(const char *, OSDictionary *)`, returning an
**OSDictionary**, with **IONameMatch -> OSSymbol("AppleT8132ANEHAL")**.

This follows both sides of the actual key global:

| Target original code | Meaning |
|---|---|
| 861fa08 BL 85c191c | OSSymbol::withCString(input C string) |
| 861fa14 CBZ X20,861fa8c | NULL table: allocate dictionary |
| 861fa94..fab4 | dictionary MetaClass allocation dispatch |
| 861fadc MOV W1,2; 861fae8 BLRAA | actual initWithCapacity(2) |
| 861fa1c LDR X1,[aba2c60] | matching key global |
| 861fa48 BLRAA dictionary+f0 | setObject(key, symbol) |
| 861fa70 BLRAA symbol+28 | release local value reference |
| 861fa7c..fa88 | return dictionary, original stack/PAC return |
| 861a2f8..a300 | real IOService::initialize key call with literal70a9679 |
| 861a308 STR X0,[aba2c60] | actual key global publisher |

Literal70a9679 is `IONameMatch`. The preceding initializer publishes the
different `IOProviderClass` literal70a965d at **aba2758**, writer861a2f4.
`api-evidence.json` saves these original words and exact identities.
Public pinned source counterparts are
`P/sources/xnu-xnu-10063.141.1/iokit/Kernel/IOService.cpp` (initialize:458..459,
nameMatching:6767..6811), `IOKitKeys.h:89..90`, `OSSymbol.cpp:438..515`,
and `OSDictionary.cpp` initWithCapacity/withCapacity/setObject/getObject.

## New complete factory and consumer execution

**922 original A64 instructions** execute on a new, initially empty component
Bus. Prior files supply method code and the strict PAC-capable executor only;
no old AVD/ANE/registry Frame, RAM or successful result is restored.
`Q/ane-matching-service/experiment.json` records the hypothesis/ABIs before run.

The original factory makes its value symbol and initializes a new dictionary,
then actually stops at the absent key read861fa1c. The real initialize key
producer is executed in this same Bus, producing an independent NoCopy symbol
and storing it into aba2c60. Resuming the saved factory Frame performs actual
setObject, collection retain and local symbol release, then returns dictionary
a00000. Actual dictionary getObject returns a20000. An authenticated virtual
getCStringNoCopy call returns its actual copied string buffer a40000.
Actual same-value setObject executes replacement retains/releases; a second
actual lookup still returns a20000. Independent C checks all following fields.

| Object | Actual produced fields |
|---|---|
| Dictionary a00000, 40 bytes | true vptr7a912d0; refs+8=1, stamp+c=2, options+10=0, count+14=1, capacity+18=2, increment+1c=2 |
| Dictionary storage | authenticated pointer+20 -> a30000; actual slot0=(a10000,a20000); remaining slot zero |
| Key symbol a10000, 32 bytes | true vptr7a92ad0; packed refs+8=10002; packed length/flags+c=30003 (12 incl.NUL, NoCopy+Hashed); authenticated string+10 ->70a9679 |
| Value symbol a20000, 32 bytes | true vptr7a92ad0; packed refs+8=10001; packed length/flags+c=44002 (17 incl.NUL, Hashed); authenticated string+10 ->a40000 |
| Copied string a40000 | fresh zero17-byte allocation; **real memcpy7fc0a50** copies16 original literal bytes, preserving zero NUL |

Addresses, offsets and packed fields above are hexadecimal; byte sizes and
stated character lengths are decimal. One dictionary entry owns
both key and value via the actual collection retain rules. The factory's
temporary value reference has been released; the dictionary stays caller-owned.

## Explicit functional services and retained native boundaries

`services.json` records each service. The following are component ABIs:

* Bounded strnlen over only the exact target literal bytes.
* Empty finite local intern lookup and finite local insertion. Native find is
  executed to its original guard read85c0858, then software guard
  ab4d000=`c0dec0dec0dec0de` permits reaching the real TPIDR_EL1/SMR stop85c08ec.
* Native RORGN classification globals remain missing. Explicit nonpermanent
  policy selects the copied withCString branch and nonpermanent NoCopy key.
* Native symbol metaclass dispatch and zone7a92a78 remain missing. Fresh zeroed
  32-byte symbol allocations feed the **actual constructor**, which signs and
  writes the vptr. Detached class counteraba198c starts1 after its strict read.
* Native dictionary metaclass dispatch/cache7a91428 remains missing. Fresh
  zeroed40-byte allocation feeds its **actual constructor**; counteraba1744
  starts1 after the strict read. No metaclass vptr or parent link is filled.
* Real typed allocator Frames stop at8026c78 (string view7ad5e74) and8026c88
  (dictionary metadata7aef4f8). Finite kalloc returns requested zeroed17/32-byte
  buffers; real caller stores, pointer PAC and memcpy execute.
* Native insert first stops at zone read85c0be4. Explicit post-zone-logging ABI
  executes the actual Hashed flag writer through TPIDR_EL1 stop85c0c18; finite
  local insertion then returns to the original symbol caller. The local pool
  contains exactly the two produced text/symbol pairs, without native pool RAM.
* Fresh detached container-byte accounting aba38b8 starts0 after strict
  OSCONTAINER_ACCUMSIZE read8588f6c; actual LDADD produces32 bytes.

The global key's native missing Frame is
`native-global-key-publication-stop.json`; every native allocator, intern,
policy, metaclass, and counter stop has a numbered or named full JSON Frame/RAM.
`completed-matching-dictionary.json` contains the returned factory Frame,
complete final component RAM, provenance and finite pool. Per-stage JSONs
preserve exact instruction traces, architecture events and ordered accesses.
Object/storage/string `.bin` files and `target-bindings.json` make the result
directly reusable for another explicitly bounded component.

Next dependencies are native zone/typed allocator/metaclass and intern
thread/SMR/pool lifecycle. ANE's original driver+388 publication remains the
accepted upstream caller; its live receiver is outside this fresh factory
component. All prior169/739/1194 paths remain unexecuted in this experiment.

## Unified AP factory API

The original run above retains its historical AVD LAB profile. The new
`matching_service_unified.py/.md` reconstructs every object under ANE's exact
APIA/APIB/APDA profile on the caller's mutable memory dictionary, before the
actual caller publishes driver+388. Use its `create_matching_dictionary`,
`frame_from_ane` and `frame_to_ane` API for integration. No PAC-bearing object
transfer from this historical component is required.

New-profile results live separately in `Q/ane-matching-unified/`: 922 new target
instructions, independent C and constructor-PAC audit PASS, actual return to
8eb228c with original SP/X19..X29. The original922/169 artifacts remain intact.

Run with the existing WSL Unicorn/Capstone venv:

```
python -B research/ane_ap_notify/matching_service.py
```
