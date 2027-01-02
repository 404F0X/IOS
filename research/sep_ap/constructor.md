# Actual ASC constructor inheritance on raw storage

`Q/sep-asc-constructor/checks.json`: **PASS**, 159 target words bound and
211 newly executed original instructions. Native/raw comparison checks
complete GPR/SIMD/flags/SP/PC, complete RAM and ordered memory accesses.
Independent readable C checks persistent RAM, ordered accesses and every
vptr PACDA operation for the three construction paths. The allocator-entry
prefix has no persistent effects and is checked as such. Existing ASC and
ANE cases are not rerun or imported as RAM/PAC state.

Target source is the21G93 KC at
`P/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload`.
`source.json`, `target.asm` and `map/source-receipt.json` retain actual
machine bytes. The existing ANE provider-construction implementation and
its confirmed metaclass gaps are reused as semantic references, not as a
prepared recipient Bus. The new native map uses the recovered generic R77
translator with a local PACDA case and separate GPR pair accesses.

## Complete non-allocating constructor

An explicit post-allocation ABI supplies **0x1a8 bytes** at450000, initialized
to CC, and a private writable stack740000..747fff. No vptr/refcount/successful
constructor output is supplied. IB and DA are explicitly named software
LAB key inputs; these are not native device keys. The actual84-instruction
constructor call chain returns normally:

```text
ASCWrapV6SEP 884b198
  → ASCWrapV6 8849f70
    → AppleA7IOP 884caf0
      → AppleIOP 8851310
        → IOSlaveProcessor a143ad0
          → IOService 86194c4
```

During unwind, **six real PACDA/STR pairs** overwrite the same object's
vptr in this order:

| Target PACDA / STR | Actual vtable |
|---|---|
| 86194e4 / 86194e8 | K+7ad4058, IOService |
| a143af4 / a143af8 | K+7e98b18, IOSlaveProcessor |
| 8851334 / 8851338 | K+7b1e430, AppleIOP |
| 884cb14 / 884cb18 | K+7b1cf38, AppleA7IOP |
| 8849f94 / 8849f98 | K+7b1ad28, ASCWrapV6 |
| 884b1bc / 884b1c0 | K+7b1b4b8, ASCWrapV6SEP |

Each modifier is `(object & 0000ffffffffffff) | cda1000000000000`.
The final token authenticates under this same component's DA key to the
actual ASCWrapV6SEP vtable. The object refcount at+8 becomes1. Target also
initializes AppleIOP queue fields+90/+98, AppleA7IOP byte+133, and ASCWrapV6
fields+178/+190/+198/+19c/+1a0. Other storage remains CC; in particular
register-base+100, lock+d0 and workloop+f0 are not constructor outputs.

## Actual allocation caller and metaclass dependency

The separate real MetaClass allocator entry884b290 executes its prologue,
then makes the real typed allocation request at884b2ac:
`8581240(type=K+7b1bc68, size=1a8)`. This eight-instruction prefix is saved
at the unimplemented allocator entry with its real stack/PAC Frame.

An explicitly separate **post-allocation raw-storage ABI** resumes at
884b2b0 with X0=450000 and that real caller stack. The pending allocation
has not returned; its original Frame is retained in the new checkpoint.
The target constructs the inherited object and publishes the final vptr
at884b2dc, then executes real `OSMetaClass::instanceConstructed`857ee2c.
Its88-instruction prefix stops at **857ee38 LDADD**, missing4-byte
`ASCWrapV6SEP MetaClass+24 = K+ac845a4`. No atomic increment or destination
register commit occurs. The wrapper remains unreturned.

The direct constructor does not call instanceConstructed; the allocation
wrapper does. Therefore the complete direct object constructor and the
incomplete allocation/metaclass lifecycle are distinct target facts.

## Separate genuine static metaclass lifecycle

The actual static initializer begins **884b4fc**. Address884b4f8 is the
preceding register-read leaf's RET, even though an earlier static-evidence
window included that address. Native instructions at4fc produce arguments:
meta=`K+ac84580`, name=`K+70ff04c`, super=`K+ac84558`, class size1a8,
then call real `OSMetaClass`857d86c.

This independent lifecycle owns only the actual cold0x28-byte metaclass
BSS, confirmed as zero storage from the target image. Target PACDA/STR
publishes the base OSMetaClass vptr; target stores class size1a8, initial
instance count0 and superclass pointer. The31-instruction prefix then
stops **857d8bc**, reading missing type-view flags at **K+7ae47c8** before
the ExpansionData allocator8027108. The static constructor has not returned.
The partially initialized metaclass is not transplanted into the instance
fork to bypass this missing lifecycle.

Public XNU semantic references are `libkern/c++/OSMetaClass.cpp`,
`libkern/c++/OSObject.cpp`, and `iokit/Kernel/IOService.cpp`. Field offsets,
vtable constants and exact stores come from the target instructions.

## Interfaces and retained outputs

`constructor.Architecture(state, sites, keys)` extends the existing
software return-PAC backend with target PACDA, using the recipient's own
DA/IB keys. It does not import another Bus's tokens, memory or keys.
`constructor.Bus(state)` preserves strict missing bytes and permits the
first read of the real LDADD to fail without pretending that atomic
completed. `constructor.readable(...)` is the independent bounded C model
using this check's explicit LAB profile.

The native map is `Q/sep-asc-constructor/map/map.so`. The four compressed
checkpoints contain the fully returned raw-storage object, pending actual
allocation request, unreturned instanceConstructed Frame and unreturned
static metaclass Frame. Their memory traces preserve actual vptr writes
and untouched bytes. Provider start, memory mapping and native device
activation remain later lifecycle stages.

From R with the existing WSL venv:

```sh
python research/sep_ap/constructor_check.py --q "$Q"
```

The first attempt failed compilation on C misleading-indentation warnings,
before target execution. After formatting those two statements, the single
new execution completed all four paths. No completed path was rerun.
