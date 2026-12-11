# Same H11 Bus: complete initializer collection batch

`Q/ane-driver-collections/independent-checks.json` is PASS for **3,621 new
target instruction counts in115 saved phases**. This batch completes the
original initializer8eb1308: its real guard comparison and RETAB execute,
returning to8eb3168, then the original MOV sets X0 to the same H11 driver.
The retained Frame is **PC8eb316c, SP753d30, X0=490000**. The next original
instruction is `BL8eb1904 initializeANESoCConfig`. Config has not entered.
Accepted parent349/8447/1095/338069 inputs execute zero times; the independent
checker executes zero guest instructions.

## Actual class and object producers

The exact `ane-driver-array/current.json.gz` Bus/Frame resumes at85be02c.
New static constructors execute on separate fresh helper stacks, registering
in the parent Bus's already target-produced preModLoad context. That context
and class-pointer buffer are reused as current Bus state; no preModLoad or
old constructor input is replayed and no foreign metadata RAM is imported.

| Class | Metadata | Full static entry | Derived vptr publisher | Size/count |
|---|---|---|---|---|
| OSSet | aba1918 |85bdc08 |85bdc84 |32B /4 instances |
| OSOrderedSet |aba18a0 |85b950c |85b9550 |72B /2 instances |

Both original base constructors857d86c produce24B expansion objects,
superclass/name/classSize/counter fields, then publish the class in the real
stalled class array. Its count advances1→3; the original OSArray class at
index0 is retained. OSCollection's existing functional count advances2→4.
OSArray's actual instance count advances1→19 across the18 new array objects.
`source.json` records each actual `__mod_init_func` fixup targeting its static
constructor; this describes static registration, not a live boot observation.

The original initializer now actually constructs all requested collections:

| Driver field(s) | Actual result |
|---|---|
|34f8,458,460,4d8 |OSSet capacities1,255,10,255, each with a new real OSArray |
|470,478,488,490,4b0,4b8,4c8,4d0 |OSArray capacities100,10,16,16,100,10,16,16 |
|3508,3510,3518,3520,498 |five new capacity1 arrays |
|e158 |new capacity128 array |
|4e0 |OSOrderedSetc9f000, capacity128, orderingNULL |
|34e0 |OSOrderedSetcac000, capacity128, actual signed callback8eb18f0 |
|438 |new256B request bufferca9000, actual flag bit4 at+c0 |
|4e8 |new24B typed backingcb1000, actual field stores at8eb1830..1838 |

All24 collection object bodies and all20 collection backing buffers are
new current-Bus allocations. OSSet members are produced by original
OSSet::initWithCapacity→OSArray::withCapacity. Both full original
OSOrderedSet::withCapacity/initWithCapacity calls execute. The ordering
function token is produced by actual `8eb168c PACIA`, using the unified IA
key and type modifierbcad; the callback body is not invoked.

The new original request-buffer allocation method8027030 also executes.
Every driver pointer is stored by its own original caller instruction;
the remaining initializer flags, limits, masks and zero ranges are then
produced through its full original suffix. Actual accounting deltas are
**9552 container bytes and992 object bytes**. H11 driver490000 keeps its
constructed vptr, registry and provider4b0000; all earlier pending helper
Frames/stacks and persistent provider-write provenance remain available.

## Typed inputs and finite service scope

OSOrderedSet reads its actual typed declaration at7ae4e60. Source fields
are flags61,size48. The last H11 backing reads declaration7c2cb30.
Each is a new input to the existing original compiler-declaration parser
872ee28, using the already produced current-Bus DLUT. Their complete
persistent RAM independently matches the existing sep_views C reference.
Runtime zone/stats are absent; actual802711c allocator Frames are retained
before exact-size fresh allocation-return services unwind the real epilogue.

The accepted parent's explicit gIOKitDebug kIOTracking branch is retained.
OSSet's original branch skips zone creation; its fresh zone-slot null
declaration is admitted at the real missing read under that policy.
Native policy remains unknown at the parent's preserved
`ane-driver-array/phase-010.json.gz`8582e9c Frame. Each new kalloc dependency
is executed to its genuine missing heap/type configuration before the
existing bounded exact-size return ABI supplies new zero storage.

Both new metadata constructors use the real existing stalled context.
postModLoad/class dictionary/SMR registration and native zone initialization
remain external lifecycle inputs. The result is the completed initializer
on the explicitly named functional ABI branch, ready for same-Bus config.

Public source models: fixed XNUxnu-10063.141.1
`libkern/c++/{OSSet,OSArray,OSOrderedSet,OSMetaClass}.cpp`.

## Independent checks and recovery

The sibling C model compares every byte of both40B metadata objects and
24B expansions, preserves the pre-existing context/classes and checks their
new entries/counts; compares all4 OSSet,18 OSArray,2 OSOrderedSet objects,
all backing bytes and the256B/24B helper allocations; and compares the
**entire e380B H11 driver** against an independent readable recovered-store
model. PACDA/PACIA, exact accounting, actual writer PCs, full call order,
original KC words, native allocator/typed stops and exact restore pass.

The original initializer's full return also matches its retained callee-saved
stack slots for X19..X29 and SP+ a0. Parent init/DeviceTree/array helper stacks
and provider bytes are unchanged. These checks execute no guest instructions.

```python
import driver_collections
saved, state, frame, code = driver_collections.restore(
    Q/'ane-driver-collections/current.json.gz')
# Exact retained Bus/provenance, pc=B+8eb316c; original BL8eb1904 is pending.
```

`metadata-OSSet.json.gz` and `metadata-OSOrderedSet.json.gz` save constructor
return Frames plus their pending original consumer. Every numbered phase
contains full incoming/outgoing Frame/RAM and ordered reads/writes.
`source.json` and `target.asm` preserve the new original words and loader
fixups. `latest.log`, `check.log`, `independent-checks.json` hold the result.

WSL Codex-AppleResearch/user researcher/repository cwd:

```text
/home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/driver_collections.py --kernel ../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload --q <Q> --output <Q>/ane-driver-collections
/home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/driver_collections_check.py --kernel ../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload --q <Q> --output <Q>/ane-driver-collections
```

Next work is the original8eb316c config call on this completed driver
lifecycle, using its current provider/registry and the retained functional
metadata/allocator inputs. The next native dependency will be saved at its
actual instruction rather than substituting a completed config result.
