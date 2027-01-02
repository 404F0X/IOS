# Fresh H11 Bus: DeviceTree plane producer and path consumer

`Q/ane-driver-device-tree/independent-checks.json` is PASS for 8,447 new
target instruction counts in 318 saved phases. The accepted parent 1,095
start and 338,069 init inputs execute zero times. The new checker executes
zero guest instructions.

The exact parent is `ane-driver-start/current-start.json.gz`: the existing
H11 object is `490000`, provider `4b0000`, actual provider publication is
retained at driver+1f0, and the pending initializer starts at `B+8eb1388`.
All objects, constructors, parser, dictionary operations and consumers below
use this one RAM dictionary and the unified APIA/APIB/APDA profile. `B` is
`fffffe0000000000`. Target words come from the 21G93 kernel payload.

## Actual producer and results

`IODeviceTreeAlloc` enters at `85ef82c`; its original `85ef88c BL85fdd6c`
executes the entire makePlane method. Five new OSSymbol objects and their
fresh copied buffers hold `IODeviceTree`, `IODeviceTreeParentLinks`,
`IODeviceTreeChildLinks`, `IODeviceTreeName`, `IODeviceTreeLocation`.
The inline plane constructor produces its own PACDA vptr, refcount and
class count, and `85fe04c/050/054` publish those five symbol fields.

The missing global registry is produced by the complete original
`IORegistryEntry::initialize` entry `85fd9c8..85fdd4c`, on a separate helper
stack while the makePlane Frame is retained. Actual attr/group/rwlock
initializers, CASA/CASL operations, root constructor, registry init,
dictionary constructors/init, setName and setProperty execute. Outputs are:

| Object/field | Result | Actual publisher |
|---|---:|---|
| gRegistryRoot `[abf7c18]` | `c10000` | `85fdb6c` |
| gIORegistryPlanes `[abf7c20]` | dictionary `c11000` | `85fdc04` |
| root expansion ID | `100000100` | increment from declared `1000000ff` |
| root registry dictionary | `IOName -> Root` | real setName/setObject |
| root property dictionary | `IORegistryPlanes -> c11000` | real setProperty/setObject |
| plane `c0b000` | five keys; vptr `c5f1fe0007a93d68` | original inline ctor/stores |
| planes dictionary entry | `IODeviceTree -> c0b000` | makePlane real setObject |
| gIODTPlane `[aba4208]` | `c0b000` | **`85ef894 STR x0,[x27,#208]`** |

`gIODTPlane` is absent initially. Only the exact destination storage is
admitted at the original STR; the pointer is produced by makePlane.
`published-plane.json.gz` saves the still-pending IODeviceTreeAlloc Frame at
`85ef898` and the original H11 consumer Frame. IODeviceTreeAlloc has not
imported dtTop or returned. This independent function-entry ABI starts with
an unused dtTop argument0, retained in X20; continuing its importer requires
the actual parsed/read-only DT input and its correct source identity.

The original `8eb1388` Frame then resumes, reads the published plane, and
executes `IORegistryEntry::fromPath` four times for `/arm-io/ane0`..`ane3`.
This branch uses the newly initialized **empty registry relationship state**:
all four return NULL. Actual `8eb13bc` writes fallback count1 to driver+e148;
the subsequent recovered prefix writes driver+3554, +355c, +3564, +468, +3578.
Execution reaches the next real allocation request `8eb13f4 BL8583200`
(`OSArray::withCapacity(1)`) and stops at **`858321c` reading absent metaclass
`aba1680`**. X24=0, X25=4, SP=753c70; driver+3500 remains unproduced. Start
and initializer have not returned, and config has not been entered.

## Explicit services and strict native Frames

The unchanged nested `construct` function from
`matching_service.create_factory_component` is extracted as pure code.
No previous matching factory or its RAM runs. It executes the actual fresh
OSSymbol/OSDictionary constructors. Existing parent DLUT storage is reused;
two new compiler declarations (plane `7ae55a0`, root `7ae5560`) each execute
the actual 73-instruction parser. Its full persistent RAM agrees with the
existing independent `sep_views` C implementation. Runtime zone/stats remain
absent; new zero allocation-return storage is supplied at the actual native
allocator epilogues. Fresh buffers and lock storage are current-Bus outputs.
Missing instance counters retain the reused helper's explicit detached
existing-class count1 ABI; actual target LDADD instructions update them.

Native symbol lookup is retained at `85c08ec MRS TPIDR_EL1`. Native insert
retains missing zone/hash state `7a92a78` and SMR MRS; a finite local intern
table provides the enclosing function-return ABI. No native pool/seed/meta
RAM is imported. Separate original hashed-flag instructions execute.

Registry native rwlocks stop at `802dc28/802dcd4 MRS TPIDR_EL1`; actual unlock
code is followed through available callees to `8726fac`, missing runtime
policy byte `7ad6468`. Saved native Frames precede explicit detached
single-thread lock method services. Group/recursive-lock initialization uses
the already declared software thread record, new local group-ID2, default
attr policy0 and real structure stores. Detached tracing is explicitly0.

At `85fb184`, OSDictionary's native superclass field `[aba1730]` is absent.
A **finite class-lineage value ABI** supplies OSCollection to the original
comparison at `85fb17c`, based on public `OSDictionary.h:119`; it writes no
metaclass RAM. The native Frame remains saved. The inPlane iterator's native
allocation dispatch at `85f8b40` is retained, then its explicit allocation
failure return is consumed by the original code. Thus the functional root
helper includes these named services; the native metadata lifecycle remains
pending. This is a detached fresh-registry function ABI, not native boot
ordering or an imported live DeviceTree.

Public source reference: fixed local XNU `xnu-10063.141.1`,
`iokit/Kernel/IORegistryEntry.cpp:140..179,201..256,759..788,1089..1127` and
`iokit/Kernel/IODeviceTreeSupport.cpp:132`.

## Recovery and checks

```python
import driver_device_tree as dt
saved, state, frame, code = dt.restore(Q/'ane-driver-device-tree/current.json.gz')
# Same retained Bus, current pc=B+0x858321c, original words; no services/replay.
# Independent pending producer Frame:
published, _, importer_frame = dt.load(Q/'ane-driver-device-tree/published-plane.json.gz')
```

`registry-initialized.json.gz` retains the root helper return and pending
makePlane Frame. Every numbered phase retains incoming/outgoing full Frame,
RAM, actual read/write sequence and persistent written-byte provenance.
`source.json` holds original KC words and actual immutable/PAC fixup inputs;
`target.asm` contains every new bound method, including native probes.

The new C model compares every byte of all13 new symbols, the64B plane,
root/expansion, three dictionary objects and real entries, and the entire
H11 driver. It checks PACDA independently, four actual path calls/returns,
original publisher PCs/call order, exact KC words, retained parent init
stack/provider, strict absent zone/metadata and exact restore. The checker
does not execute target instructions.

Commands (WSL `Codex-AppleResearch`, user `researcher`, repository cwd):

```text
/home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/driver_device_tree.py --kernel ../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload --artifacts ../recovered-artifacts --q <Q> --output <Q>/ane-driver-device-tree
/home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/driver_device_tree_check.py --kernel ../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload --q <Q> --output <Q>/ane-driver-device-tree
```

Next functional input is the actual OSArray metadata/allocator path at
`858321c`; the alternate importer continuation needs dtTop plus the original
IODeviceTreeAlloc key/import lifecycle. Live `/arm-io/ane*` registry objects
have not been constructed from the archived firmware DT.
