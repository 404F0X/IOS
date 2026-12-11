# Same H11 Bus: OSArray metadata producer and original allocation consumer

`Q/ane-driver-array/independent-checks.json` is PASS: **349 new original-word
instruction counts,22 saved phases**, followed by independent C and original
KC-word checks. Accepted parent8447/1095/338069 inputs execute zero times.
The new checker also executes zero guest instructions.

## Original publisher and completed functional chain

The source is the21G93 kernel payload. `B=fffffe0000000000`.
The actual kernel `__DATA_CONST,__mod_init_func` field **`B+79c4020`** has a
fixup targeting **`B+8582e64`**, the OSArray static constructor. This is the
static initialization source, not an observation of live boot execution.
The constructor passes `X0=aba1680`, `X1=709ccb3` (`OSArray`),
`X2=aba1940` (OSCollection), `W3=28` to actual base constructor857d86c.
Its own derived PACDA-vptr publication is **8582ee4**, to metadataaba1680.

The exact saved `ane-driver-device-tree/current.json.gz` Bus/Frame is restored
at858321c. A separate helper stack executes real `preModLoad@857e6b4`,
publishes `sStalled[abf75b0]=c40000`, allocates the new80B classes bufferc41000
and initializes count0/capacity10. The full static constructor then executes;
its actual base constructor allocates24B expansionc43000, sets superclass,
name, size40 and counter0, and publishes this metadata into classes[0],count1.
The derived constructor signs and writes its own vptr
`c188fe0007a90d68`. `constructed-metadata.json.gz` retains its full return.

The original858321c Frame resumes on that same Bus. Its real virtual
MetaClass::alloc dispatch reaches8582924. Original instructions allocate
40B **OSArrayc44000**, write refcount1/vptr`85c7fe0007a90c18`, and increment
the actual metadata instance counter0→1. Original initWithCapacity(1)
allocates and zeros8B backingc45000, writes count0/capacity1/increment1 and
the PACDA ArrayPtrType token `856b000000c45000` (modifier diversityfeb9).
The complete original withCapacity returns through85832b0 to8eb13f8;
that **original STR publishes driver+3500=c44000**.

The next actual caller request is `8eb1400 BL85be010`,
OSSet::withCapacity(1). It stops at **`85be02c`, reading absent metaclass
`aba1918`**, SP753c70. Driver+34f8 remains unproduced. H11 identity490000,
provider4b0000, original plane objects, pending IODeviceTreeAlloc stack and
earlier init stack are retained. Initializer/start have not returned and
config has not been called.

## Explicit inputs and native boundaries

The new metadata starts from its own fresh40B declaration storage before
any OSArray instance. No other Bus's metadata/context/zone RAM is imported.
The actual preModLoad lock read at857e6d0 is saved inphase000; an explicit
serialized class-load critical-section ABI continues at857e6ec. `OSArray`'s
existing literal is the finite module label, not an observed native kext ID.
Actual native StalledData allocator stop802760c is saved inphase001. Existing
bounded zero allocation-return contracts resume the real allocator epilogues.

The metadata expansion typed declaration7ae47a0 is a new input to the actual
73-instruction compiler-declaration parser, using the already produced parent
DLUT. Its full persistent RAM agrees with the existing sep_views C reference.
Native zone/stats remain absent, with the actual802711c Frame saved inphase009.
Exact-size kalloc entry Frames are separately executed to real missing
heap/config fields (phases004,015,019) before the finite return ABI.

**Native gIOKitDebug is unknown.** Phase010 saves the actual8582e9c read of
`ab3f41a`, with that byte still absent. The functional branch explicitly
supplies byte40, selecting `kIOTracking=00400000` at gIOKitDebug+2.
Public `OSMetaClass.cpp:642..654` specifies that this branch skips private
zone creation. `IOKitDebug.h:85` defines the bit. The fresh class-zone slot's
cold null declaration is admitted only at the later8582938 read; no zone
pointer or successful zone_create result is supplied. Original code chooses
its kalloc fallback. The native nontracking zone_create path remains pending
from phase010.

The first OSArray instance propagates its count into OSCollection. The
saved native85829ac read lacks superclass counteraba1964; the same explicit
existing-class count1 ABI used by the earlier constructors is applied here,
and original LDADD changes it to2. OSCollection's full metadata is still an
external dependency. Actual preModLoad registration is complete for this
one class; **postModLoad/class dictionary/SMR lifecycle remains pending**.
This result is the named functional static-constructor/allocation branch.

## Existing target DT name and fallback scope

The saved parsed result
`Q/device-readonly-21G93-20261210T213116Z/device-tree-topology.json:1466`
contains exactly `/Root/device-tree/arm-io/ane`, classAppleARMIODevice, and
contains no `/arm-io/ane0`..`ane3` entries. The previously parsed firmware
template at `research/ane_sender/program_surface.md:97` likewise identifies
`/device-tree/arm-io/ane`, compatible`ane,t8132exclave`.
`dt-naming.json` records only those existing parsed records; it imports no
registry RAM and runs no device operation.

The four-NULL/count1 result in the accepted parent belongs to its **fresh
empty registry relationships**. Actual target naming is`ane`. Target-topology
path lookup requires constructing/importing the actual DT relations with
the proper plane/root alias and resolve the driver's numbered path policy.
No`ane`→`ane0` rewrite is applied.

## Recovery and execution

```python
import driver_array
saved, state, frame, code = driver_array.restore(Q/'ane-driver-array/current.json.gz')
# Exact retained RAM/written-byte provenance; pc=B+85be02c.
# This restores original code only; finite services do not execute on restore.
```

`premodload.json.gz`, `constructed-metadata.json.gz`, numbered phase
checkpoints and `current.json.gz` preserve complete Frames/RAM/read-write
sequences. `source.json` records original words, loader fixup source, static
constructor and metadata writer. The sibling C model compares all40B
metadata,32B context,80B class array,24B expansion,40B OSArray,8B buffer,
entire driver and exact accounting deltas. It checks PACDA, actual publishers,
return order, strict missing native inputs and exact restoration.

Commands, WSL Codex-AppleResearch/user researcher/repository cwd:

```text
/home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/driver_array.py --kernel ../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload --q <Q> --output <Q>/ane-driver-array
/home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/driver_array_check.py --kernel ../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload --q <Q> --output <Q>/ane-driver-array
```

Complete outputs: `latest.log`, `check.log`, `independent-checks.json`.
Next functional producer is OSSet metadataaba1918; native policy and complete
class registration use the preserved earlier Frames.
