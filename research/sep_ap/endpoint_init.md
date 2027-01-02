# Endpoint initialization: real superclass and typed heap frontier

`endpoint_init.py`, `.c`, and `_check.py` continue two separate saved SEP
component Frames on their own RAM/PAC contexts. The accepted 457-word registry
map is inherited for return destinations. Only **160 new words** are added;
the two new paths execute **61 instructions**, including their failed reads.
`Q/sep-endpoint-init/checks.json` records both paths PASS against original A64
and independent readable C. No old registry, send, receive or codec cases run.

The hypothesis was that the first unimplemented superclass hides either an
ordinary public IOEventSource initialization dependency or a real typed heap
input. The experiment preserves old object bytes and checks which fields have
an actual semantic producer before allowing new reads.

## Class and implementation boundary

The actual `a144420` superclass implementation belongs to target fileset member
`com.apple.driver.IOSlaveProcessor`, LC_UUID
`54916c622b08345cb2e2b653a1ed1590`, header `K+76fcc40`.
The constructor/metaclass string at `K+76fd245` identifies **IOSlaveEndpoint**.
Its vendor implementation is not in the available public XNU source.

Its real virtual superclass call at `a144468` resolves the image's authenticated
IOEventSource slot to **IOEventSource::init at 8649140**. The target agrees with
public `iokit/Kernel/IOEventSource.cpp:155..181`: assign owner, setAction, enable,
allocate ExpansionData if `reserved` is absent. The public setAction implementation
at lines227..233 releases any previous action block and clears its flag.

New complete target function ranges, all hexadecimal relative to
`K=fffffe0000000000`, are:

| Function | Range | Words |
|---|---|---:|
| IOSlaveEndpoint superclass init | a144420..a1444d4 | 45 |
| IOEventSource::init | 8649140..86491d0 | 36 |
| IOEventSource::setAction | 8649080..86490c8 | 18 |
| OSObject_typed_operator_new | 8581240..85812a4 | 25 |
| kalloc_type_impl_external | 8027108..8027198 | 36 |

## New superclass continuation

Input is the exact stopped Frame/RAM from
`sep-endpoint-registry/true-init-superclass-boundary/checkpoint.json.gz`.
It resumes at `K+a144420`; original signed LR/FP and IA/IB/DA profile are retained.
The target authenticates its real IOEventSource/init and setAction vtable calls.
It **writes object+18 = processor/manager `0x550000` at `K+864915c`**.

After 44 new instructions it stops at `K+8649098`, the real LDRH of
`object+2a` (LAB address `0x51002a`), with `unproduced_object_field`.
Those bytes were A5 writable storage in the earlier component fixture. They
were never declared live action flags or produced by object allocation.
The new read-validity contract leaves every saved RAM byte unchanged and admits
only the earlier explicit vptr/workloop/manager inputs and actual target stores.
It prevents A5 from being interpreted as a valid action-block flag, or a later
A5 reserved pointer from skipping allocation. The real owner write remains.

The constructor chain itself does not clear these fields: the inspected
IOSlaveEndpoint constructor `a14374c` calls IOEventSource constructor `8649820`,
which initializes refcount/vptr. The zero-filled object comes from allocation.
Public `libkern/c++/OSObject.cpp:311..341` shows its typed operator new requesting
`Z_WAITOK_ZERO`; the corresponding actual target requests flags=4.
Thus the next legitimate producer is the real zeroing allocator lifecycle,
not a host write of zero flags/reserved.

## Existing nub allocation continuation

The second input is independently restored from
`sep-endpoint-registry/activate-7-typed-allocation-boundary/checkpoint.json.gz`.
Its two advertised rows, active/version bytes, saved parent frames and consumed
thread sample stay on that original Bus. It resumes the actual
`OSObject_typed_operator_new(view=K+7d00758,size=98)` at `8581240`.

Only the size's low24 declaration bits are exposed from the target image.
The runtime upper8 zone index is unspecified: the target explicitly ANDs it
away at `8581258` before use. This is a recorded finite value projection,
not a cold read of live kt_flags, zone/statistics pointers or heap state.
Public `osfmk/kern/kalloc.c:536..541,886..891` and
`kern/kalloc.h` bind the size/index split and startup update.

After 17 new instructions, the target reaches real `kalloc_type_impl_external`
and stops at **`K+802711c`, LDR zone pointer `[K+7d00758]`**. No live typed-zone
pointer is present. No allocation result, zero-filled object, accounting update,
global endpoint-table entry or registration-success callback is supplied.

The actual IOEventSource ExpansionData path is also bound: view `K+7ae6120`,
live flags read `K+7ae6148` at `86491a0`, then `8027108`. Its runtime flags
remain unavailable. Restoring a typed allocator from a different Bus would not
produce either missing view on these SEP contexts.

## Evidence and interfaces

`checks.json` records full original/map GPR/SP/NZCV/Q, RAM and ordered byte
equality; readable C matches persistent RAM/access order and strict faults.
Checkpoints are `superclass-ioeventsource/checkpoint.json.gz` and
`nub-typed-allocation/checkpoint.json.gz`; parent references are relative.
`restore-checks.json` records zero-instruction Frame/RAM/trace/read-validity and
ordered architecture-sample restoration. The first path retains its new owner
write; the second retains all previously produced catalog state.

```sh
/home/researcher/apple-research/.venv/bin/python -B \
  research/sep_ap/endpoint_init_check.py --q "$Q" --artifacts "$P" \
  --kernel "$P/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload"
```

`prepare(checkpoint, source, artifacts, object_read_contract=...)` restores the
accepted parent input without editing Frame/RAM bytes. `restore(...)` restores
these new checkpoints including semantic read validity. Native hardware access
is absent. Completing AP table publication still requires a real same-context
typed heap/object allocation and the subsequent processor/lock resources.
