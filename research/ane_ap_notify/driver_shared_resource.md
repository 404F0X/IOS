# AP shared resource factory

Experiment: bind the complete21G93 `[8EA7410,8EA7A60)` factory to a readable C
implementation, retaining IOSurface/VM/IOVM methods as actual strict callees.
New finite function/interior ABIs exercise entry, wrapper allocation boundary,
surface creation boundary, CPU map boundary, empty/resource cleanup, and record
copy/publication. Expected: original words and C have identical persistent
ordered effects and precise missing inputs. An allocator/map return or callee
write receipt is never supplied. Original targets precede every C comparison.

Correction to the earlier static summary: `8EA78E4 MOV W2,#0x48` copies
**0x48=72 bytes**. Offsets10/18/20/28 respectively carry device address,
descriptor, CPU map object and CPU VA. `8EA7928` publishes the record pointer.
The wrapper is retained by the actual collection method after publication.

The full entry consumes X0..X7 and original stack arguments at caller SP+0/8.
Interior entries consume explicitly saved live registers and the already
allocated0x100-byte frame, as new independent software component ABIs. Those
inputs provide neither a native allocation history nor a map-success service.
No RAM/PAC/context is restored from the existing AP start or firmware Bus.
The AP native865E3B8/kernel_task stop remains external to this experiment.

`driver_shared_resource_reference` uses mapper_bus read/write and explicit
PAuth/invoke callbacks. Invoke carries real call SP, defined argument mask,
callee and return PC; caller-saved unneeded registers are outside this function
ABI. The wrapper8EA7A60 and IOSurface getterA1739E4 are direct target algorithms.
The72-byte memcpy path retains the actual overlapping head/middle/tail stores.
All unimplemented IOSurface creation/prepare, IOVM, CPU VM, collection and
tracing/logging lifecycle operations are strict invokes. Missing RAM/PAC stops
retain the exact instruction and prior effects. Failure cleanup implements the
original release/complete/map-release order through the same strict interface.

Finite PAuth uses the existing QARMA5/base/VA48 algorithm and AP LAB APIA key,
with a separately declared new finite APDA data-key input, recorded in
source.json. It is not the live unified AP Bus's APDA bank. PACIBSP/RETAB are an opaque function-return ABI;
native return signing/control registers are not supplied. Data-pointer AUTDA,
XPACD and combined IA authentication use the actual target sites and explicit
keys. No uninitialized native vtable is fabricated to obtain callee success.

Eight new original-word ABIs and eight independent C executions PASS under
`Q/ane-driver-shared-resource/checks.json`,180 retired original instructions:

| Scope | Exact retained boundary |
|---|---|
| Complete factory entry | actual84197D8 tracing callee, with full64-bit length argument |
| Wrapper constructor |8EA7A78 reads unproduced metadata vptrACBA178 |
| Independent post-wrapper |actual8EA4DBC IOSurface creation, masked32-bit allocation size |
| Empty cleanup |actual84197D8 trace after original cleanup tests |
| Nonempty cleanup |8EA767C reads the actual resource object's missing vptr |
| CPU mapping prefix |8EA783C reads the descriptor's missing vptr; no VA supplied |
|72-byte copy/publication |8EA7928 publishes computed authenticated backing; strict collection vptr read8EA7940 |
|72-byte alias/publication |copy is skipped by actual comparison; same real publication and strict collection read |

The copy scope predicts every byte of the72-byte record, ordered overlapping
memcpy writes, full nonstack RAM, and all four data-auth/strip operations.
High64-bit device-address/CPU-pointer/length values survive unchanged. The
alias ABI explicitly includes the escaping stack record in its72-byte check.
Function/interior ABI covers persistent effects and defined pending arguments;
private prologue/epilogue stack Frame equality is not claimed.

The first raw capture classified three unmapped callee instruction fetches as
data writes. Those immutable raw targets are retained. Separate C-directory
`*-fetch-classification.json` receipts prove the actual BL word/target/LR and
reclassify only that host-adapter error to a pending callee. The checker used
the saved raw state; original instructions were not replayed. Future captures
handle UC_MEM_FETCH_UNMAPPED explicitly.

Commands from R with the existing WSL researcher venv:

```text
python -B research/ane_ap_notify/driver_shared_resource.py
python -B research/ane_ap_notify/driver_shared_resource_check.py
```

Inputs/source/experiment and all original targets were saved before C; each C
output was saved before comparison. The checker reuses saved C outputs/checks.
Old handshake/constructor/runtime inputs, live hardware observations,
allocation/map success returns and callee-write playback all total0.

Integration passes this same Bus, its own explicit PAC callback and actual
callee implementations to `driver_shared_resource_reference`. The next native
dependencies are trace84197D8, initialized wrapper metadataACBA178, complete
IOSurface builder8EA4DBC, mapper/stock358/368 and CPU VM. No85ECCDC call is
reached by the new checked inputs; the typed allocator frontend can be linked
when the real metadata allocator dispatch reaches it. A native complete
factory return and shared-memory allocation remain pending.
