# Same-reset dispatcher + actual C mapper

`Q/ane-mmu-runtime-device-chain/checks.json` is
`PASS_CACHED_DEVICE_DISPATCH_REAL_MAPPER_CHAIN`.

The new C composition starts at the saved99D70 Frame with command1 and
receiver50BED8. It calls the unchanged full dispatcher. Its actual9CD18 invoke
forwards PA501600000/length88000 to **runtime_device_map**, together with this
Bus's own TTBR0/DAIF and memory/architecture callbacks. The mapper computes
VA2E0000000 by querying this Bus's page descriptors and reusing its existing
region; no alias return or target final byte is supplied to the implementation.

Dispatch then executes its own96BE0 publication and96BEC initialized-byte
store. It enters99E60 apply and stops strictly at **99E68**, reading
**VA2E0000040 / PA501600040 / width4 / Device MAIR00**. No Device value is
available. The existing `mmu_runtime_io` routes this request to `port=None`
and raises `missing Device port`, regardless of ordinary physical RAM backing.

## Saved target and comparison

Inputs are the initial Frame/RAM/architecture from
`Q/ane-mmu-runtime-configuration/actual-config-wrapper-before-thread-factory-code-99d70.json.gz`,
then the cached `code-95fb0` continuation. The latter already contains the final
native99E68 strict read. Its complete original native Frame remains in
`input-target.json.gz`; the C model reports semantic return/strict state and
does not manufacture the original scratch-register or stack-save effects.

There are428 cached original instructions, **zero newly executed original
instructions**, zeroUnicorn runs and zero parent replay. The previously passed
mapper two-case and dispatcher35-case checks were not invoked.

Results:

* One real C mapper call; reuse1, allocation0, mapper result2E0000000.
* All **7 ordered nonstack stores** match, including the region reference2,
  returned-VA publication and initialized byte. Dispatch invokes the scalar
  mapper, not its object wrapper, so publication happens once.
* **6,348,464 complete nonstack RAM bytes** equal the actual native final RAM.
* Complete architecture value bank and complete translation domain match the
  cached native final state; the oneDAIFSET action matches its actual site and
  operand. DAIF/PAR/profile derive from this same saved Bus.
* Final dispatcher status1, PC99E68, missing2E0000040/4 matches native.
  Device reads supplied0, Device writes0, alias services0, callee-write replay0.

`experiment.json` and `input-target.json.gz` are saved before execution;
`C-observed.json.gz` contains C result, all final RAM, ordered writes,
architecture bank/domain/actions and the strict Device request before any
assertion. The implementation never reads target final RAM; only assertions do.

## API

`runtime_device_chain(mapper_bus*, registers[31], ttbr0, daif, result*)`
is declared in `mmu_runtime_device_chain.h`. It links the unchanged mapper,
dispatcher and Device leaf as separate translation units. The `mapper_bus`
callbacks retain the caller's opaque context, physical-reader and architecture
operations. The API constructs no CPU bank or peripheral default.

`result.dispatch` retains the full dispatcher outcome; `result.mapper` retains
the internal mapper outcome. If the mapper stops, top-level `stop/missing/
missing_size` expose its internal PC/address/width instead of replacing the
failure with an opaque9CD18 invoke error. Its actual arguments/call PC and
updatedDAIF remain available. A successful mapper's computed return is passed
to dispatch only when its status is0.

Run the new composition only when its behavior changes:

```
.venv/bin/python research/ane_ap_notify/mmu_runtime_device_chain_check.py
```

Remaining input is the actual H16/T8132 ASC Device register/protocol at
PA501600040. The original mapper's documented inventory-exhaustion,
contention, IRQ-hook and mapping-geometry boundaries remain strict. This new
composition does not alter any previously passed implementation.
