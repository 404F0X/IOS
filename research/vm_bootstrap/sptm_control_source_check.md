# Optional post-guard control source and direct checks

```python
from sptm_control_source import ControlSource
controls = ControlSource(existing_source, output / "control-source-v1")
result = controls.call(existing_runtime, register="AGTCNTRDIR_EL1", value=3)
snapshot = controls.state()
```

`call` returns `completed`, `result`, `events` and `pending`; `is_read=True`
selects the original read. `state()` returns a flat register-name/value dict
without actor, path, handle or completion metadata. The caller owns the Source
CPU and RuntimeArchInputs objects throughout.

Scope is exactly 14 independent original shadow entries: `AGTCNTRDIR_EL1`,
`AGTCNTRDIR_EL12`; CTRR C/D and CTXR A/B/C/D `CTL_EL1`; ACC CTRR C/D and ACC CTXR
A/B/C/D `CTL_EL2`. Each entry is matched from the actual raw MRS/MSR word in
`sptm_post_guard.c` to its pinned `src/cpu_regs.h` encoding. The builder verifies
that neither original dispatch function contains a special case for these
names. They use the extracted original default at `src/hv/hv_sprr.c:1791`.

The separate sidecar calls original `adapter_guest_shadow` on the borrowed CPU;
it neither prepares nor initializes the instance. The build includes original
`emit_c(masked_ranges=True)` and invokes `existing_source.enable_masked` with
the newly compiled sidecar path. Thus subsequent existing `guest_masked` calls
use the same real handle through that sidecar, including the original range
mask/alias behavior. Existing methods and cache libraries are retained.

Builds use pinned primary sources in
`recovered-artifacts/runs/sptm-ctrr-control-source` and copies of existing offline
auxiliaries in `Q/sptm-entry-sprr-source/source`. Generated C, original extraction
receipts, exact adapter/module generator snapshots and compiler output live in
the supplied directory. A changed generator requires a fresh output directory.

The new direct check is `python -B research/vm_bootstrap/sptm_control_source_check.py`.
Results are stored in `Q/sptm-control-source/source-original.json` and
`checks.json`; `sidecar-v1/control-source-extractions.json` records exact register
encodings and their post-guard sites. This scope writes/reads the first two
independent slots on two handles and reads the twelve actual control initial
values through their original handler. Source initial values are software model
values from `sprr_init_cpu`; native register values remain unknown.

The direct run returned `PASS_CONTROL_SOURCE`, with all 16 checks passing.
