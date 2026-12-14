# Fixed m1n1 GXF stored-register extension

`SourceSPRR.enable_gxf_stored(out: Path)` builds an explicit offline extension
and attaches it to the existing nonterminal software-cold handle. It returns a
receipt with `completed`, the unchanged handle, original field offsets and the
new library path. It creates neither a Source CPU nor a host register bank.

Use the existing caller-owned `RuntimeArchInputs`:

```python
source.enable_gxf_stored(output / "gxf-stored-source-v1")
write = source.call("guest_gxf_stored", runtime,
                    register="GXF_ENTER_EL1", value=entry)
read = source.call("guest_gxf_stored", runtime,
                   register="GXF_ABORT_EL1", is_read=True)
snapshot = source.gxf_stored_state()
```

The only admitted registers are `GXF_ENTER_EL1` and `GXF_ABORT_EL1`. The compiled
switch contains the original pinned `VREG_STORED` macro and its original cases
at `src/hv/hv_sprr.c:1439` and `:1638`. They read/write the independent
`hv_sprr_cpu.gxf_enter` and `.gxf_abort` fields. `GXF_CONFIG_EL1` continues through
the existing MMU register handler. The default emitted source, operation paths
and `state()` shape retain their existing behavior; the new build flag defaults
to false. `gxf_stored_state()` is a separate actor/path/handle-free snapshot.

Offline dependencies are the pinned primary files in
`recovered-artifacts/runs/sptm-ctrr-control-source` and the already archived
auxiliary sources in `Q/sptm-entry-sprr-source/source`. Existing default
`Q/sptm-entry-sprr-source/source_adapter.so` supplies the handles in the direct
check. The extension compiles in the selected output directory with `cc`.

Run the new direct scope using the existing WSL environment:

```text
python -B research/vm_bootstrap/sptm_gxf_stored_source_check.py
```

Results go to `Q/sptm-gxf-stored-source`: `source-original.json` holds the two
independent handle write/read records and native-unknown behavior; `checks.json`
reports their comparisons. `stored-v1` contains the generated C, build receipt,
extraction receipt and generator snapshot. A saved raw result is reused by
subsequent check invocations.

The direct run returned `PASS_GXF_STORED_SOURCE`: all 21 checks passed, covering
both original fields, full-width writes/reads, handle isolation, unchanged
default snapshots and unknown native context.

`genter-original-extracts.c.txt` and `genter-extractability.json` archive the
original `hv_gxf_genter`, `hv_sprr_switch_world` and `sprr_switch_mmu` bodies and
dependencies. GENTER still needs a real context/dispatch bridge, SP1 projection
and the source world-switch dependencies. The existing MMU-on `hv_sprr_build`
boundary remains unavailable. This extension exposes no GENTER operation.
