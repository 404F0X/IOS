# Same-machine writable BSS and first cache-zero boundary

`Q/ane-mmu-runtime-bss/independent-checks.json` is **PASS for 10 new original
instructions**, followed by the first new implementation boundary at
**93588: DC ZVA,X3**, original word `23740bd5`. Parent/CPU/classifier replay is0.

The exact pending `93560` Frame, RAM, page tables, stack, architecture inputs
and physical-file admissions are restored from `ane-mmu-runtime-cpu` through
its existing restore API. The same restored Bus and original compiled engine
continue; no registry, resource-pool or other bootstrap RAM is imported.
Explicit non-native MIDR=`610f0300` / MPIDR=`10000` remain recorded inputs.

## Writable backing and actual target stores

The actual X26=`4b8180`, X25=`53f50` range exactly matches Mach-O
`__DATA,__zerofill`, S_ZEROFILL flags1, ending at `50c0d0`. Its parent segment
allows writes. Each of the **22 actual 16KiB page fragments** is independently
walked through the same target-produced page tables for write access. Only
those translated physical extents receive fresh raw backing, initially **CC**.
No zero-valued BSS input is supplied and no adjacent file-backed DATA is admitted.
`source.json` records every VA/PA/length, the section and segment declaration.

The original four STNP pairs at `93560/564/568/56c` produce the first **64 zero
bytes**. Original arithmetic sets X3=`4b81c0`, X4=`4b8200`,
X2=`53ed0`, then reaches DC ZVA. The existing instruction engine stops there
with error3/detail=`d50b7423`, before executing that cache-zero operation.
The remaining **343824 BSS bytes retain CC**. BSS clearing has begun and is
not complete; the original loop's next operation remains pending.

The next implementation/input boundary is DC ZVA semantics, including its
cache-zero block geometry and execution conditions. The target loop advances
by64, but no new native CPU register value or cache-operation completion is
provided to execute the pending instruction. This batch stops at that first
new boundary as requested.

## Comparison and restoration

The target is stored first in `actual-BSS-clear-target.json.gz`. The checker
reads that cache and compares only these ten new original instructions with
Unicorn. All GPR/SIMD/SP/PC/NZCV, complete physical RAM and ordered committed
write bytes agree. Independent `mmu_runtime_bss.c`, compiled with
`-Wall -Wextra -Werror`, compares the **complete343888-byte BSS output**, full
physical RAM and every GPR/NZCV against a readable four-store-pair model.
The entire parent32KiB table buffer, original stack, architecture state,
unpatched patchbay and MMIO history remain unchanged.

The later bootstrap/context range at `50bf08` still contains CC raw storage;
its field producers and heap entry have not been reached. No initialized
bootstrap record or heap is reported from these bytes.

```text
wsl -d Codex-AppleResearch -u researcher -- /home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/mmu_runtime_bss.py
wsl -d Codex-AppleResearch -u researcher -- /home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/mmu_runtime_bss_check.py
```

`run.log`, `check.log` and `build-reference.log` retain the execution outputs.
The completed CPU parent is never rerun. `raw-BSS-backing-admitted.json.gz`
preserves the pre-execution poison admission; `checkpoint.json.gz` preserves
the current strict DC ZVA Frame and complete physical RAM.

```python
saved, bus, architecture, frame, native = mmu_runtime_bss.restore_checkpoint(
    payload, artifact_root, Q / "ane-mmu-runtime-bss")
```

Restore executes zero guest instructions and retains CodeBase/DataDelta,
the actual tables, mapped physical backing, banked SP, file-admission history,
explicit software CPU inputs and exact error/detail. Optional `stage` selects
the saved target or poison-admission epoch.
