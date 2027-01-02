# CPU caller consumption on the reset-produced physical machine

`Q/ane-mmu-runtime-cpu/independent-checks.json` is **PASS: 129 new original
instructions**, in three stages of **48 / 57 / 24** instructions. The target
lift and Unicorn agree on full GPR/SIMD/SP/PC/NZCV, complete physical RAM and
ordered committed write bytes. Parent reset/runtime and classifier replay: **0**.

The input is the completed
`ane-mmu-runtime-boot/processor-610f0300-cluster-1/actual-processor-identification.json.gz`
branch at its real caller return `95204`. `--midr` and `--mpidr` are required,
have no defaults, and must exactly match its saved architecture inputs:
**610f0300 / 10000**, explicitly non-native function-ABI parameters. The
preserved classifier output is **part=3, selector=22**. This continuation never
executes `95344..95430` and never copies its result into the independent main
runtime `95354` native MIDR stop.

## Actual new consumption

1. `95204` loads selector22 from its own stack, follows `95284→9531c`, copies
   the four-byte patchbay frequency into its stack local, and completes the
   real `951c0` caller at **94a10**, SP=`ea9d0`. The admitted unpatched file
   template has frequency0; the target skips `MSR CNTFRQ_EL0` at `95338`.
   Implementation-defined CPU registers remain unread on this selected path.
2. The original runtime caller executes `94a10..94a54`, copies its two existing
   file patchbay parameters to stack+38/+30, and consumes their zero addresses
   through the real conditional selects. It produces **X25=53f50** (BSS byte
   count) and **X26=4b8180** (linked BSS start), ending at `94a58` before the
   original complete BSS initializer call. These are new target register outputs.
3. The original `BL95c0` and its real memset wrapper execute. The first BSS
   clear reaches **93560: STNP X1,X1,[X0]**, with X0=`4b8180`, X1=0,
   X2=`53f50`. This instruction stops before its first committed byte because
   writable physical backing at `data_delta+4b8180` is absent. The real
   same-machine tables already translate this VA successfully; backing remains
   unknown. Final SP/FP=`ea9a0`, LR=`95e8`.

The only new code admissions are target original words `95300..95344` and
`9600..9644`, which complete the caller and BSS method bindings. Their code
pages use the same original backing and actual parent translation tables.
No new physical data or MMIO input is admitted. The complete 32KiB parent
tables remain identical. Parent source CodeBase/DataDelta and physical file
admission ranges are retained; complete RAM/architecture/Frame come from the
selected child checkpoint, rather than another machine's memory.

## Independent model and saved results

`mmu_runtime_cpu.c` consumes the already saved part/selector as inputs. It
independently models the selected caller epilogue, memcpy's persistent frame
saves, zero frequency branch, runtime parameter copies, BSS conditional selects,
and both BSS initializer/memset frame saves. It compares the full **64KiB stack
at each of three stages**, recovered caller PC/SP/FP/LR, BSS outputs and the
complete resulting physical RAM. The final failed BSS store contributes no
bytes. GCC compiles with `-Wall -Wextra -Werror`; the model never calls or
reimplements the MIDR classifier.

The checker also verifies CLI-versus-saved CPU input mismatch rejection without
guest execution, all three unchanged table buffers, the untouched native MIDR
stop, no new MMIO writes, and exact physical-machine restoration.

```text
wsl -d Codex-AppleResearch -u researcher -- /home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/mmu_runtime_cpu.py --midr 0x610f0300 --mpidr 0x10000
wsl -d Codex-AppleResearch -u researcher -- /home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/mmu_runtime_cpu_check.py
```

`actual-cpu-caller-consumes-classification.json.gz` preserves the completed CPU
initializer return; `actual-runtime-consumes-cpu-return-and-BSS-layout.json.gz`
preserves the actual BSS argument producer before its call. The final strict
state is `checkpoint.json.gz` and `actual-runtime-first-new-input.json.gz`.
Their companion target/PC files contain the complete new original-word runs.

```python
saved, bus, architecture, frame, native = mmu_runtime_cpu.restore_checkpoint(
    payload, artifact_root, Q / "ane-mmu-runtime-cpu")
# Optional stage="actual-cpu-caller-consumes-classification" or the other epochs.
```

Restoration executes zero guest instructions and retains physical backing,
CodeBase/DataDelta, page tables, file-data admissions, architecture inputs,
banked SP state, MMIO history and the exact pending Frame. The next input is
the loader's writable BSS backing at physical `4b8180` in this software layout.
That input has not been supplied, so BSS initialization and the original
runtime caller remain pending.
