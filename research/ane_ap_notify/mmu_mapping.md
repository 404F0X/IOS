# RTKit boot mapping calls and table backing

`Q/ane-mmu-mapping/checks.json`: **59,577 new original instructions, PASS**.
This continues the accepted40-bit root function component. It executes the
actual two mapping calls and their complete table-allocation/mapping helpers;
the parent root input is not rerun. It retains native SCTLR and AT fault epochs
before enabling a separately declared local translation input.

## Actual producers and result

The original `94c24..94cac` prefix selects arena `f8000` and the target
file-backed240-page capacity, publishes base/capacity/used and the address
offset, and leaves the parent root stack intact on an independent helper stack.
It then stops at **94cb0 MRS X10,SCTLR_EL1**. This read remains unresolved.

The mapping caller is a new explicit function-segment ABI at `94ce0`, using
the required X21/X23/X24 values produced by that same-Bus prefix. The accepted
root already exists. This component does not claim execution of the intervening
native SCTLR branch or a complete boot sequence.

| Actual call | Range before page rounding | Page count | Flags | Return |
|---|---|---:|---|---|
|94d54→95e20 |0..d1d68 |53 |12d |94d58 |
|94d68→95e20 |d4000..50c0d0 |271 |11b |94d6c |

Real `95dc4` calls allocate two16KiB table pages at **f8000/fc000**. Raw backing
is admitted only after each actual allocation reaches its first missing store;
`9637c` writes every descriptor. No allocation-return service is used.
Root entry0 becomes **f8403**, and the first middle-table entry becomes
**fc403**. Unmapped leaf entries retain their actual invalid descriptor format.
The final324 mapped pages carry the two distinct target-produced access/execute
attribute patterns. The allocator used count is2, the critical word returns0,
and DAIF remains the declared software80 state.

The independent readable C model checks the complete16-entry root and both
2048-entry child tables after each mapping call: **4112 descriptors**, including
all unmapped entries. Caller argument counts independently match the rounded
source symbol ranges. Original-word execution compares full GPR/SIMD/SP/PC/NZCV,
defined RAM, ordered writes and the architecture-operation sequence.

## Native translation and the software input

Creating a child table invokes `967d0` to translate its virtual address before
publishing its physical descriptor. The first native call stops at
**967e8 AT S1E1R,X8**, X8=`f8000`; the initialized child exists while root entry0
is still invalid. `native-table-AT.json.gz` preserves that exact RAM and Frame.

The subsequent software branch explicitly declares identity physical backing
for **allocated, fully initialized table pages inside this arena only** and
PAR non-address fields0. It derives each result from the supplied table-backing
relation and checks the allocation bound and complete page bytes. Other VAs
continue to require input. This is a finite function environment, not an
inference that the target device uses identity mapping or a full Arm MMU model.
Original execution consumes the same explicit environment input; independent C
checks the resulting target descriptor contents and allocator state.

Serial DSB/ISB and TLBI operate on this component's synchronous RAM/no-cached-
translation model and are recorded in order. The current component stops before
TTBR installation: **94d6c** precedes the real `94d70 MSR TTBR0_EL1`.
Live TCR, the earlier boot translation regime and physical backing remain
required before this can become a native boot/MMU continuation. The existing
native configuration at `967e8`, VA=`38000`, is a different saved component;
none of this Bus's RAM or successful translation results are inserted into it.

This batch executes flags12d/11b and these two ranges. Other flag combinations,
larger layouts and mapping-error branches remain outside its executed coverage.

## Reproduction and recovery

Existing WSL venv, repository root:

```sh
/home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/mmu_mapping.py
/home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/mmu_mapping_check.py
```

The first command runs only changed/new inputs; `--resume` accepts an unfinished
strict result and loads its accepted phases and saved target execution instead
of replaying them. Completed PASS inputs are not automatically rerun.

`restore_checkpoint(payload,artifact_root,directory,native_frame=None)` returns
`(saved,bus,architecture,frame,engine)`. Native names `native_SCTLR` and
`native_table_AT` select their own complete RAM, stack and architecture epoch.
The host-only checker restores current164084B, native SCTLR131296B and native
AT147700B, guest execution0. Native PAR is still absent in both fault epochs.
Generated map C/source and all checkpoints are retained; shared libraries can
be rebuilt without running guest instructions.
