# Relocated workspace with actual MMU and PAuth

The explicit-image-base workspace API covers SPTM `73878..73914` at
`FFFFFE0018684000`. It runs the existing real required-property body twice,
publishes workspace bounds, runs the real rebased bzero body and publishes
`5B820`, `594E8`, `59AF0`. The enclosing main-function boundary is `73914`;
`returned` remains zero at this internal boundary.

`Q/sptm-boot-workspace-relocated/mmu/checks.json` records two passing cases:

| New function ABI | New original words | Ordered accesses | Result |
| --- | ---: | ---: | --- |
| Source21 BootKC-rs, explicit DC ZVA policy | 15,876 | 245,810 | `FFFFFE00186F7914` |
| Unknown DC ZVA policy | 512 | 167 | strict3 at `FFFFFE00186EFA24`, word `D50B7423` |

The first case executes 18 real PAuth actions and 3,838 DC ZVA instructions;
the second executes 17 PAuth actions before the unknown DC boundary. Both
match every ordered VA/PA access, translation path, architecture event,
standard PAuth key and all 315,348 bytes of mutable physical overlays.
Successful callee services are zero. Total newly executed words: **16,388**.

The actual original execution restores its own saved MMU/full438 ancestor.
The common 32,234 original ancestor words are reused by CPU, bound-word and
complete ordered-read proof. C independently recomputes the ancestor in its
own backing and CPU domain, including its own page tables and PAuth keys.
The CPU maps physical memory only and translates high virtual addresses with
its actual generated tables. Original output RAM and Frame are comparison
outputs; the C path consumes raw inputs.

## Input and output ownership

`Q/sptm-loader-plan/large-prefix.json` supplies the explicitly labelled
source21 loader allocation and raw `BootKC-rs=(30058F4000,3C000)` pair.
The pinned public m1n1 `_write_boot_args` formula gives physical base
`3000000000`, virtual base `FFFFFE0010000000`; the SPTM image consequently
has actual base `FFFFFE0018684000`. The fixture declares copied virt/phys
fields as function inputs. Full BootArgs writer/copy and the enclosing main
caller are separate producers.

The raw ADT memory-map node is encoded at reserved BootArgs PA+1000, its
query-region wrapper at PA+2000. Pointers use the corresponding actual high
VA aliases (`FFFFFE001FFFD000` and `FFFFFE001FFFE000`); only physical backing
is installed. Globals `586F8` and `589A0` explicitly describe this function
ABI query environment. They are caller inputs here. The original
`DeviceTree.j717ap.im4p.payload` template has no `BootKC-rs` property.

The exact 3C000-byte workspace backing and all five output slots start as
raw A5. The producer computes start `FFFFFE00158F4000`, usable start
`FFFFFE00158F8000`, end `FFFFFE0015930000`, clears the entire raw range and
publishes the workspace pointers. The unknown-policy case preserves earlier
bounds publications and the real vector stores before its first DC ZVA.
Native finalDT, loader handoff and main-caller continuity remain upstream.

## APIs

- `vm_sptm_boot_workspace_at_reference(bus,image_base,entry,x,sp,ret,profile,invoke,opaque,result)`;
  linked-base `vm_sptm_boot_workspace_reference` remains available.
- `vm_sptm_bzero_at_reference` has the same explicit-base argument placement;
  entries `6DCB4`, `6DCBC` and `6B9E0` retain their actual veneer behavior.
- Profile7 retains inactive PAuth. Profile8 requests action17 PACIBSP with
  raw LR and `*out=SP`; action18 RETAB receives the actual signed LR and
  `*out=SP`, returning the authenticated branch PC. Bzero is a leaf and keeps
  its signed LR in a register. ADT helpers save and reload their signed LR
  through this Bus stack.
- Bzero action10 at `6BA24` requests DC ZVA for its actual operand. Unknown
  policy returns strict3; callback output2 identifies missing 64-byte backing.
  The positive test explicitly uses the existing CPU's DCZID=4 and EL1 policy.
- Checker exports `Result`, `build(out)`, `bind(c)`, `fixture(cpu=True)`,
  `declare_inputs(k,c,cpu=True)`, `abi(c)`, `mmu_original`, `mmu_reference`.
  `declare_inputs` describes the software helper ABI after the independent
  ancestor; a real main continuation must retain its own DT/caller inputs.
  The reusable execution harness is `sptm_memmove_relocated_check.py`.

The new original targets were saved before either C run under
`mmu/MMU-source21-*/target.json.gz`; their raw inputs and bound source words
are beside them. C snapshots, outputs, differences and build log are in
`mmu/C`. The checker has a read-only `--standalone-diagnostic` option for the
retained earlier MMU-off 0-word/5-word failures. Its execution path uses only
the actual MMU ancestor. Capstone fp/lr and indexed strcmp address annotations
were corrected against bound instructions before the passing targets were
saved; the CPU PA remains checked against actual table translation.

Run in the existing WSL venv:

```
python -u -B research/vm_bootstrap/sptm_boot_workspace_relocated_check.py
```

Default output is `Q/sptm-boot-workspace-relocated/mmu` (G-backed junction).
Saved targets and C results are reused. The older linked workspace scopes
were not executed again. `Q` is
`C:/Users/Color_Fox/apple-research-generated/20261210`.

## Defined state at the main continuation

`vm_sptm_boot_workspace_state_at_reference` adds the exact successful73914
continuation state without changing the existing ABI. It exports X0, X8,
X19, X21..26 as defined by this block, and carries X20/X27..29 only when the
caller marked them known. SP is preserved. X30 remains unknown because
bzero returns with its authenticated signed LR; raw738F4 is not that value.
No NZCV or SIMD result is supplied. A strict stop leaves the state mask zero.

`sptm_main_workspace_check.py --abi-state` passed against the saved15876-word
original target. Its independent C recomputed the MMU/full438/workspace,
matched all prior RAM/accesses/PAuth plus all13 exported GPRs and SP/PC.
The original guest executed zero additional words for this state-API check.
The new evidence is `Q/sptm-main-workspace/abi-state/checks.json`.

## Continuous main caller

The default `sptm_main_workspace_check.py` now connects the actual main
caller, retaining its existing initialized DT wrapper and memory-map node.
Its raw software ADT adds the unchanged21 source-loader memory-map pairs
plus64-byte random-seed and128-byte cl4-entropy values. The original source
ADT publisher and the independent C publisher each rebuild that tree.
No helper-ABI query globals or register values are installed at the join.

New DT, first-entropy and main-tail producer targets are compared against
their frozen C snapshots in the same C run. Actual736F4 then follows the
missing-ASMB path into73878, resolves BootKC-rs twice, derives the workspace
from the copied BootArgs fields, clears3C000 bytes and publishes its pointers.
The real internal boundary is `FFFFFE00186F7914`. This same-main scope has
**17,790 original words**,246,278 ordered accesses,319,609 mutable physical
bytes,82 PAuth actions and3,838 explicit DC ZVA operations. All match the
independent C result, including the13 known GPRs and SP/PC.

The first trace adapter stopped at724CC because it only accepted an X3 byte
index. The saved43-word checkpoint was resumed using the established general
indexed-address annotation; actual CPU PA is still checked against its own
tables. The passing target executed17,747 additional words and reran zero of
those43 retired words. The failed adapter and its correction remain saved.

Evidence is `Q/sptm-main-workspace/same-main/{target.json.gz,C-v1/checks.json}`.
`composed_reference(c,stages,out,continuation=...)` exposes the same live Bus,
Reader, CPU, workspace result/state and collectors to the next consumer.
This continuous software-main result retains the native runtime-DT/BootArgs
input gap documented in STATE.md.
