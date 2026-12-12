# Actual same-main workspace to range/order

The actual main continuation now reaches the range/order validator at73914 using its produced registers, query globals, stack, page tables, keys and workspace. `range_abi.x={}` and `range_blocks=[]`; no caller-register override, helper fixture query global or workspace pointer is installed. C invokes the existing `vm_sptm_boot_range_order_at_reference` directly on the parent composition's `workspace_bus` and produced `workspace_state`.

`Q/sptm-main-range-order/C-v1/checks.json` reports **PASS_SAME_MAIN_RANGE_ORDER**:

- 4,354 newly executed original words, 903 ordered accesses and146 actual PAuth actions.
- All319,609 mutable physical bytes, ordered access values, VA/PA paths, architecture events and standard keys agree with the independent C composition.
- All13 defined entry registers and actual SP/PC match the original's own predecessor: X0, X8 and X19..X29.
- Source21 accepts four image pairs, then absent optional AuxKC-ro produces NULL. The actual `73AA0 LDR X8,[X0]` faults on its unmapped VA0; C reaches the same strict1 PC/address/width. No target callee service is substituted.

## Lineage and new scope

The raw case equals `Q/sptm-main-workspace/same-main/input.json.gz` before adding only the new bound code ranges and output label. It includes the previously declared software chosen tree, source21 committed memory-map fields, random-seed and cl4-entropy. Native finalDT/live loader admission remains unresolved.

Original-only reconstruction reads the saved `producer/prefix/original-full-input.json.gz` and `original-parent.json.gz`. It replays every ordered access of the existing914-word entropy tail from its own RAM. Then every fetch and ordered access of the existing17,790-word actual ASMB/workspace continuation is proven against that recipient's raw bytes, real VA/PA paths and keys. The latter proof includes246,278 accesses and488 reads; all final mutable bytes match. No predecessor original words are executed again. See `tail-read-proof.json` and `main-workspace-read-proof.json`.

Only the new range target is executed and saved before C. `mainws.composed_reference(...,continuation=run)` independently reconstructs the entire raw-input producer lineage, then passes its actual workspace state directly to the validator. The continuation slices the existing parent's collectors; the parent result snapshot remains intact. Original target RAM/Frame/key outputs are comparison data.

The existing relocated range driver records an actual Unicorn translation exception at the bound NULL load after proving the TTBR0 walk has no entry. Original and C strict status, PC, address and width agree; their diagnostic reason strings retain their separate producer origins. No faulting instruction output is consumed.

## Reuse

New files: `sptm_main_range_order_check.py` and this document. The checker exports `fixture`, `read_parent`, `build`, `reference`, `find_result` and `compare`. Shared parent, workspace and range implementations are unchanged by this scope.

From the repository in the existing WSL environment:

```sh
/home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_main_range_order_check.py
```

Results and build snapshots are at the G-backed `Q/sptm-main-range-order` junction. The next real source dependency is the missing AuxKC property; the previously isolated disabled-Aux TrustCache/A00 control was not repeated in this actual-main scope.
