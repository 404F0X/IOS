# Final ADT data publication after the late-loader producer

`Q/sptm-loader-final-adt/checks.json` is
`PASS_SPTM_LOADER_FINAL_ADT`: four new original-source suffixes match the
independent composition. The positive software case builds and publishes all
3664 ADT bytes at `0x300863c000`. Each case compares the complete 573440-byte
recipient (tail/BootArgs plus DT backing), all raw memory effects, full
retained ADT/private BootArgs, previous late events and final suffix events.
Total compared RAM is 2293760 bytes. The earlier 736-byte BootArgs publication
and its source-produced software top `0x3009080000` survive all four outcomes.

## Actual fixed-source implementation and connection

Pinned m1n1 is `1c6e5d8914628250709350418546f6bdc426f8cd`.
`proxyclient/m1n1/hv/__init__.py`, `HV.start:2327..2330` is the actual inline
implementation: `self.adt.build()`, size message, assertion against
`align(self.u.ba.devtree_size)`, then `iface.writemem(self.adt_base,adt_blob)`.
There is no `_write_adt` method in this pinned proxyclient source.

The original suffix compiles those unchanged AST nodes using the existing
`sptm_adt_source.original_functions()` binding. Its parent is the same
original recipient's saved successful late result at
`Q/sptm-loader-late/software-existing-love-published/source-original.json`.
The exact late raw input is compared with its original saved input before
reuse. Its own retained raw tree reconstructs that original object's data
state. The source's built buffer is saved in each suffix's diagnostic detail.

The independent side starts from the earliest raw source21/tail input,
recomputes tail and late into its own recipient, and invokes existing
`vm_sptm_adt_source_reference` on its own tree. Its oslog/BootArgs dependencies
are the existing independent C components. Original completed tree, RAM,
BootArgs and context are never passed to this side.

This is the explicit `HV.start:2327 final data block` ABI. Between the two
source functions, the following calls remain a connection gap:

| Source | Remaining operation |
| --- | --- |
| `load_macos_sptm:2254..2257` | conditional symbol offset and `_set_rvbars()` |
| `_set_rvbars:1839..1847` | read CPU ADT properties, write secondary RVBARs |
| `start:2315..2319` | disable other iodevs |
| `start:2322`, `map_essential:1532..1647` | PMGR/CPU/RVBAR hook and tracer registration using hardware-tree properties |
| `start:2325`, `pt_update:348..419` | mapping updates and actual TLBI VMALLS12E1IS at 418 |

These inspected bodies have no direct ADT property assignment; their hardware
and mapping state is not executed by this data component. The ABI explicitly
freezes the successful late tree as the final block's input. An intervening
caller edit would be a new input. Every result records the gap and
`continuous_loader_complete=false`.

The final assertion reads **original host `u.ba.devtree_size`**, not private
`tba.devtree_size`. It is a separate explicit input, with absence preserved.
The output address comes from this recipient's own late `adt_base` producer.
New A5 DT storage is raw backing; its disjointness from every saved parent's
memory access is checked before recovering that parent. The earlier tail
storage and BootArgs bytes are retained in full.

## New outcomes and partial retirement

| Software case | Exact source boundary/result |
| --- | --- |
| Complete host capacity `0x4c000` | build 3664 bytes at 2327, capacity read at 2329, actual 3664-byte write at 2330 |
| Host capacity absent | 2329 `AttributeError: devtree_size`; complete build retained, zero DT writes |
| Host capacity zero | 2329 assertion; complete build retained, zero DT writes |
| Explicit byte provider stops after seven bytes | 2330 pending; seven DT bytes retained, complete write attempt saved, no completed publication |

The last case is an explicit software backing contract, not an observed
hardware memory fault. All failed suffixes retain the previous BootArgs and
top; they return `final_DT_published=false`. The successful data case returns
`final_DT_published=true`, with `native_boot_admission=false` throughout.

## Interface and evidence

`sptm_loader_final_adt.reference(c, late_result, *, write, lib)` accepts only a
successful own-recipient late result with its actual BootArgs publication and
allocation-end top. `c` declares `entry_ABI` and `host_devtree_size` (integer or
`None`). `write(PA,bytes)` writes this recipient's backing, retains partial
writes if it raises, and may return `False` to reject publication. The return
is `(result, component_detail)`, with exact pending line, built size, ordered
events, complete attempted/published wire bytes and retained parent state.

`load_library(path)` binds existing `sptm-adt-source/build/adt_source.so`.
The checker exports `fixture()`, `predecessor(c,out,which,services=None)` and
`execute(c,out,which,services=None,lib=None)`. Original-only recovery and new
raw recomputation remain separate. Imports run no source or C checks.

Evidence is under the Q junction backed by
`G:/Hackergame/research/apple-research-results-20261212/sptm-loader-final-adt`:
`experiment.json`, `inputs.json`, four `source-original.json` files,
`Python-C-v1/` snapshots/results and `checks.json`. All new original suffixes
were saved before the independent composition. Old passed source/guest/C
checks were reexecuted zero times.

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_loader_final_adt_check.py --reference-name Python-C-v1
```
