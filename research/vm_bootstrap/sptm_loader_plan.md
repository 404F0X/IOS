# Source-driven SPTM loader prefix

`sptm_loader_plan.plan_loader` now derives every loader PA from one explicit
heap/RAM input and the fixed m1n1 allocation order. Four new cases pass the
original community-source and independent-C comparisons. The large prefix
commits21 entries, consumes`0x7058000` payload bytes, and stops at the missing
runtime `RTBuddySeg`. All plans set `native_boot_admission=false`.

## Public API and inputs

```python
plan_loader(*, firmware_root=None, kernel=None, sptm=None, txm=None, cl4=None,
            trustcache=None, dt=None, dt_capacity=None, heap_top=None,
            ram_end=None, runtime_blobs=None, runtime_inventory_complete=False)
```

Paths default to the current recovered-artifact firmware directory. Kernel
defaults to `build-21G93/kernel/kernelcache.release.ipad16.payload`; the SPTM,
TXM, CL4 bundle and DT use the existing fixed firmware files. TrustCache
defaults to `Q/sptm-loader-layout/StaticTrustCache.im4p`, whose existing receipt
is `trustcache-source.json` beside it. This file TrustCache is an explicit
software source choice; native runtime TrustCache data remains an input.
The planner records the standalone v2 module separately from the iBoot
directory. The two observed TXM consumers reach the same diagnostic with
this file. See [the input comparison](../txm_log/README.md#constructor-output-input-provenance-and-file-boundary).

`dt` is a template path or explicit bytes. Its default capacity is the
template byte length rounded to16KiB; `dt_capacity` can explicitly supply a
larger aligned capacity. This is a software DT-size choice. The loader's
DeviceTree row **reserves that capacity and writes no template bytes**.
`cl4=False` selects the source's no-bundle/dummy-page branch.

`heap_top` and `ram_end` are aligned integers; RAM end is exclusive.
`physical_base=heap_top`, `guest_base=heap_top+32MiB`, and payload capacity is
`max(0,ram_end-guest_base)`. No individual image PA can be specified.
`runtime_blobs` maps a required runtime name to a file path or sparse
`{length,source,extents,...}` descriptor. Missing required blobs stop the
ordered prefix. After the three fixed runtime blobs, an unknown additional
BOOT_BLOBS inventory remains a dependency unless explicitly declared
complete by `runtime_inventory_complete=True`.

The returned dictionary contains:

- `allocation_abi`: physical_base, guest_base, capacity, heap_top, ram_end,
  and the source-derived32MiB guest gap.
- `images`, `parts`: all computable image geometry and complete sparse byte
  slices, even when heap/RAM is unknown.
- `rows`: only wholly admitted/committed entries, each with name/base/length/
  allocation/descriptor. Capacity is checked before adding the complete row.
- `memory_map`: only per-row fields already published by the original loop,
  represented in JSON as `{name:[PA,length]}`.
- `frontier`, `next_required_input`, `status`: first missing heap, RAM,
  capacity, runtime blob, or runtime inventory. Already committed rows remain.
- `computed_unpublished`: computable late slide/entry/SPTM-rm fields. They
  remain separate when the source allocation loop stops. In particular, a
  prefix ending at RTBuddySeg has no published slide/TXM_entry/BootKC_entry/
  CL4_* or SPTM-rm fields.

`LoaderBacking(plan)` can directly consume this schema. Actual source file
extents and MachO zero-fill bytes cover every complete image slice; alignment
padding, reserved DT, and unproduced runtime bytes stay unknown. No physical
arena or per-byte dictionary is materialized by the planner.

## Source reuse and independent results

Pinned upstream is **AsahiLinux/m1n1** commit
`1c6e5d8914628250709350418546f6bdc426f8cd`, GPL-2.0-or-later:

- `proxyclient/m1n1/macho.py:149`: actual `MachO.prepare_image`.
- `proxyclient/m1n1/hv/__init__.py:1765`: `_prepare_load` heap/guest arithmetic.
- The same file`:1998/2066/2141`: actual source image slicing, entry order,
  sequential allocation and per-entry memory-map publication.
- The same file`:25`: actual `ExclaveBundleLoader`.

Only pure data functions are reused from the project's `loader_layout.py`
through AST selection; the module's architecture classes/imports are never
executed. No historical LAB backing, addresses, CPU state or completed layout
is loaded. The old path-hardcoded `layout()` function is not called.

The new checker actually imported the pinned original MachO module and ran
**three complete prepare_image calls**, the original CL4 loader once, and the
original allocation/order source block once. It compared every resulting
image slice against the sparse descriptor in64KiB chunks, including zero-fill.
It used opaque payload-length views only for the subsequent allocation
arithmetic, after those full-byte comparisons; no image arena was installed.
The original memory-map loop stopped on its actual missing RTBuddySeg access.

Before compiling or running independent C, it saved:

- `Q/sptm-loader-plan/source-original.json`: original lengths, full-byte
  receipts, source allocation results and runtime frontier.
- `source-original.log`: original prepare_image output.
- `source-original-samples.json`: **44 actual byte windows**, each
  `{name,offset,data,source_function}`, with offset relative to that loader
  row. Samples include image starts/tails, file-extent boundaries and known
  zero-fill transitions. No complete prepared image is written to disk.

The independent existing `loader_layout.c` is compiled afresh for this input
batch. Its three Mach-O parsers, CL4 parser and sequential `loader_assign`
agree with the original source and the new plans. Capacity rejection is an
explicit whole-item software admission rule; the original m1n1 allocation
loop itself has no corresponding capacity guard.

| New case / output JSON | Result |
| --- | --- |
| `missing-heap.json` | First dependency heap_top; image lengths available |
| `missing-RAM.json` | First dependency ram_end; no committed rows |
| `small-4MiB-payload.json` | Four entries committed, used`0x68000`; next complete BootKC-rx cannot fit |
| `large-prefix.json` |256MiB total software RAM;21 entries, used`0x7058000`; missing RTBuddySeg |

Large-case heap is explicitly `0x3000000000`, so guest/load base is
`0x3002000000` and payload capacity`0xE000000`. Derived ro addresses/lengths:

| Row | Derived PA | Length |
| --- | --- | --- |
| TXM-ro |`0x3002000000`|`0x14000`|
| BootKC-ro |`0x3004974000`|`0xF80000`|
| SPTM-ro |`0x3008688000`|`0x5C000`|

The4MiB-payload test supplies36MiB total RAM because the source guest gap
already consumes32MiB. A4MiB **total** RAM input cannot admit the first row.
Through complete SPTM-ro, source ordering needs`0x66E4000` payload bytes, or
`0x86E4000` bytes from heap_top including the source gap.

Commands from R under the existing WSL venv:

```text
python -u -B research/vm_bootstrap/sptm_loader_plan_check.py --source-only
python -u -B research/vm_bootstrap/sptm_loader_plan_check.py
```

`checks.json` and `C/checks.json` report **PASS_SOURCE_DRIVEN_LOADER_PLAN**,
four cases,20 complete source parts,44 samples. The second command reused
the saved original-source results and then executed the independent C;
no old experiment was rerun and no200MiB image dump was created.

Remaining inputs are actual native heap/BootArgs/RAM and runtime boot blobs.
DT serialization, loader finalization, cache/MMU/TTBR transitions and Apple
SPRR/GXF execution are downstream boundaries, outside this source prefix.
