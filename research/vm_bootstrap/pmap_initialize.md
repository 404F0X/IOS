# Real pmap initialization prefix — 21G93

`pmap_initialize.c` implements `pmap_bootstrap@8141ACC` through its real
`8141BE0 -> pmap_data_bootstrap@814CA24` call on the same Bus. It constructs
`pmap_lck_grp`, allocates its compact ID from the actual static descriptor,
publishes kernel-pmap roots, attribute pointer and lock fields, then calls
`vm_pmap_boot_data_reference` directly. Source guidance is public XNU
`xnu-10063.141.1/osfmk/arm/pmap/pmap.c:2175..2265`,
`osfmk/kern/lock_group.c:191` and `osfmk/kern/compact_id.c:95..177`.
All PCs and immutable/cold bytes are bound to the actual 21G93 KC.

## Integration

The fixed header API is:

```c
vm_pmap_initialize_reference(bus, entry, x31, sp, return_pc,
                             7, invoke, opaque, result);
```

`entry=K+8141ACC`, `K=0xfffffe0000000000`. The real callee call is at
`8141BE0`, with return PC `8141BE4`. Current new cases stop strictly before
that return. If the child returns, the unimplemented continuation stops at
`8141BE4`; the component does not report completion of the whole pmap function.
Link `pmap_initialize.c`, `pmap_boot_data.c`, `bootkc_ranges.c`, `secure_dt.c`
and `arm_vm_handoff.c`.

The checker exports `bind(k)`, ctypes `Result`, `declare_inputs(k,c)`,
`abi(c, frame=actual_caller_frame)` and `fixup_abi(c)`. The frame form preserves
the caller GPR/SP/Q/NZCV instead of supplying a completed function result.
The pmap frame is 0x70 bytes; lock-group and compact-ID frames add 0x30 and
0x70 respectively. The independent fixture declares 16KB of private backing
below SP=0xA507F00 for the complete nested path. Escaping PV-query output slots
`callerSP-0x124 .. callerSP-0x110` are compared as public bytes and accesses.

`declare_inputs` must precede the actual page-chain producer. It admits real
encoded chain words, metadata, actual cold descriptor/bitmap/array bytes,
immutable names and literals, and raw output backing. It checks immutable/cold
existing bytes and preserves existing raw-output bytes. It does not install
root VA/PA, mem_size, avail_start, SPTMArgs, initialized DT state or IO globals.
The integrating caller obtains those from its earlier producers.

## Real static-ID pointer producer

The static table is `AB2C338`, its initial 1024-entry zero slab `ABC5930`, and
its initially-full 128-byte bitmap `AB2C2B8`. The descriptor's first-free/count
are actual cold zero bytes. Its two pointers initially retain their format8
file encodings. Source-address decoding is used only to identify bytes for
admission; no decoded pointer is installed in runtime RAM.

`fixup_abi` enters the existing real `A8C8394 .. A8C84F4` page-chain writer
implemented by `bootkc_ranges.c`. On this page it processes 100 chain nodes,
including eight authenticated nodes, and performs the actual publication
stores. The explicit software argument basePointers is `[K+7004000,0,0,0]`.
The checker records the actual descriptor/page/node geometry in the input.
Profile7 is the existing single-PE Unicorn CPU3/PAuth-inactive convention.
The same writer runs independently on the C recipient Bus before pmap entry.

The successful prefix allocates ID0 by updating the real descriptor count and
first-free, clearing bitmap bit0, publishing the group in the static array,
and recording its name/flags. It then writes kernel_pmap at `AB81820`:
root pair, virtual limits, `native_pt_attr=K+79D85B0`, accounting fields and
initialized lock. It publishes num_asids to `79D87B4` from real Args+68.
No successful allocator, group or compact-ID service is supplied.

## Saved experiment

The experiment was declared before execution in
`Q/pmap-initialize/experiment.json`. Target files were saved before independent
C compilation. `source.json` contains the exact KC words and complete
LC_FUNCTION_STARTS ranges; `C/build.log` is a clean
`gcc -std=c11 -O2 -Wall -Wextra -Werror` build.

`Q/pmap-initialize/C/checks.json` passes nine new scopes / 5,402 original words:

| Scope | Words | Exact outcome |
| --- | ---: | --- |
| Raw-tree initialization | 13 | `8702F60` boundary |
| Real compact-ID page fixup | 2,997 | `A8C84F4` boundary |
| Encoded static pointers retained | 169 | strict read `7FFDAC4`, encoded bitmap address/8B |
| Real fixup, static ID, pmap and data prefix | 1,282 | strict read `8727330`, `7AD64D0/8B` |
| Produced root VA absent | 213 | strict read `8141B20`, `79D9100/8B` |
| Produced mem_size absent | 272 | strict read `814CA60`, `AB9BFB0/8B` |
| Runtime lock phase, TPIDR absent | 126 | strict architecture `802B638`, word `D538D081` |
| Static array pointer absent | 161 | pending `7FFDA48 -> 7FFDB60`, LR `7FFDA4C` |
| Static bitmap backing absent | 169 | strict read `7FFDAC4`, `AB2C2B8/8B` |

The complete fixed case compares 219 ordered public access beats and 12,485
applicable RAM bytes, including the escaping query slots. Strict PC/address/
width, architecture events, pending target/call PC/return/defined arguments,
return or boundary value, and applicable RAM agree. Private compiler spills
are excluded. `escaped-output-experiment.json` and
`saved-result-comparison.log` record the stronger stack-slot comparison using
saved target/C results, with zero new guest or C execution.

The software fixture declares raw Args, root VA/PA, mem_size, avail_start and
a raw ADT containing `defaults/pmap-pv-count=256`; these are separate software
inputs. The initialized DT, fixups, compact ID and pmap outputs come from the
executed producers. The new cases import no old LAB RAM or CPU and do not
reexecute old passed scopes. Cached targets and C results are reused by:

```sh
/home/researcher/apple-research/.venv/bin/python -u -B \
  research/vm_bootstrap/pmap_initialize_check.py
```

## Remaining boundary

The new same-Bus chain reaches the real native IO-table getter:
`8727330` reads `7AD64D0/8B`; `7AD64D8/4B` follows. The upstream libsptm/SPTM
Args producers own those values. Array growth retains the actual
`compact_id_table_grow@7FFDB60` dependency; runtime lock slow paths retain
`802BD98` and `802CA00`. Those services, active PAC and the post-8141BE4 pmap
continuation are outside the executed new scopes.
