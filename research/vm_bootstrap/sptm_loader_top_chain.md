# Final loader top: remaining source chain (read-only)

Pinned source root below is
`P/sources/m1n1-1c6e5d8914628250709350418546f6bdc426f8cd/proxyclient/m1n1/`.
`HV` line references mean `hv/__init__.py` in that root.

## What actually publishes top

`HV:2252` calls `_write_boot_args(self.guest_base + image_size)`.
`HV:1830` writes this argument into `tba.top_of_kernel_data`; `1832..1837`
build and publish revision1/2/3 BootArgs. It is the end of the complete
sequential guest allocation, including the optional emulation pool.

The upstream `u.heap_top` is a different value: `proxyutils.py:54..85` reads
the host BootArgs, gets `heapblock_alloc(0)` (or falls back to m1n1 base plus
64KiB-aligned host top minus host physBase), applies `M1N1HEAP` if present,
adds the configured m1n1 heap reservation and Python heap size. `HV:1766..1771`
sets physBase to that input and guestBase to physBase+32MiB. Defaults in
`proxyutils.py:44` are 128MiB m1n1 reservation and 1GiB Python heap.
Native heapblock/host BootArgs/environment values remain runtime inputs.

`Q/sptm-loader-plan/source-original.json:241..242` records the first missing
RTBuddySeg and used0x7058000; `large-prefix.json` has complete=false and
published_late_fields=false. Its software heap0x3000000000 and guestBase
0x3002000000 yield the **prefix cursor** 0x3009058000. No final top is saved.
The source check's `sptm_loader_plan_check.py:92..96` extracts the base list
and allocation loop; it does not execute the later optional inventory scan,
pool, LPOL branch or final BootArgs call. `plan_loader` also has no mode/pool
finalization stage: even its COMPLETE_SOURCE_ORDER is not proof of final top.

## Exact remaining allocation order

All ordinary rows use `base=guest_base+image_size`, then
`image_size += align(length)` (`HV:2143..2158`). `utils.py:25..28` defines
default align as `(length+0x3fff)&~0x3fff`. Published memory-map length remains
the unrounded payload length. DeviceTree reserves aligned host devtree_size;
BootArgs reserves0x4000. Only the cursor is rounded.

1. **RTBuddySeg, SEPFW, preoslog**, in this order (`HV:2112..2114`). These
   are unconditional list entries. At `2153..2155`, each uses the host live
   `u.adt['chosen']['memory-map']` PA/length and `p.memcpy8`. The loader has no
   absent/sentinel/zero filter for these three entries. There is no iPad or
   T8132 exception here. This differs from target SPTM's optional consumers.
2. **Explicit file ExclaveOSTrustCache, then ExclaveOSIntegrityCatalog**,
   only when the corresponding path argument is non-None (`2117..2123`).
3. **Additional live BOOT_BLOBS**, in source tuple order, excluding names
   already listed (`2125..2137`, `bootmem.py:5..8`). Newly possible names are
   SEPPatches, uStuff, RAMDisk, SPTMDebug, ExclaveOSIntegrityCatalog,
   ExclaveOSTrustCache. Missing getprop, pair(-1,-1), or length0 skips the
   extra row. Explicit file entries take precedence through the `done` set.
   Emulation adds SPTMDebug to `done`, preventing an old native region copy.
4. **BootArgs**, appended last at `2139`, length0x4000 (`2151`).
5. **SPRR emulation pool**, only if mode==SPTM_EMULATION (`2160..2161`).
   `_reserve_sprr_pool(base)` at `1778..1796` rounds **size** to2MiB,
   uses poolBase=base+0x4000, zeros the first0x4000, publishes SPTMDebug as
   `(base,0x4000+size)`, then unmaps/reserves/registers the shadow pool.
   It returns `size+0x4000`, which advances image_size. The code does not
   separately round base to2MiB. Default size is2GiB (`HV:166`), so default
   additional consumption is0x80004000.

Mode is an explicit HV setting (default SPTM_NONE at165); the enum distinguishes
NONE/EMULATION/NESTED_VIRT (`proxy.py:SPTM_MODE`). There is no T8132/iPad gate
that chooses the pool in this source. `large-prefix` records text_patching=false
but no selected mode or pool size. Its256MiB software RAM cannot contain a
default2GiB emulation pool. Native/non-emulation paths skip that pool; mode
must be supplied from the chosen source execution contract.

## Steps between allocation end and publication

`HV:2163..2205` publishes late slide/entry/virt/SPTM-rm fields and selects
entry/DT/BootArgs addresses. With a CL4 bundle, `2170..2182` also creates
exclave metadata and192B entropy; it adds no guest image allocation.
`2207..2212` adds hibernation keys and optional lp-sip0, again inside the
reserved ADT rather than an image_size allocation.

**LPOL is a conditional runtime read, not another allocated blob.** If
`/chosen/manifest-properties/love` is absent (`2214`), the source reads
`/chosen/boot-object-manifests/lpol` PA/length, decodes an ASN.1 IM4M, obtains
`MANB/MANP/love`, and publishes that property (`2215..2240`). It changes no
image_size but can stop execution before the final BootArgs write. A present
resolved live love property bypasses this branch. An IPSW BuildManifest is
not that personalized runtime LPOL.

`_remove_oslog` at2242 is already implemented by `sptm_adt_oslog_source`.
Emulation-only cmdline edits precede the BootArgs call2252. Final ADT bytes
are built/capacity-checked/uploaded later by `HV.start:2327..2330`; existing
`sptm_adt_source` covers that writer. Both objects initially come from live
runtime input (`HV.init:1425..1427`), whose IPSW template-resolution dependency
remains as previously established.

## Available inputs and narrow next producer

Existing source plan binds complete BootKC/SPTM/TXM/CL4 source slices,
StaticTrustCache and the j717ap DT template. Their existing prepared-image
evidence can be reused. `firmware/firmware-inventory.json:778..784` identifies
the j717 SEP IPSW member (5,244,155B IM4P), and834 onward
identifies sep-patches, but the local selected firmware has no matching runtime
SEPFW/SEPPatches dump. Neither file inventory nor template provides live
personalization, source PA/length or bytes. RTBuddySeg, preoslog, the extra
BOOT_BLOBS presence/bytes and conditional LPOL remain runtime inputs; native
heap/RAM and host devtree_size remain inputs too.

The narrow useful next stage is the **original source tail dispatcher
`HV.load_macos_sptm:2117..2161`**, consuming the existing source pieces and an
explicit complete raw host memory-map/blob reader, file-option choices,
mode and pool size. Retain per-row memcpy/publication/cursor ordering and stop
on the first missing source. Its output is an allocation-end candidate and
the produced map, not final published BootArgs. Attach the optional LPOL source
parser2214..2240 and existing oslog/BootArgs writers to reach the real2252
publication. Software blob bytes/absence and mode may be declared for a new
software case; they need their own source provenance before native admission.

This note used only source and saved plans; no guest/C checks were executed.
