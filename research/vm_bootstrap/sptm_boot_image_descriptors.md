# SPTM file-image descriptor production

`sptm_boot_image_descriptors.c` implements the complete descriptor-production
phase `S+73B4C..S+74664` inside the `S+73638` main constructor,
S=`0xfffffff027000000`. It consumes DeviceTree, SPTM/TXM/BootKC segment pairs,
TrustCache and optional CL4/RAMDisk pairs. This stage ends at the already
implemented six runtime-blob consumers' entry74664.

The preceding `73914..73B4C` is a distinct workspace-range and16-property-order
validation phase. Its `58710` pointer table still needs the earlier actual
chained-fixup producer. This component enters at73B4C using an explicit internal
function ABI; it does not supply a validation-completed flag or bypass a failed
native validation. The source prefix supplies all required pairs in this stage,
so neither `computed_unpublished` nor any late loader field is consumed.

The original source is the bound SPTM firmware; all new words are checked
against `sptm_startup_memory/boot_caller_words.py`. The structured image list
retains every actual inline field-store PC and its real kind/flags:

| Images | Kind | Descriptor flags |
| --- | ---: | ---: |
| DeviceTree |11|20 |
| SPTM-ro |2|28 |
| SPTM-rx |4|21 |
| SPTM-rw/le |2|21 |
| TXM-ro |33|48 |
| TXM-rx/rw/le |33|41 |
| TXM-bx |5|41 |
| BootKC-ro |11|48 |
| BootKC-rs |2|41 |
| BootKC-rx |11|41 |
| BootKC-bx |raw byte58221|41 |
| BootKC-rw/le |11|51 |
| TrustCache |0|40 |
| CL4-rx/ro/rw/le |51|06 |
| RAMDisk |11|02 |

Kinds are decimal; flags and PC offsets are hexadecimal. Required property
lookups directly execute `vm_sptm_debug_header_reference(72858)`, including
its real726A0/strcmp implementation. BootKC-bx is a distinct actual call:
74164 reads the kind byte, 74174 queries its pair, and7419C invokes the existing
`vm_sptm_boot_descriptor_reference(883D4)` with X0=name, W1=kind, X2=PA,
W3=rounded pages and W4=41. Its real private frame, publication, return and
strict child failures are preserved. The other producers use their actual
inline writer PCs rather than substituting883D4 calls.

After TrustCache,74304 produces X22=S+58000. The five optional blocks begin
74308/743B4/74460/7450C/745B8 and call726A0. Missing properties, NULL result
pointers and zero rounded page counts skip those optional rows. Required
zero-page images instead call74AA8→94A84. Both paths read phase before testing
page count; phase bit7 reaches75154→94A44. Count>=40 reaches7516C→94A84.
Counter increment precedes all descriptor-field stores, preserving partial
publication on a later missing slot. No image contents are read.

The fresh raw ADT is serialized from every one of the source-loader plan's21
committed `memory_map` fields using `secure_dt_check.encode_node`. Node/wrapper
globals, count, phase, the BootKC-bx kind byte and main-caller SP/FP are explicit
software internal-ABI inputs. The DeviceTree PA/length pair is committed in
that plan while its eventual physical bytes remain reserved and unknown; the
analysis ADT is separate raw function input storage. Final boot DT, BootArgs,
native blob contents and earlier constructor state are upstream dependencies.
No target RAM/Frame/property pointer or completed descriptor is an input to C.
The reference path independently reserializes the source prefix and raw
software controls before calling C.

The reusable C API is `vm_sptm_boot_image_descriptors_reference` in the new
header. Profile7 is inactive PAuth/opaque returns in the serialized single-PE
software memory ABI. Status0 with stop74664 is an internal boundary, and
`returned` remains0. Observations `count/descriptor` only report actual reads
or publications and add no Bus accesses. `required_queries`, `optional_queries`,
`appended` and `skipped` describe the operations reached in this invocation.
Unknown diagnostic callees retain the original pending call/target/return
addresses and defined arguments.

Python exports `Result`, `bind(k)`, `declare_inputs(k,c,stack=...,sp=...)`,
`abi(c,frame=None)`, `fixture(plan,k,...)`, `original`, `reference(lib,c)` and
`build(output)`. `declare_inputs` only adds original immutable strings and
missing raw descriptor/stack storage; existing storage is retained and
immutable overlaps are checked. Upstream node/wrapper, phase/count and the
58221 byte are not installed by that function. A fresh fixture supplies them
as explicitly labelled software inputs. `abi(frame=...)` carries the real
main caller's X/SP/Q/NZCV. The default fresh ABI has X20=S+58000,
X28=S+A53F8 and FP=SP+C0; X22 is produced internally at74304.

Build units are `sptm_boot_image_descriptors.c`, `sptm_debug_header.c` and
`sptm_boot_descriptor.c`. GCC `-std=c11 -O2 -Wall -Wextra -Werror` passed.

`Q/sptm-boot-image-descriptors/checks.json` and `C/checks.json` record
`PASS_SPTM_BOOT_IMAGE_DESCRIPTORS`, five cases, **23371 new original words**
and3573 ordered public8-byte beats. Original targets were saved before C
compilation/execution. All applicable RAM, caller scratch, strict failures,
defined pending parameters, escaped diagnostic stack bytes and architecture
events match. Only private callee frames below the main SP are excluded;
escaped diagnostic regions are restored to the compared public domain.

| Fresh scope | Original words | Public beats | Actual result |
| --- | ---: | ---: | --- |
| Complete source prefix |19076|2990|17 required+5 optional queries;19 descriptors; stop74664 |
| Missing required DeviceTree |1226|164|72904→94A44, return72908;24 escaped bytes |
| Required DeviceTree length0 |737|97|74AA8→94A84, return74AAC |
| First image, phase bit7 |737|99|75154→94A44, return75158;16 escaped bytes |
| Initial count39 |1595|223|first image publishes row39/count40; second reaches7516C→94A84;8 escaped bytes |

The normal case uses raw count0, phase5 and explicitly software kind7. It
publishes17 required images, CL4-rx and CL4-rw. Source CL4-ro/le lengths are0,
and RAMDisk is absent, yielding three skips and final count19. Full row bytes,
PA/page-count/kind/flags, original traces/Frames, source bindings and C results
are preserved. Successful callee services0; old passed scopes rerun0.

Run from the repository with the existing WSL venv:

```sh
/home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_boot_image_descriptors_check.py
```

Targets and C results are cached. Modified C/header requires a new
`--reference-name`; modified raw inputs require a new output directory.
The next internal consumer is74664, implemented by `sptm_optional_blobs.c`;
joining the preceding73914 validation phase remains separate work.
