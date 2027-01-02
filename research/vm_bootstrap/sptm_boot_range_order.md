# SPTM workspace ranges and ordered image pairs

`sptm_boot_range_order.c` implements actual73914..73B4C. It directly calls the
existing72858/726A0/strcmp C, validates the five workspace endpoint pairs
against `[BootKC-ro.PA, BootKC-rs.PA+length)`, then checks16 ordered properties.
The existing `sptm_boot_workspace.c` actually produces all five workspace
pointers first on the same Bus, using the source-prefix BootKC-rs pair and
explicit software BootArgs virt/phys inputs. Its actual bzero clears245760B;
DCZID4/EL1 permission is an explicit software CPU input. No completed workspace
global or page-table state is supplied.

The necessary table declaration is recovered from the original SPTM file,
not another Bus. FB24 contains format7/count1/head54000. The original chain has
438 nodes; its15 needed58710..587F0 nodes are all nonauthenticated. The checker
binds each original file position, raw encoded word and pointed-to original
literal. It executes the actual737DC..73830 pointer writer once per node with
explicit X10=format7, X13=original link baseS+4000 and X14=source slot. C runs
the same writer on its own raw words. This is a per-node software function ABI,
not execution of the enclosing438-node native relocation loop. No decoded
pointer is installed by the host. The final otherwise-unused73A80 load from
58800 is also backed by its real original file bytes.

S=`fffffff027000000`. Metadata is original file offsetBB24; table node58710
is file54710, subsequent nodes are16B apart through file547F0. Pointer targets
and their source-file positions are retained in `source.json` under
`static_table.nodes`. The table's padding/flag words are not read by this code.
Actual count16 is the73A84 immediate; optional maskC30 is produced at73A64.

The exact original order is:

| Index | Property | Name offset | Required flag |
| ---: | --- | --- | ---: |
|0|TXM-ro|66FE|1|
|1|TXM-rx|6971|1|
|2|TXM-bx|6978|1|
|3|TrustCache|69B5|1|
|4|AuxKC-ro|6EF6|0|
|5|AuxKC-rx|6EFF|0|
|6|BootKC-rx|698D|1|
|7|BootKC-bx|6997|1|
|8|BootKC-ro|66F4|1|
|9|BootKC-rs|677F|1|
|10|CL4-rx|69C0|0|
|11|CL4-ro|69C7|0|
|12|DeviceTree|694E|1|
|13|SPTM-ro|66EC|1|
|14|SPTM-rx|6959|1|
|15|SPTM-rw|6961|1|

The real source prefix reaches index4 after four accepted images. The
non-required lookup for absent AuxKC-ro returns0;73AA0 unconditionally reads
`[X0]`, yielding the exact strict read `(73AA0,0,8)`. Required flag0 does not
make absence safe here. A present property whose PA is UINT64_MAX instead
takes73AAC's skip branch without reading its length. Source AuxKC values
remain unknown. Separate, explicitly labelled software controls provide
disabled `(-1,-1)` pairs; they are never source-loader defaults.

The AuxKC-disabled control then exposes a second real boundary: the source
TrustCache pair has full lengthF600 while allocation is10000. At order index6,
the following actual comparison fails:

```text
previous TrustCache: PA=3002058000, length=F600
expected_end / X23 =3002067600
next BootKC-rx / X8=3002068000
next end / X9     =300496C000
gap               =A00
73ACC CMP X8,X23
73AD0 CCMP X22,#0,#4,NE   (X22=S+69B5, previous name)
73AD4 B.EQ is not taken
73AF4 BL94A84, LR=73AF8
```

The six real diagnostic arguments are retained at the main SP: function
S+6E97, current name S+698D, nextPA, nextEnd, previous name S+69B5 and
expectedEnd. All48 escaped bytes match C. The source21-field case stops
earlier at missing AuxKC-ro; this later gap is observed only after the explicit
disabled-AuxKC control supplies those raw properties.

The original pinned loader publication is
`sources/m1n1-1c6e5d8914628250709350418546f6bdc426f8cd/proxyclient/m1n1/hv/__init__.py`:
2072 lists TrustCache with `data=None`;2153 obtains its live ADT length
(2146 obtains length for file-data entries). Then2157 advances `image_size` by
`align(length)`, and2158 publishes `(base,length)`. The source-derived plan
preserves that distinction at `sptm_loader_plan.py:97..101`: `allocation` is
rounded, but `memory_map[name]=(cursor,n)` keeps the original length. The
chosen StaticTrustCache file provider suppliesF600 bytes. Its native runtime
TrustCache source remains unknown, as already marked by that producer.

No late pair-rounding writer occurs on this source path: `start()` calls
`self.adt.build()` at2327 and writes that blob at2330. `adt.py:532..535`
serializes integer tuples as `Array(len(v),Int64ul)` unchanged;
`adt.py:803..804` builds the node structure. The late SPTM-rm/entry/slide edits
at2163..2189 do not rewrite TrustCache. Thus the observed fixed source-loader
and target ABI disagree on this full-length/aligned-allocation combination.

A final diagnostic-only case changes the raw TrustCache property length to
its allocation10000, alongside the explicitly disabled AuxKC pairs. It
completes18 lookups (two range queries plus16 order queries), accepts14 pairs,
skips2 sentinels and reaches73B4C. The original source plan is unchanged.
Other controls exercise an out-of-range workspace, zero PA and a nonadjacent
TXM-rx pair, preserving exact74AF8/73B24/73AF4 diagnostics and16/32/48 escaped
stack bytes respectively. Unsigned endpoint wrapping and the real comparison
order are retained.

Evidence: `Q/sptm-boot-range-order/checks.json` and `C2/checks.json` report
`PASS_SPTM_BOOT_RANGE_ORDER`, six cases and **62078 unique new original words**:
165 pointer-writer words,33760 words in two distinct workspace inputs, and
28153 range/order words. Pointer writers execute once; the other cases reuse
their actual ordered reads/writes. Four controls reuse the second workspace
only after every ordered read matches their own raw input. Old passed scopes
rerun0. Targets precede independent C computation; the five existing C
results are reused inC2 only after source snapshots compare byte for byte.

| Case | New range/order words | Result |
| --- | ---: | --- |
| Source21 fields |4061|73AA0 readNULL/8B, missing AuxKC-ro |
| AuxKC-disabled, original full TC length |6084|73AF4→94A84, realA00 gap |
| TXM-rx nonadjacent |1976|73AF4→94A84 |
| TXM-ro PA0 |1660|73B24→94A84 |
| Workspace below ro bound |1376|74AF8→94A84 |
| AuxKC-disabled plus allocation-sized TC diagnostic |12996|73B4C internal boundary |

All public ordered accesses, applicable RAM, architecture/DCZVA events,
strict/pending parameters and escaped diagnostic stack bytes match. GCC
`-std=c11 -O2 -Wall -Wextra -Werror` passed. `C/checks.json` preserves the
rejected first hypothesis that disabling AuxKC alone would complete order;
the original and C already agreed on its actual TrustCache diagnostic.
The historical case filename containing `complete-order` retains that failed
hypothesis name. No failed original target or first C evidence was overwritten.

The attempt to reuse the old image→optional target is correctly rejected at
72890 reading wrapper+8 (`1E40008`): the diagnostic23-field ADT has different
bounds from the old21-field image fixture. `image-reuse-attempt-v2.json`
preserves that exact read-proof rejection. The source case never reaches
image production. No old image/optional instructions were reexecuted and no
old target RAM/Frame was transplanted.

Reusable exports are `Result`, `static_table(k)`, `bind(k)`,
`declare_inputs(k,c)`, `fixture(plan,k,...)`, `abi(c,entry,...)`,
`prepare(inputs,w,d,out)`, `reference(lib,c)` and `build(out)`.
The range ABI requires X21=58260, X22/23/24/25=59000 and X26=5B000,
all produced by the existing workspace fragment; preserved caller X20/X28,
FP/SP come from the explicit original main-caller ABI. `declare_inputs`
adds only original raw chain nodes/literals and no completed globals.
Linked units are this C, `sptm_boot_workspace.c`, `sptm_debug_header.c` and
`sptm_bzero.c`. Run with the existing WSL venv:

```sh
/home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_boot_range_order_check.py --reference-name C2 --reuse-reference C
```

The approximately650KB target.gz files contain no complete firmware image.
Initial raw blocks total266721B:245760B software workspace backing,16384B
software stack,1600B raw descriptor slots,1148B analysis ADT and small declared
fields/literals. Original file-backed declarations total2288B with overlaps.
Large evidence files mainly preserve245982 memory accesses, including245632
individual zero-byte writes, plus16880 PCs and3838 DCZVA events per workspace
target. Full evidence remains intact; no separate export format was added.

## Source-loader input boundary clarified

Pinned m1n1 `proxyclient/m1n1/hv/__init__.py:1425..1427` copies the
live ADT and BootArgs. The image list at2066..2139 has no default AuxKC
sentinel writer; absent AuxKC stays absent unless an upstream live property
or explicit caller modification supplies it. The TrustCache pair at2153..2158
comes from the live ADT, including its runtime length. The F600 in this
analysis is an explicit file-backed input choice, not a recovered live pair.
The later BootArgs/ADT writers do not round that published length or remove
the observed A00 gap. Those writers therefore cannot fix this recipient's
range-order rejection.

The actual final writers are `HV._write_boot_args:1823..1837` (called2252),
using `BootArgs_r1/r2/r3` from `tgtypes.py`, and `HV.start:2327..2330`
calling `self.adt.build()` before publication. Continuous source execution
still first needs the live RTBuddySeg/SEPFW/preoslog source ranges and bytes;
LPOL may additionally come from live `boot-object-manifests.lpol`. Static
firmware files do not produce these runtime tuples. An isolated writer ABI
can reconstruct the source functions while these continuous dependencies
remain explicit. No existing target was rerun for this source lookup.
