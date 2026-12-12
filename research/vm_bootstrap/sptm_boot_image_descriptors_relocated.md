# Relocated SPTM file-image descriptor production

The actual `73B4C..74664` image phase and its `883D4` descriptor publisher now
accept an explicit image base and profile 8. The original linked entry points
and profile 7 remain available. All query literals, global addresses, row
names, diagnostics and instruction PCs are relative to that explicit base.
The algorithm remains structured C; required/property/string traversal calls
the existing `vm_sptm_debug_header_at_reference` on the same Bus.

`883D4` performs action 17 at its actual PACIBSP, stores the resulting signed
LR together with the caller FP at `883DC`, reloads both words at `88448`, and
executes action 18 for `88450` RETAB. The software CPU executes the original
signing/return instructions using the ten key registers independently
produced by the physical entry ancestor. No identity signing operation is
used.

## New relocated evidence

The independent function ABI starts after its own real physical-entry,
MMU-enable and full 438-node main-fixup ancestor. Its internal entry is
`FFFFFE00186F7B4C`, corresponding to linked offset `73B4C`; its successful
internal boundary is `FFFFFE00186F8664` (`74664`). The raw analysis ADT encodes
all 21 committed fields of `sptm-loader-plan/large-prefix.json`, in source
order. Node/wrapper pointers, phase 5, count, BootKC-bx kind 7, every incoming
GPR, SP/FP, raw descriptor storage and stack storage are explicit software
function inputs. Native DT publication and the `73914` range/order producer
remain upstream of this explicit internal ABI.

Results are in `Q/sptm-boot-image-descriptors-relocated/checks.json`:

| New input | New original words | Ordered 8B access beats | PAuth events | Result |
| --- | ---: | ---: | ---: | --- |
| source21, count 0 | 19076 | 3760 | 628 | 17 required and 5 optional queries; 19 rows, 3 skips; boundary `74664` |
| source21, count 39 | 1595 | 299 | 58 | First row retained, count 40; second query completed; `7516C -> 94A84` pending |

All 4059 recorded access beats are compared, including every
callee stack save/restore and signed LR. Full physical RAM overlays (88333
bytes per case), effective VA/actual PA/page-table walks, instruction binding,
all architecture events, key bank, strict boundary and pending arguments
match. Successful X0, X19..X30, SP and NZCV match the original machine. The
count-full case also compares its escaped diagnostic stack word.

The new original total is **20671 words**. The unchanged **24945 + 7289**
ancestor words are reused through ordered-read/word/register proofs and are
not guest-executed again. Each new original target was saved before compiling
and executing the independent C reference. C independently recomputes its
physical tables, key MSRs and all 438 fixups, then reads its own raw function
inputs. Writes use `Domain.write_physical` and its own recipient backing.

Reproduction (from the IOS directory, in the existing WSL environment):

```text
python -u -B research/vm_bootstrap/sptm_boot_image_descriptors_relocated_check.py --reference-name C-v1
```

The existing target files are cached. `C-v1` contains the frozen source/header
snapshots, compiler log (`-Wall -Wextra -Werror`), independent C outputs,
differences and checks. Changed C/header code requires a fresh reference name.
`inputs.json.gz` declares the raw software ABI. Each case's `target.json.gz`
contains its full original Frame, keys, physical overlays, trace, fetch binding
and access evidence. The two prefix read-proof files identify the reused
ancestor targets.

## Consumer interface

`sptm_boot_image_descriptors_relocated_check` exports `bind(c)`, `Result`,
`State`, `fixture(count=0, phase=5, name=...)`, `build(out)` and
`reference(lib,c,stages,out,continuation=None)`. Its continuation receives the
live reader/domain/Bus and `image_result`/`image_state`; result metadata is
snapshotted before the continuation runs. Original-only continuation may use
the saved original target and its own parent returned by
`sptm_main_bootargs_check.replay_prefix`.

The new C state API is:

```c
vm_sptm_boot_image_descriptors_state_at_reference(
    bus, base, entry, x, sp, ret, profile, invoke, opaque, Result *, State *);
```

The separate `State` leaves the previous `Result` ABI intact. Its layout is
`uint64_t x[31], defined_mask, sp, nzcv, signed_lr; unsigned nzcv_known;`.
At successful `74664`, mask `0x7ff80001` marks X0 and X19..X30. X19 is the
actual final RAMDisk-name pointer; X22 is `base+58000`; the other callee-saved
registers preserve the function inputs. X30 remains the signed operand of
the final property RETAB, rather than its branch destination. NZCV is the
actual final 32-bit comparison result (A for the missing RAMDisk property).
On failure State has no defined outputs. Other volatile GPRs and SIMD are
outside this state API.

The earlier `73914` producer remains an upstream join; this new raw function
ABI supplies its environment explicitly. Blob file contents are not read by
this descriptor phase.
