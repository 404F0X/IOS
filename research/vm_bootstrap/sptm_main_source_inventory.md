# Actual main produces root metadata and inventory

`Q/sptm-main-source-inventory/C-v1/checks.json` is
`PASS_SAME_MAIN_SOURCE_INVENTORY`. The actual same-main `88A78` frame reaches
`88F14`, with no pending call or strict dependency. Its independent C
predecessor comparison also passes `PASS_SOURCE_TOP_MAIN_COLD_CTRR_LAYOUT`.

## Inputs and execution

The original resumes its own saved main-layout recipient. Its real 22
descriptors, copied source top `0x3009080000`, 7,136 AVAILABLE pages and
BootKC-rs workspace bounds remain present. The C execution recomputes the
entire source/publication/main/cold-CTRR/post/layout chain and then passes
its own live state and Bus directly to workspace, first allocation and
inventory. The first allocation's LR assignment is the bound `88D1C BL`'s
architectural write. No helper register or query-global override is added.

The approved shared hook is
`sptm_main_source_layout_check.reference(..., continuation=None)`. Its
continuation receives `post_layout_result` and `post_layout_state` together
with the existing live context; default `None` retains the passed output.

The initial resource is explicit software DRAM, declared on each own
recipient before the first `88A78` consumer. Its extent is derived from
that recipient's actual AVAILABLE descriptor and published RAM bounds:
`[0x3009080000, 0x30090E8000)`, 425,984 bytes initially `A5`. This covers
rounded whole-RAM metadata (262,144 bytes) and the actual `88DE8` ten-page
inventory request. It supplies initial storage, not finished metadata or
roots. It is recorded separately in `software-DRAM-original.json` and the C
result, with `source_writes_claimed=false` and `native_observation=false`.

## Results

| Consumer | Actual products |
|---|---|
| Layout workspace | 16,375 descriptor-page kind writes; 16 metadata pages; 14 verified BootKC-rs workspace pages |
| First allocation | Sparse page PA `0x30086A4000`; actual checked allocator returns to `88D20` |
| Inventory | 3 child allocations, 254 freelist nodes, 10 checked record clears |

Inventory publishes root `0x30086A8000`, second root `0x30086AC000` and the
ten-page pool beginning `0x30090C0000` (last-page address `0x30090E4000`).
The root's metadata record is genuinely produced at PA `0x30090A1AA0`:

```text
00000800000000000002000000000000
```

Its kind byte is 8. The root record has byte +4 equal to 0. The allocator
sets the kind at `87544`. Inventory writes 0 to +10 at `88DB0` and 2 to +9
at `88DC0`. The latter initializes the high byte of the little-endian
halfword at +8 to give `0x0200`. During reservation `87F90` increments that
halfword and `87F58` writes the child level at +4. The initial C-v1 report
mislabelled byte +9 as the level. The saved 16 bytes are correct.

The original executes **539,780 new words**, reusing the passed current
scope's 10,462 words. Comparison covers **477,919 ordered accesses**,
**33,689 PAuth events**, **4,094 DC ZVA operations** and **859,654 mutable
physical bytes**, including the complete private stack. Defined CPU state
matches with mask `0x3FF80001`; the outer layout frame remains active.

The original runner only enlarges its finite instruction budget for this
22-descriptor scope. Its target, reads, translations, writes, actions and
keys never enter the independent C execution. Passed guest words execute
zero times in this continuation.

The next scope is actual `88F14` reserve. With these 22 real
descriptors it requests 32,750 descriptor-page reserve calls plus 2,048
protected-window calls; the old small descriptor ABI targets have different
inputs. This milestone freezes the actual inventory before that larger
mapping experiment. Native startup remains unresolved.

Run under the project's WSL Python environment with a G-backed output:

```text
python -u -B research/vm_bootstrap/sptm_main_source_inventory_check.py
```

`--targets-only` prepares the original continuation. Failures are retained
in `failure.json` and the runner's checkpoint files.
