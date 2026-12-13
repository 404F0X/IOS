# Source-produced top enters the real main copy

`Q/sptm-main-source-top/C-v1/checks.json` is
`PASS_SOURCE_TOP_COPY_DT_ENTROPY`. The source handoff's own published
`top=0x3009080000` feeds the software BootArgs writer before the actual
`73670` caller copies `0x488` bytes. Original and independent C agree on the
copy, DT initialization, checked seed header, first entropy copy/clear, all
mutable physical RAM, ordered VA/PA accesses and applicable CPU/PAuth state.

## Connection and ownership

`sptm_main_source_top_check.py:publish` runs `sptm_loader_handoff.produce`
against each implementation's own `LoaderBacking`. Its source tail, late
allocator and final ADT producer retire their own writes and return the top.
That returned value is assigned to the software publication's
`bootargs_layout.top_of_kernel_data`; the original AST writer and independent
C writer then publish into the same recipient. The source producer's events,
writes and resulting top are recorded in `source-producer-original.json` and
the independent output's `prepublication`; their complete metadata must match.

The source producer publishes r2 BootArgs at `0x300907C000` (736 bytes) and
its final ADT at `0x300863C000` (3664 bytes). The explicit component ABI then
writes the analysis BootArgs at `0x300FFFC000` (736 bytes), the existing raw
analysis ADT at `0x300863C000` (1888 bytes), and its declared 424-byte trailer
at `0x300FFFC2E0`. The main caller consumes this complete software wire.
This experiment connects the source-produced top; native source BootArgs
admission and native startup remain unresolved.

`sptm_entry_mmu_check.reference(..., prepublish=None)` is the sole additive
shared hook. It runs after the recipient's initial BootArgs write and before
domain creation and guest use. The controller supplies the hook only during
its own independent run, restores the function afterward, and retains the
publication metadata in the output and continuation context. Default `None`
keeps the existing behavior.

## Results

| Scope | New original words | Read-proved saved words | Ordered accesses |
|---|---:|---:|---:|
| Actual main BootArgs copy | 245 | 0 | 298 |
| DT initialization | 0 | 953 | 328 |
| Checked seed header | 0 | 35 | 2 |
| First entropy extraction | 0 | 875 | 340 |

The new copy retains 1184 bytes of stores and stops at the actual `72924`
DT call. First entropy returns at `736CC`, having copied and cleared its
own 64-byte random seed. The final complete mutable RAM comparison covers
92,924 bytes. The controller explicitly checks that copied BootArgs
`PA(58278)` still contains the producer's top.

Each reused scope proves its input CPU contract, own PAuth keys, every
instruction fetch and translation path, and every ordered data read before
applying only that scope's logged writes to the current recipient. Its
ambient new top and source writes survive throughout. No saved final RAM
overlay is installed. The independent C path recomputes the raw ancestors
and all four consumers; it receives no original target RAM or frame.

Run under the project's WSL Python environment:

```text
python -u -B research/vm_bootstrap/sptm_main_source_top_check.py
```

The output directory must already be G-backed. `--targets-only` prepares or
loads the original copy and writes the read proofs without running C.

The frozen milestone ends after first entropy. Continuation work starts
with second entropy, workspace/range and the real 20-descriptor producer,
then cold CTRR and `vm_sptm_post_layout_state_at_reference` on the same Bus.
An initial continuation preparation saved a 914-word second-entropy read
proof under `Q/sptm-main-source-top/layout`; it was stopped during the next
offline workspace read proof to freeze this passed milestone. That directory
contains no completed continuation target or independent C result.
