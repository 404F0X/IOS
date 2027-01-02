# BootKC-rs workspace producer

`sptm_boot_workspace.c` reconstructs actual `73878..73914`, relative to SPTM
base `FFFFFFF027000000`. It calls the existing `72858` required-property
implementation twice, reads the actual `(PA,length)` payload, translates it
using the caller's BootArgs virtual/physical bases and publishes the workspace
limits. It then calls the reusable original-target bzero implementation before
publishing the three workspace pointers at `5B820`, `594E8` and `59AF0`.

The supported continuation boundary is `73914`, inside the enclosing startup
function. `74B28/74B48/74B60` retain explicit unsupported diagnostic entries.
The function does not claim to have returned from the enclosing startup code.

## New target-first result

`Q/sptm-boot-workspace/checks.json` records three passing cases, **17,528 new
original instructions**. Original targets were saved before C execution;
ordered public accesses, applicable RAM, strict/pending boundaries, defined
pending arguments and architecture events match.

| Case | Original instructions | Result |
| --- | ---: | --- |
| Explicit software BootKC-rs | 16,900 | Clears 262,144 bytes and reaches `73914` |
| Unknown DC ZVA CPU state | 512 | Range outputs retained; strict at `6BA24` |
| Missing required BootKC-rs | 116 | Actual `72904 -> 94A44` diagnostic |

The positive software input declares PA `3000100000`, length `40000` hex,
virtual base `S` and physical base `3000000000`. The producer itself computes
start `S+100000`, usable start `S+104000` and end `S+140000`. Its output storage
starts as raw `CC` bytes. The target's DC ZVA instructions run only with an
explicit software DCZID/EL1 profile; the unknown-profile case stops before the
first such instruction and preserves the earlier vector stores.

The current input is an explicit function-ABI memory-map node, rather than a
runtime loader dump. The original device-tree template lacks BootKC-rs. Native
BootArgs and loader publications remain upstream dependencies. Successful
callee services and old LAB-state imports are zero.

`declare_inputs` supplies only original immutable name/vector bytes. `fixture`
adds the explicitly labelled software node, wrapper, BootArgs base fields,
raw workspace storage and stack. The independent C path links
`sptm_debug_header.c` and `sptm_bzero.c`; it reads no original target outputs.

Original inputs, words, targets, C output, per-case differences and compilation
log are preserved under `Q/sptm-boot-workspace`. A setup-time Capstone
`bytearray` to Unicorn `bytes` conversion was corrected before any target was
successfully executed. Saved targets are reused on subsequent C changes.

`Q` is `C:/Users/Color_Fox/apple-research-generated/20261210`. Run
`research/vm_bootstrap/sptm_boot_workspace_check.py` in the existing WSL venv
only when the implementation or inputs change.
