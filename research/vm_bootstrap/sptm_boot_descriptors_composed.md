# Same-Bus image inventory and optional runtime consumers

`sptm_boot_descriptors_composed_check.py` composes the existing complete image
descriptor producer73B4C..74664 with all six optional runtime-blob consumers
74664..74A6C. Both stages operate on one Bus and the same mutable byte cells.
The initial raw function ABI and21-field analysis ADT are unchanged from
`Q/sptm-boot-image-descriptors/source-prefix-image-descriptors-input.json.gz`.
No raw input bytes are added.

The successful **19076-word** original image target is reused directly from
that parent directory. Its original74664 Frame and original-produced blocks
are used only to continue the original machine. The new continuation executes
**7661 words** with its existing count19 and19 produced rows, stopping74A6C.
This is a new same-Bus input for the optional consumers, and the image prefix
is not reexecuted. `prefix-reuse.json` records the unchanged input/target paths.
`optional-input.json.gz` and `optional-target.json.gz` preserve the original's
actual continuation; `target.json.gz` combines the saved prefix and new suffix
without replaying any prefix instruction.

C independently reconstructs the earliest raw input from the retained source
plan. On one Bus object it invokes
`vm_sptm_boot_image_descriptors_reference` and then
`vm_sptm_optional_blobs_reference`. The second invocation uses its own image
producer's RAM. No target Frame, returned property pointer, counter or row is
supplied to C.

Only live input registers are needed at the internal seam: the initial
declared X20, X28, FP and SP are preserved. The bound74304 instruction
`ADRP X22,S+58000` produces X22, which equals that same declared X20 page.
`optional_abi(raw)` therefore derives X22 from the unchanged declared X20.
It does not read a target checkpoint or fetch a completed value from memory.
Each query overwrites its volatile arguments before using them. Private
callee-saved stack values remain excluded; the original caller's scratch
outputs and complete public inventory storage are compared.

The image stage performs17 required and5 optional queries, publishes19 rows
and skips zero-length CL4-ro/le plus absent RAMDisk. The following six real
queries for RTBuddySeg, SEPFW, SEPPatches, uStuff, preoslog and SPTMDebug all
skip absent properties. They do not read the descriptor count or phase.
The optional Result's `count=0` is an unobserved field; the actual shared
inventory counter stays19. `inventory.json` records every complete40-byte
row, PA, page count, kind and flags from C's own final Bus.

Final row order is DeviceTree; SPTM-ro/rx/rw/le; TXM-ro/rx/bx/rw/le;
BootKC-ro/rs/rx/bx/rw/le; TrustCache; CL4-rx; CL4-rw. The optional suffix
retains all those rows unchanged.

`Q/sptm-boot-descriptors-composed/checks.json` and `C/checks.json` report
`PASS_SAME_BUS_BOOT_DESCRIPTORS`:

| Observation | Result |
| --- | ---: |
| Reused original image words |19076 |
| New original optional words |7661 |
| Composed original words |26737 |
| Ordered public8-byte beats |4046 |
| Applicable RAM bytes |4301 |
| Final descriptor count |19 |
| New raw bytes / successful callee services |0 / 0 |

Public ordered accesses, every applicable RAM byte, both stages' operation
counts, strict status, internal boundary value and architecture events match.
The final strict/pending/event lists are empty; status0/stop74A6C is an internal
boundary and both C Results keep `returned=0`. GCC
`-std=c11 -O2 -Wall -Wextra -Werror` passed with an empty build log. New target
evidence was saved before C compilation/execution. Old passed scopes rerun0.

Reusable Python exports are `bind(k)`, `optional_abi(raw)`,
`prepare(k,parent,out,words=None,decoded=None) -> (raw, combined_target)`,
`build(out)` and `reference(lib,raw)`. The four linked C units are
`sptm_boot_image_descriptors.c`, `sptm_optional_blobs.c`,
`sptm_debug_header.c` and `sptm_boot_descriptor.c`. A changed C/header uses a
new `--reference-name`; existing original targets remain cached.

Run from the repository with the existing WSL venv:

```sh
/home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_boot_descriptors_composed_check.py
```

The73914 workspace-range/order validation and its earlier chained-fixup
producer remain unjoined. The input ADT is explicitly a function-analysis
serialization of the source prefix; native final DT/BootArgs and late loader
fields remain upstream. The next actual main-caller operation is74A7C→72858
for required BootArgs.
