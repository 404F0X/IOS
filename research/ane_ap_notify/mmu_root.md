# RTKit translation-root initialization

Target: h16 ANE firmware UUID `ccdf9835-1b7b-3e14-b2f9-a57ed24f0167`.
`Q/ane-mmu-root/checks.json` records **23,032 new original instructions,
seven input cases, PASS**. Original Unicorn execution checks complete Frame,
defined RAM and ordered writes; the sibling C model checks the complete output
context, allocator state and every descriptor. Accepted parent inputs are
executed zero times.

## Actual boot caller

The primary case executes `94cd0..94cdc ->966cc ->9633c`, returning at
`94ce0`. X23=`50bf08` and X25=`eca70` are this function component's inputs,
matching the actual `94c90` and `94cb8` producers. The target file-backed word
at `eca70` supplies40 address bits; page constants at `b4080/84/88` supply
14-bit pages,16384-byte pages and11 index bits. Their device runtime values
have not been observed.

The actual target produces the complete32-byte root context at `50bf20`:

| Offset | Meaning | Actual primary value |
|---|---|---|
|0 |root-table pointer |`50a560` |
|8 |root index shift |36 |
|10 |virtual-base page index |0 |
|18 |address-space page count |`4000000` |

`9637c` writes all16 root descriptors. They encode the per-entry address
fields and **remain invalid**. Root initialization is followed by mapping
construction; these entries do not yet translate the config query VA `38000`.
The subsequent boot code at `94d6c/94d70` reads this context root and installs
TTBR0_EL1. That installation is not executed by this component.

The primary case needs no allocation result or finite table-page allocator
input: the40-bit branch selects the actual static root. Writable table/context
storage starts asCC; original stores produce every output byte.

## Additional function inputs

Independent cases exercise the complete36-bit root initializer using one
page of a finite, explicitly supplied table arena, and its allocation-exhausted
path. The allocator at `95dc4` advances its used-page count and returns the
actual table pointer. An exhausted arena returnsNULL through `a5284`, writes
only the context root/shift pair, and reaches the original diagnostic call at
`9f270`; its untouched context tail remainsCC. The diagnostic body is pending.
The arena's software addresses carry no physical-memory provenance.

Four direct `9633c` cases cover zero entries, attribute filtering and page
stride, the all-physical-address-bits sentinel, and physical-mask wraparound.
The target's physical-address field is42 bits with its low14 bits removed;
attributes retain only `fff0000000000fff`. These are this target function's
rules, not a general Arm address-translation model.

## Next dependency and boundaries

The complete executable-text system-register scan is retained at
`Q/ane-mmu-producer/system-register-sites.json`. It locates the early
`254..4fc` boot setup and runtime `94cb0..94db4` MAIR/TCR/TTBR/SCTLR setup,
plus save/restore and context-switch sites. The next producer is the actual
mapping path called at `94d54/94d68`, before TTBR installation.

This is an executable root-initialization component on fresh function memories.
It does not execute the preceding native SCTLR branch, establish live physical
backing, install MMU registers, or supply an AT/PAR result. The pending native
configuration remains at `967e8 AT S1E1R,X8`, X8=`38000`. Its Bus, stack and
architectural context receive none of these independently produced inputs.

## Run and restore

From the repository root in the existing WSL environment, only after an input
or implementation change:

```sh
/home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/mmu_root.py
```

Arguments accept `--payload`, `--artifact-root`, `--base-map` and `--output`.
Each case saves its original source-bound target execution, oracle result,
checkpoint, inputs and instruction trace. The completed top-level result is
never automatically rerun. `restore_checkpoint(payload, artifact_root,
case_directory)` returns `(saved,bus,architecture,frame,engine)` without guest
execution; preserve the parent output's `source.json` and compiled map, which
can be rebuilt from the retained source and original firmware.
