# SPTM layout workspace prefix on actual MMU

`sptm_boot_layout_workspace.c` continues the live ordinary88770 frame at
`image_base+88A78`, stopping before the allocator BL at `+88D1C`.
The actual image base is `FFFFFE0018684000`; the positive checkpoint is
`FFFFFE001870CD1C`, with X0=2, X1=1, X2=0. Outer88770 has not returned.

The structured C algorithm follows `research/sptm_startup_memory/boot_layout.c`
and the independently bound original words. It produces pool1's first page,
the metadata pointer/physical extent/page count, zeroes the metadata backing,
marks every descriptor's pages, marks metadata's own pages kind2, and checks
every workspace page is kind2. Nested87A74 and8C08C execute their actual
private stack saves/loads and PACIBSP/RETAB actions17/18. Zeroing links the
existing explicit-base `sptm_bzero.c`, including its checked veneer.
Unimplemented lookup dependencies retain their real call/PC boundary.

Run from the repository through WSL:

```
/home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_boot_layout_workspace_relocated_check.py
```

Output root is Q/sptm-boot-layout-workspace-relocated, a junction to the
same-name GOUT directory. The default successful input set is its
`mapped-capacity` subdirectory. `experiment.json` precedes original execution;
each case's `target.json.gz` precedes the independent C run.
`source.json` binds actual image words, and `C-v1` freezes C/header sources
and the `-Wall -Wextra -Werror` build receipt.

| New raw ABI case | Original words | Ordered accesses | New workspace accesses | PAuth events | Stop |
|---|---:|---:|---:|---:|---|
| workspace-kind2 | 2856 | 2640 | 2564 | 81 | +88D1C |
| workspace-kind-error | 2297 | 2402 | 2326 | 49 | +89A90, strict4 |

`mapped-capacity/checks.json` and `C-v1/checks.json` report PASS. Total5153
new original words;32234 ancestor words use saved CPU/word/ordered-read proof.
The old493-word layout-entry cases were not executed. The changed raw ABI
requires its own221-word entry prefix on each new original recipient; its C
prefix independently generates the live frame before invoking this module.
The positive workspace suffix is2635 words. All ordered VA/PA accesses,
translation paths, PAuth events/keys, defined GPR/SP/NZCV, preserved SIMD and
all103812 mutable physical bytes (including private frames) match. Both
cases write19 descriptor page kinds and1 metadata page kind. The positive
case verifies16 workspace pages. Successful callee services are zero.

The software functionABI declares an8MiB layout extent beginning at the
loader's physical capacity start3002000000, raw workspace bounds
3002100000..3002140000, two image descriptors, and a16-page kind2 workspace
descriptor. Metadata backing3002180000..3002184000 starts rawA5;
`594E0` and `59258/59260` are raw output storage. The metadata VA is
FFFFFE0012180000. This explicit extent and raw workspace pair are component
inputs; the original full438/MMU ancestor remains independently produced.
The negative changes only the initial workspace descriptor kind to11 and
preserves the zeroed metadata and all19 descriptor writes at89A90.

The initial attempt to declare backing below the loader's explicit physical
capacity failed before executing guest words and is retained in the result
root. The first positive run stopped in the harness at indexed LDRB88CF8;
its `harness-failure-*.json.gz` was resumed from its own saved before-Frame,
without replaying the retired prefix. The final target retains the complete
ordered trace. No target bytes, CPU frame or key bank feed the C recipient.

Integration imports `Result`, `State`/`LayoutState`, `fixture(bad_kind=False)`,
`declare_inputs(k,c,bad_kind=False)`, `abi(c)`, `bind(c)`, `bindlib(lib)`,
`build(out)`, `rawcall(lib,h,state=...,base=...,pc=...)`,
`original(c,parent,out,resume=None)`, and
`reference(lib,c,stages,out,continuation=None)`.
The C interface is the committed `sptm_boot_layout_workspace.h` signature;
the output state reuses `sptm_boot_layout_entry_state`.

The reference continuation receives the same reader/domain/Bus in `ctx`,
plus `workspace_result` and `workspace_state`, after an immutable snapshot
of this stage. Successful state mask3FF80007 defines X0..2 and X19..29;
SP=FFFFFE0018642F50, NZCV=6. Error state mask3FF80001 leaves volatile X1/X2
unknown. An original resume preserves its own trace, keys and overlays,
skips raw declaration, and uses a successful checkpoint's boundary Frame.

The allocator BL88D1C is the next dependency. Native workspace production
and continuous same-main admission are left to their actual upstream
producers; this checker uses an explicitly declared raw functionABI.

## Full software RAM variant

The integration variant is `fixture(full_ram=True)` or
`declare_inputs(k,c,full_ram=True)`. Run only this added scope with:

```
/home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_boot_layout_workspace_relocated_check.py --full-ram --reference-name C-full-v1
```

Its independent raw input uses the existing `c.fields` physical/virtual bases
and10000000 memory size. First-available/metadata backing remains the explicit
in-capacity PA3002180000; the rawA5 backing is now40000 bytes. Thus image/pool0
page indices fit the initialized metadata extent. The smaller8MiB case is a
local layout-prefix case; the full variant is the downstream integration ABI.

`full-ram/checks.json` and `full-ram/C-full-v1/checks.json` report PASS:
17990 new original words (221 new raw-ABI entry +17769 workspace suffix),
262639 ordered accesses (262563 workspace),81 real PAuth actions,
4094 DC ZVA instructions,349572 mutable physical bytes. Metadata has16 pages;
19 descriptor pages and16 workspace-page checks complete at88D1C. X0..2,
known GPR/SP/NZCV, every ordered VA/PA/path, every private-stack byte and all
physical RAM/key/action outputs agree. Original target is
`full-ram/full-ram-workspace-kind2/target.json.gz`; its exact raw input is the
adjacent `input.json.gz`. Ancestor32234 words are read-proof reused, old guest
scopes rerun zero. The two smaller cases were not rerun for this addition.

DC ZVA's original hook and C action10 come directly from the already tested
`sptm_boot_workspace_relocated_check.mmu_original` patch and
`mmu_extra_action`. The explicit CPU policy is DCZID_EL0=4, EL1 ZVA allowed,
native observation false; the original CPU executes each actual DC word.
The earlier generic experiment's one-page wording applies to the smaller
ABI; full variant `inputs.json.gz` records the40000-byte raw backing before
its new target execution.
