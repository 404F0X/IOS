# Same active pmap: real phystokv returns and PVH zero boundary — 21G93

Both trees pass the translation and first missing-write comparison in
`C-v1` and the shared implementation in `C-v2`. The subsequent `zero/C-v1`
runs supply explicit software storage and CPU geometry, return from bzero
and reach the first thread-register read. Each tree retains its own
original and C frame throughout.

| Saved parent input | Output | New original words | Ordered beats | Known RAM bytes | Symbolic RAM bytes |
| --- | --- | ---: | ---: | ---: | ---: |
| Original 684B software tree, DT C-v2 | `Q/pmap-bootstrap-phystokv/C-v2` |246|62|512939|24|
| J717AP defaults-positive 4028B tree, defaults C-v1 | `Q/pmap-bootstrap-defaults/phystokv/C-v2` |246|62|516299|24|

Both targets were saved before their reference compilation/execution. The
second run executes only the new changed-input scope; the684B scope is
not rerun. Both upstream guest/C reexecution counts are0. Build logs under
`gcc -std=c11 -O2 -Wall -Wextra -Werror` and difference JSONs are empty.

## Actual algorithm, publications and returns

The public algorithm is
`P/sources/xnu-xnu-10063.141.1/osfmk/arm64/sptm/pmap/pmap_data.c:276`.
Its four physical-to-virtual operations occur at lines364,367,376 and379.
The saved21G93 KC words determine all register/flag effects, widths,
ordering, return addresses and the actual zero-entry implementation.
Each output's `source.json` binds these original words to the KC.

The same active endpoint enters `libsptm_phystokv@8726C8C` with
`X0=3000200000`, `X1=09B07D78`, LR=`814CAB0`, SP=`09B07D60`.
The leaf reads its own actual ready byte, count pointer, count and row
pointer published by the accepted prior libsptm initializer. Each row has
physical base, virtual base and a32-bit16KB-page count at offsets0/8/16,
with stride24. The code checks containment and computes virtual base plus
physical displacement, stores the result to the real caller's stack slot,
and executes its plain RET at `8726D00`.

All four calls examine the four own raw rows,16 row examinations total.
The output value is computed independently from each actor's own input
and memory. The translations and actual caller continuation are:

| BL callsite | Physical input | Virtual output | Real LR |
| --- | --- | --- | --- |
|814CAAC, inherited pending call|3000200000|FFFFFE0040200000|814CAB0|
|814CAE0|3000210000|FFFFFE0040210000|814CAE4|
|814CB44|3000250000|FFFFFE0040250000|814CB48|
|814CB7C|3000200000|FFFFFE0040200000|814CB80|

The caller publishes `pp_attr_table` at `K+79D88A8` and `pv_head_table`
at `K+79D88B0`, where `K=FFFFFE0000000000`. It computes the actual
multiply/shift PTD sizing sequence: `ptd_per_page=0x275`, one PTD page,
`ptd_root_table_size=0x4000`. `avail_start` is advanced and rounded to
`3000254000`; its real storage is `K+79D90E8`. The complete zero request
is the contiguous `0x54000` bytes starting at physical `3000200000`,
virtual `FFFFFE0040200000`. `C-v1/translation-receipts.json` records the
four own stack-result stores and these independently computed values.

## Exact new dependency and live stack

`814CB94 BL 7FC0C00` supplies `(virtual,0x54000)` to the actual zero
implementation. Its PACIBSP executes with each actor's own inherited
active software PAuth context. Its pre-index STP writes the actual FP
and freshly signed LR to `09B07D50/09B07D58`, SP becomes `09B07D50`,
FP becomes that SP, and the implementation sets X1=0, X2=0x54000 and
X3=FFFFFE0040200000. Its actual length comparison sets NZCV=2.

The first output instruction is `7FC0C20 STP X1,X1,[X0]`. Its first
8-byte beat faults strictly at `FFFFFE0040200000`. None of the requested
344064 output bytes has admitted storage in either inherited own Bus.
The translation inventory supplies an address relation; it does not
produce storage or establish physical ownership. The exact continuation
is the saved original/C state at this faulting instruction, with all
outer pmap/data frames still present. The zero helper's signed return
is for `814CB98`; neither zero nor pmap-data has returned.

## Large bzero and PTD publication

`pmap_bootstrap_zero_check.py` resumes the faulting instruction with the
saved SP, FP and signed LR. Each actor admits a fresh 0x54000-byte software
region filled with A5 at its own computed destination. The software CPU
profile supplies 64-byte lines (DCZID_EL0=4) and permits DC ZVA at EL1.
The guest executes the original DC instructions. The C bus models each
line as 64 ordered byte writes. Four STPs at each end and 5374 interior
lines cover the region exactly once. RETAB returns to `814CB98`.

The caller links the last of 629 descriptors at `FFFFFE0040253AE0`,
sets the PTD head to `FFFFFE0040250000` and reserves physical addresses
`[3000254000,30002A4000)`. Both branches match 21545 instructions,
343965 ordered accesses and 5376 architectural events each. They stop
before `MRS X8, TPIDR_EL1` at `814CC1C`, SP=`09B07D60`, NZCV=6.
The thread continuation below resumes both checkpoints.

The parent with 684 bytes originally resumed from the C-v1 write fault.
C-v2 reproduces both write faults and supplies the default parent for
fresh runs. Each translation output stores the next pair of checkpoints
under `zero/active-bzero-ptd-to-thread-target.json.gz` and
`zero/C-v1/active-bzero-ptd-to-thread-C.json.gz`. These runs use software
memory, CPU and BootArgs. Device execution and native DRAM ownership
remain open.

## Boot thread and first per-CPU address conversion

Run `research/vm_bootstrap/pmap_bootstrap_cpu_check.py` in the same WSL
environment. Both parent directories gain a `zero/thread/` directory.
The saved continuation pair is `active-thread-to-kvtophys-target.json.gz`
and `C-v2/active-thread-to-kvtophys-C.json.gz`. Each side retains its own
software architecture inputs, pmap stack, frame and 24 symbolic RAM bytes.

The checker executes three cold `arm_init` fragments with a separate helper
frame on each original Bus. Their public algorithm is in
`osfmk/arm/arm_init.c:364,435–460`. The 21G93 words determine addresses
and widths.

| Fragment | Instructions | Result |
| --- | ---: | --- |
| `814F730..814F818` | 58 | Initialize BootCpuData at K+AB4C630 |
| `814F998..814F9A4` | 3 | Publish the explicit cold master_cpu value 0 |
| `814F9FC..814FA50` | 391 | Copy the 0x578-byte thread template and publish three thread registers |

The readable C producers `cold_cpu_data` and `ap_boot_thread` in
`research/ane_sender/typed_cold.c` and `initializer_registry_thread.c`
compute the CPU and thread objects for C-v2. The separate prior C trace
from `research/typed_heap/thread_inventory.py` checks 410 ordered public
accesses against the new target. The checker replays its loads and stores
on a separate copy and compares the resulting memory with the readable
producers. C-v1 used that trace directly. The cold declaration and public
trace subsets are saved as `cold-windows.json` and `publisher-public-C.json.gz`.

The suspended pmap resumes at `814CC1C` with TPIDR_EL1=K+AC15D88. It
reads CpuDatap, restores the original ten registers and authenticates LR
K+8141BE4 at SP 09B07DD0. The tail call to `814ECB0` publishes CPU number
0 in BootCpuData+2D8, replacing FFFFFFFF. Its first `kvtophys` argument
is K+AB4B010. The inherited linear interval is [K+40000000,K+42000000),
so the machine executes `87269D8 BL 8726880`. Each branch compares 49
retired instructions, 29 accesses and six architectural events including
the missing DAIF read. The call remains live at SP 09B07D50.

`source-limits.json` records two upstream gaps. The firmware template
has ten CPU nodes, all marked waiting. XNU selects a running node in
`osfmk/arm64/machine_routines.c:975`; the runtime topology result at
K+7A65260 is absent. The cold windows also skip `814F9A4..814F9FC` for
CPU stacks and CpuDataEntries. BootArgs.virtBase=K+20000000 lies above
the static per-CPU address. Continuing the actual conversion requires
the AP interrupt state and stage-1 mapping for this address.

## Own raw reconstruction and unknown values

`parent-replay.json` records two independent saved-parent replays onto
each actor's own prior raw input. The original684B parent has209 ordered
effects; the defaults4028B parent has906. Neither scope calls the DT
implementation, its checker, or its C reference. This makes the current
work independent of concurrent extensions to positive DT queries.
The new code imports only the already established typed ABI declaration
from `pmap_bootstrap_dt.h`; it calls no DT function.

The own C state preserves the exact parent's register-origin vector,
known masks and24 unknown stack bytes, including their byte-offset
origins. All new reads require known values; new writes clear any old
origin at that address. Unknown GPRs remain unchanged and unknown,
including X27/X28. All previously verified caller bytes are retained.
Every new read of private stack bytes is checked against actually
produced storage. Known RAM compares numerically, and inherited unknown
RAM compares by original register origin. Final known GPR mask is
`67F8FF7F`, Q mask7, NZCV2, SP=`09B07D50` in both variants. All known
CPU/Q fields and the one new architectural PAC action match.

`execute(Context*)` contains setjmp. The mutated Context is allocated by
its caller, so longjmp preserves defined C11 state. The pointer local
is not modified. Unsupported translation and short zero arms retain their strict stops.
No successful translation/zero callback, completed target RAM, target
Frame, target keys, or already initialized output arena is imported.

## Inputs, flags and reproduction

Run the zero checker after translation, once with its default parent and
once with `--parent ../../pmap-bootstrap-defaults/phystokv`.

With no new option, existing `--parent` / `--output` semantics remain:
parent `../../pmap-bootstrap-dt`, parent stem
`same-active-DT-to-phystokv`, parent C-v2, tree_size684, output
`../../pmap-bootstrap-phystokv`.

`--defaults` selects parent `../../pmap-bootstrap-defaults`, stem
`j717ap-defaults-to-phystokv`, parent C-v1, tree_size4028, output
`../../pmap-bootstrap-defaults/phystokv`. Explicit `--parent` or `--output`
still overrides the corresponding directory. C-v1 names the original reference results; C-v2 names the final shared
reference results. Use the explicit reference version below. Input metadata distinguishes the changed tree from the baseline;
no further raw input is changed after either saved parent endpoint.

```
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -B research/vm_bootstrap/pmap_bootstrap_phystokv_check.py --reference-name C-v2
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -B research/vm_bootstrap/pmap_bootstrap_phystokv_check.py --defaults --reference-name C-v2
```

Each output retains `input.json.gz`, `own-input.json.gz`,
`same-active-phystokv-to-PVH-zero-dependency-target.json.gz`, and
`C-v1/same-active-phystokv-to-PVH-zero-dependency-C.json.gz` (original)
and `C-v2/same-active-phystokv-to-PVH-zero-dependency-C.json.gz` (final).
The own C endpoint includes its own complete sparse blocks, typed CPU
state/origins, exact strict write fault and PAuth event. Both output
paths resolve through their parent Q junctions to
`G:/Hackergame/research/apple-research-results-20261212`.
