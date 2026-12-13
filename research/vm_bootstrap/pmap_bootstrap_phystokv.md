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
K+7A65260 is absent. The original windows skip `814F9A4..814F9FC` for
CPU stacks and CpuDataEntries. BootArgs.virtBase=K+20000000 lies above
the static per-CPU address.

## AP address translation and CPU identity

The continuation in `pmap_bootstrap_at_check.py` starts with each actor's
own saved registers, stack, memory and PAuth configuration. The six system
instructions at `8726880..8726894` execute at their KC addresses on an
ARM64_MAX Unicorn CPU with CPU-managed translation. The outer interpreter
keeps the pmap frame. X0..X2 move between the interpreters at each system
instruction. DAIF and PAR persist across both conversions. The C reference
uses a separate physical descriptor walk in `ane_ap_notify/mmu_at.py`.

This experiment supplies software DAIF, TTBR1 and table contents. The
published kernel_pmap root PA is 3000048000. Three child page locations
are explicit controls. The 42-bit high VA, 16 KiB granule profile takes
the two KC page placements from the separate m1n1 loader layout at
`Q/sptm-loader-plan/large-prefix.json`. Each `ap/placement.json` records
the corresponding image slices and file extents. The per-CPU page at
K+AB48000 uses KC file offset 3B44000 and software PA 3008D00000.
Native AP tables and the runtime interrupt bank remain outstanding.

| Input under `zero/thread/ap` | Retired | Accesses | Outcome |
| --- | ---: | ---: | --- |
| 684B, `unknown` | 2 | 0 | Missing L3 backing stops before AT at 8726888, DAIF 3C0, PAR unknown |
| 684B, `invalid` | 27 | 4 | Zero leaf gives PAR 80F, restores DAIF 300 and reaches an unbacked byte at 12A in the fallback at 8726B20 |
| Both trees, `mapped`, each | 70 | 23 | Two returns, 15 architectural events, DAIF 3C0, topology read at 814ED38 |

The two successful calls write 3008D03010 and 3008D03610 at K+AB4B810
and K+AB4B818. The shared page and 0x600 displacement agree with the
ops and templates pointers from `osfmk/arm64/sptm/pmap/pmap_data.c:2092`.
The missing-table control checks backing before execution because treating
absent RAM as zero would turn an unknown input into an architectural fault.

`pmap_bootstrap_topology_check.py` uses the projected 10,532-byte J717AP
`/cpus` subtree at template offsets [22024,32556). Each of ten separate
row entries at 815BA2C takes an explicit child pointer, row index, stride
0x78, row base and default die ID 0. The KC runs the row address calculation,
`ml_readprop`, SecureDT and the store at 815BA5C. Each load at 815C724
must come from its own child and match its 32-bit store at row+4.
The ten entries total 1,490 instructions. The independent C tree parser
produces the same physical IDs 0..5 and 256..259 in the same fields.
The comparison here covers those fields. Full parsing, registration and
selection of the running CPU are still pending.

Only the four produced bytes of CPU0 enter each corresponding pmap
actor at K+7A64CFC. Both saved trees keep their original DT contents.
Each executes seven more words from 814ED38 to the outgoing
`sptm_cpu_id` handoff at A8C8CC4. SP is 09B07D70 and LR is K+814ED40.
The service return and the subsequent scratch and previous-PTE publications
are pending. See `mapped/topology-rows/checks.json` under the 684B tree
and `mapped/cpu-id/C-v1/checks.json` under each tree.

From the repository root in the analysis WSL environment, run
`python -B research/vm_bootstrap/pmap_bootstrap_at_check.py` then
`python -B research/vm_bootstrap/pmap_bootstrap_topology_check.py`.
Saved target and reference outputs are reused when present.

## Boot stacks and CpuDataEntries on the 4028-byte branch

`python -B research/vm_bootstrap/pmap_bootstrap_cpu_entries_check.py`
continues the second cold window at 814F9A4. The results below live under
`Q/pmap-bootstrap-defaults/phystokv/zero/thread/cpu-entries`.
The corresponding public code is in XNU 10063.141.1,
`osfmk/arm64/sptm/arm_init_sptm.c:694–701`. The earlier CPU0 input remains
explicit. The firmware template supplies no running CPU.

The 22 KC instructions set the interrupt stack top to K+AC04000, store
the signed interrupt stack pointer and set the exception stack top to
K+AC0C000. They read the two copied BootArgs fields and publish the
physical and virtual addresses of BootCpuData to the 16-byte slot at
K+AB82168. The original and C executions use the same Unicorn signing
backend with separate CPU instances and an explicit software profile.
The comparison covers all seven memory accesses, known registers, the
architecture event and 1,104 bytes of memory for this fragment.

| Input | Result |
| --- | --- |
| `missing-apda` | Eight instructions and one store before the missing CPU input at 814F9C4 |
| `inherited` | The previous virtual base K+20000000 produces PA 2FEAB4C630, below the declared physical base 3000000000 |
| `linear` | An effective BootKC-rw base K+1E48000 produces PA 3008D04630 for K+AB4C630 |

The effective base is a software consistency control. The previous AT
translations for K+AB4B010 and K+AB4B610 each supply an anchor on the
preceding page. The next page's expected CPU address comes independently
from the kernel's `__percpu` file offset 3B48630 and its loader extent.
The pinned m1n1 writer in `Q/sptm-main-bootargs/full-source` instead
published K+10000000. With that base, a linear projection of the loader
locations would require offsets D970000, A0A8000 and E1B8000 for BootKC-ro,
BootKC-rx and BootKC-rw respectively. See `placement-check.json`.
The runtime mapping across all three regions remains open.

The linear branch changes the raw software BootArgs before the copy.
Only the copy and physical prefix execute again (565 instructions).
The resulting three changed words are the source, copy and gVirtBase.
The caller frame matches and the intervening pmap stages leave those
words untouched. The new cold registers feed 391 thread instructions,
with 365 ordered public accesses matching the C trace. Each side then
replays its own 29 + 23 + 1 active accesses and preserves the new stack
fields and slot through the CPU-index handoff. Resume under
`linear/active` using `percpu-physical-id-target.json.gz` and
`C-v1/percpu-physical-id-C.json.gz` with their respective input files.

## First selected CPU, startup pointers and the active consumer

`pmap_bootstrap_cpu_selection_check.py` starts from a 14,560-byte software
tree containing chosen, defaults and the 10,532-byte J717AP cpus subtree.
The raw BootArgs declare that length and carry the command line. The
original copy and PE initializer publish the DT pointers and bounds.
The topology function then executes from 815B764 to its first registration
call at 815B890. All four targets are saved under
`cpu-entries/linear/cpu-selection`.

| Case | Changed raw input | Nodes visited | Topology instructions | Logical / physical ID | Boot pointers | Config flag |
| --- | --- | ---: | ---: | --- | --- | ---: |
| template | Original waiting states | 1 | 16883 | 0 / 0 | Empty | 1 |
| running0 | CPU0 state running | 1 | 16955 | 0 / 0 | CPU and cluster row 0 | 1 |
| running6-mask64 | CPU6 state running, cpumask=64 | 7 | 24699 | 0 / 256 | CPU and cluster row 0 | 1 |
| running9-mask0 | CPU9 state running, cpumask=0 | 10 | 28252 | 0 / 259 | CPU and cluster row 0 | 0 |

The three running states are explicit software DT changes. Original
firmware supplies waiting states for all ten nodes. The parser shifts the
mask once for each visited node. A disabled running CPU is selected and
clears cpu_config_correct. Each selected node here becomes logical row 0.
The CPU6 and CPU9 controls produce P-type rows.

`pmap_bootstrap_cpu_selection.c` independently parses that cpus subtree
and computes the CPU, cluster and topology-info fields up to registration.
`vm_boot_cpu_rows` consumes caller-owned cold buffers of 1200, 144 and
112 bytes, a limit, a mask and the config flag. Each comparison covers
all 1,456 bytes and all other public memory. Copied BootArgs, actual
SecureDT publication and the command-line mask read sequence are also
checked. Its target layout includes the die-id read and max_die_id update
at 815B988..815BA44. The public source uses a constant for die_id.

For each running case, an explicit arm_init component entry at 814F984
reads the produced boot pointer and logical ID and publishes master_cpu
and BootCpuData.cpu_number in eight instructions. The parser's original
frame stays suspended before registration. Each `master-target.json.gz`
is a separate component entry on the same Bus. Its presence records this
binding, while the registration and topology return remain pending.

`pmap_bootstrap_selected_cpu_check.py` binds the selected logical number
and the four-byte phys_id to the existing pmap component input. It retains
the pmap caller's own stack and state. Each `active-pmap` target and C
comparison runs seven instructions, leaving X0 equal to 0, 256 or 259,
respectively, at A8C8CC4. The config=0 case retains that diagnostic.
The input also retains the pending topology frame. This composition uses
explicit component inputs. The full boot invocation remains to be joined.

`pmap_bootstrap_selected_stacks_check.py` connects the running0 and
running6-mask64 cases to ordinary CPU initialization. From the real copy
exit frame it runs 58 instructions at 814F730, independently compares the
readable cold CPU producer, then replays each PE/topology/master access on
that same memory. From the master frame it executes the next 22
instructions to 814F9FC. Both original and C publish CpuDataEntries PA
3008D04630 and preserve the selected CPU fields. The combined memory and
the pending parser frame are saved in `selected-stacks/joined-target.json.gz`
and `selected-stacks/C-v1/joined-C.json.gz`. Private parser stacks retain
their separate representations, and public memory is compared.

From the repository root, the three Python scripts run in the analysis
WSL virtual environment. Saved completed outputs are reused.

## Multiple CPU rows and cluster offsets

The cursor in `pmap_bootstrap_cpu_selection.h` retains the DT position,
remaining mask, physical-to-logical cluster map and maximum AFF0 for each
physical cluster. The finalizer emits the two physical cluster offsets.
`pmap_bootstrap_topology_rows_check.py` uses each actor's PE output and
explicit row-level mask. Original ordinary row components start at
815B894, end before each registration and accumulate memory across rows.
The offset component runs from 815C208 to 815C240. Registration and the
parser's final return are pending.

| Running node | Enabled CPUs | Clusters | Boot logical ID | Cluster offsets |
| --- | ---: | ---: | ---: | --- |
| cpu0 | 10 | 2 | 0 | 0, 6 |
| cpu6 | 10 | 2 | 6 | 0, 6 |
| cpu6 | 4 performance cores | 1 | 0 | -1, 0 |

The three cases execute 335,471 original instructions with 53,088
memory accesses. Each row comparison checks public RAM, the cluster
map, maximum AFF0, mask and visit count. The saved inputs and cursor
snapshots are under `cpu-selection/topology-rows`.

## Chip revision, boot thread registers and CpuDataEntries

Run `pmap_bootstrap_topology_publish_check.py` after the row checker.
It joins the two DT page registers X22/X23 from the iterator exhaustion
frame with the offset component's frame at 815C240. The intervening
offset block uses neither register. The original find_entry at 8700834
and property lookup at 8700D6C run on the software DT. The C reader
walks the serialized nodes in depth-first order and records the global
lookup cursor just past the matching name. Each run compares that cursor,
the selected arm-io node, public RAM and both system registers. Unicorn
executes both MSR instructions and reads each register back on the same
CPU. The post-iteration window stops at 815C324 before the stack guard.

| Boot node and enabled CPUs | DT bytes | Chip revision | TPIDR_EL0 | TPIDRRO_EL0 |
| --- | ---: | ---: | ---: | ---: |
| cpu0, all ten | 14,560 | 0xff | 0 | 0 |
| cpu6, all ten | 14,560 | 0xff | 0x1006 | 0 |
| cpu6, four performance cores | 14,560 | 0xff | 0 | 0 |
| cpu6, all ten plus arm-io | 251,540 | 0 | 0x1006 | 0 |

The first three trees omit arm-io. The fourth appends the entire J717AP
arm-io subtree [33356,270336) after clearing property size flags with
`project_template`. It increments the root's child count and runs the
independent SecureDT initializer on both sides. The CPU rows retain
their original address. This is an explicit input to the lookup stage.
The original four-byte load at 815C364 reads revision zero. Together
the four cases execute 53,016 instructions and observe 11,751 accesses,
plus 13 instructions and four writes for that separate DT initialization.

`pmap_bootstrap_topology_stacks_check.py` uses two of these publications
as inputs to the independent arm_init entry at 814F984. Its C state
starts with all GPRs unknown. Both actors consume their own cold CPU
record, linear BootArgs pair and boot row. The 30 consecutive instructions
to 814F9FC select master_cpu, update BootCpuData.cpu_number, sign the
stack pointer under the existing software profile and store one slot.
Physical CPU 0x100 selects slot 6 at K+AB821C8 with all ten CPUs and
slot 0 at K+AB82168 with the performance cluster alone. Both slots
point to the same boot CPU object at PA 3008D04630. All eleven ordered
accesses, the signing event and the other nine slots agree in each case.
The caller entry is separate from the pending registration and parser
return. Saved results are under `cpu-selection/topology-publication`,
including `stacks/<case>/{joined-target.json.gz,C-v1/joined-C.json.gz}`.

### First boot thread on the selected CPU

`pmap_bootstrap_topology_thread_check.py` resumes each original and C
checkpoint at 814F9FC with its own saved registers and memory. The added
storage comes from `thread/cold-windows.json` for the thread template,
destination, relocated publication pointer and its target. The C component
executes the fixed 0x578-byte forward copy, including the overlapping
alignment groups and the signed return. The private 16-byte frame carries
X29 as eight bytes of origin 30 and the signed LR. The C model restores
that same symbolic X29. Only the comparator resolves it to a numeric value.

At 7FC5A44..7FC5A60, machine_set_current_thread publishes the boot thread
in TPIDR_EL1 and BootCpuData+28. The 7FC5A50 load reads BootCpuData+428,
which is still zero in these cold records. The following MSR therefore
changes TPIDR_EL0 from 0x1006 to zero on the ten-CPU case. The four-CPU
case enters and exits with zero. Both retain their selected master_cpu,
CPU number and all ten slots. TPIDRRO_EL0 comes from thread+130.

Each run compares 391 instructions, 369 ordered accesses, the signed
call and return, three executed MSRs, known registers, Q0, NZCV and the
private stack origins. The original and C endpoints at 814FA50 are in
`topology-publication/stacks/thread/<case>/{thread-target.json.gz,C-v1/thread-C.json.gz}`.
This is the instant after the preemption count store.

### Later processor fields and the next current-thread call

From the same two thread snapshots, `pmap_bootstrap_processor_fields_check.py`
uses the byte offset of each selected row as the input to the AppleARMSMP
component at 86FF440..86FF4B0. Its processor_info fields feed the
ml_processor_register component at 815CF14..815CF50. See the public
counterparts in `iokit/Kernel/arm/AppleARMSMP.cpp:203` and
`osfmk/arm64/machine_routines.c:1476`. Each case executes 43 instructions
with 49 ordered accesses. Both CPU6 rows yield 16 MiB in the L2 size
field. The L2 ID, L3 ID and L3 size fields contain zero.

The 815CF4C store fills BootCpuData+428 from the CPU number and logical
cluster. `pmap_bootstrap_processor_tpidr_check.py` independently calls
machine_set_current_thread with the retained thread pointer. Its eight
instructions perform four memory accesses and three actual MSRs per case.

| CPU6 configuration | Logical CPU / cluster | EL0 before | Cached +428 | EL0 after |
| --- | --- | --- | --- | --- |
| All ten | 6 / 1 | 0 | 0x1006 | 0x1006 |
| Four performance cores | 0 / 0 | 0 | 0 | 0 |

The two field windows and consumer have explicit call boundaries.
The scheduler, full processor registration and intervening startup code
remain open. The arm_init frame at 814FA50 is stored separately from
these component frames under `cpu-selection/processor-fields/<case>`.

### PE clock identification and the timebase callback

`pmap_bootstrap_pe_clock_check.py` executes the caller BL at 8702F60,
the DT and string helpers, and the return to 8702F64. It uses the same
CPU6 tree bytes and published DT bounds as the corresponding thread case.
The C reader independently reconstructs the SoC fields and all 200 clock
bytes. The full arm-io subtree produces the SoC base 0x200000000.
The only nonzero write to the timebase field K+ABA45E8 is the **24 MHz
default** at 870223C. The CPU6 properties leave this value in place.
The compact tree lacks arm-io. Its SoC lookup returns early, leaving
the entire cold clock table zero.

| DT | PE instructions | PE accesses | Public bytes compared | Callback |
| --- | ---: | ---: | ---: | --- |
| With arm-io | 35,360 | 6,465 | 259,910 | 61 instructions to 814FA7C |
| Compact | 12,984 | 2,917 | 22,930 | 22 instructions to 81625E0 |

`pmap_bootstrap_timebase_check.py` consumes each actor's own clock table
after checking the complete tree and bounds. It joins the saved 814FA50
thread frame with the callee-saved W22 definition at 814F96C. That
one-instruction producer is executed separately. The callback pointer
uses a software EnIA profile and the same emulation backend on separate
CPUs. The actual call at 814FA78 is direct. Its callback reduces
1,000,000,000 / 24,000,000 to **125/3 ns per tick** and publishes the
second and microsecond divisors 24,000,000 and 24. On the compact input
execution stops at the first invalid-frequency instruction, before the
panic arguments. The returned and rejected states are under
`cpu-selection/timebase/<case>`. The PE inputs and paired outputs are
under `cpu-selection/pe-clock`.

### First early debug event

`pmap_bootstrap_early_trace_check.py` continues the returned arm_init
frame. The bounded copy packs `kernel_startup_bootstrap` into four
arguments. kernel_debug_early uses the inherited TPIDR_EL1 to reach
BootCpuData, compares the CPU number against master_cpu and writes
debug ID 0x07020010. With the counter unknown, 155 instructions and
56 ordered accesses end at 841B9AC. The record index is still zero.
The 24 opaque stack bytes retain their X20, X21 and X29 origins.

From that exact instruction, the explicit first software counter sample
0x100000 from `research/xnu_trace/check.py:32` permits 14 more instructions
and ten accesses. The recorded timestamp is 0x100000, the index becomes
one and the next PC is 814FAB0. Resume under
`timebase/ten-running6-arm-io/early-trace/software-counter` using
`trace-target.json.gz` and `C-v1/trace-C.json.gz`. The parent directory
retains the unsampled counter stop. Both use the original caller stack.

### Same-stack kernel startup sort

Run `pmap_bootstrap_startup_table_check.py` then
`pmap_bootstrap_startup_sort_check.py` with the same Q and 21G93 kernel.
The first reads the 66,768 bytes of `__init_entry_set` in compiler order.
The C decoder takes the raw format8 fields at offsets 8 and 16 of each
record. The other path uses the saved fixup membership and checks the
underlying raw words. Each side applies the software IA profile on its
own CPU. All 2,782 functions are signed, 2,719 argument fields are
rebased, and 63 are zero. The initial cursor is a separate declaration
at AC15B18. Its value is AC6F258 relative to K.

From 814FAB0 the 29-instruction call path computes count and width from
the section boundaries and signs the comparator with modifier E4FE.
The qsort run uses its own unsorted table and the current thread stack
on each side. The C build reuses the qsort and comparator from
`typed-startup-cursor/map`, binding 1,459 + 15 words to the kernel.
The harness records each executed PC, tracks unknown register spills
and requires each recursive stack read to follow a write in this run.
The raw and C paths agree on 314,265 instructions, 109,128 memory
accesses in beats of at most eight bytes, 15 invocations and 7,039
comparisons. The deepest access is 1,752 bytes below the qsort SP.
Whole-record multiplicities are conserved, with keys ranging from
(1, 0) through (16, 0xffffffff).

Five more instructions at 8730C20 restore SP 7E7F00, the caller's
opaque FP and LR 814FAB4. Continue at 8730C94 with W0=3 using
`startup-sort/dispatch/{dispatch-target.json.gz,C-v1/dispatch-C.json.gz}`.
The next step consumes the sorted records and the static cursor.

### First 58 initializers on the selected CPU6 thread

`pmap_bootstrap_startup_dispatch_check.py` continues at 8730C94. The
two actors keep their own thread, CPU registers, BootArgs, 251,540-byte
composed DT, 24 MHz clock, sorted array, stack and early log. The
command line here is `cpumask=64`. The second counter read uses the
software increment of 24 from `research/xnu_trace/check.py`. The first
64-byte trace record survives. The second contains `tunables` and
timestamp 0x100018. Subsequent visits with the same subsystem leave
the log index at 2.

The dispatcher takes the initial cursor from the format8 declaration.
The authenticated call at 8730CF0 sets LR to 8730CF4. The store at
8730CF8 runs after each callback returns. Across the first 58 returns
the guest executed 21,443 instructions. The C run matched the known
registers, typed spills, RAM, architectural events and 6,256 ordered
memory accesses in beats of at most eight bytes. The first three
ordinary names are `smr_call_size_cap`,
`dk_shutdown_timeout_ms` and `iokit_print_verbose_match_logs`.

| Record | Observed result |
| --- | --- |
| 4 | SecureDT found `/defaults` at 6F002AC. Its 31 properties omit `kern.memstat_more_free_mb`. The boot argument scan returned false. |
| 5 | A four-byte `kern.swap_all_apps` value at 6F004D8 reached AB9AA90 through the short memcpy loop. The value became 1 and survived the following argument scan. |
| 6–51 | 46 ordinary callbacks returned. Record 8 restored its caller and tail-called the string parser. |
| 52 | The inherited tree supplied `/chosen` at 6F00038. Its single property was the node name. |
| 53–57 | Five ordinary callbacks returned to the dispatcher. |
| 58 | The SMR check-in initializer wrote 5,000 µs to ABC80D0, read 24,000,000 Hz at AB28000 and wrote 120,000 absolute ticks to ABC80D8. |

For record 58 compare `osfmk/kern/smr.c:1986–2008` and
`osfmk/arm/rtclock.c:506–515` in xnu-10063.141.1. The compiled
multiply and shift implements the same division by 200. The older
`research/xnu_startup_next` run had a zero-initialized clock and
reached 161 callbacks on its own fixture. That count belongs to the
separate empty-command-line run.

Resume from `startup-dispatch/record-58-advance` with the two
`input.json.gz` / `C-v1/own-input.json.gz` contexts and
`step-target.json.gz` / `C-v1/step-C.json.gz` outputs. The loop head
is 8730CC4, cursor AC6F7C8, SP 7E7EC0, phase 0, upto 3. Remaining
branches include matching-value parsing, vector string comparison,
DT chosen overrides and other callback families.

### Startup records 59 through the UUID call

`pmap_bootstrap_startup_sequence_check.py` resumes the saved record 58
outputs on the selected CPU6 thread. The sequence driver passes the
current register bank and bus to each actual callback, SecureDT service
and caller continuation. The next PC comes from the preceding call.
Checkpoints are in `cpu-selection/startup-sequence`.

| Checkpoint | Guest instructions | Ordered accesses | Result |
| --- | ---: | ---: | --- |
| records-59-161 | 56,797 | 14,484 | 103 parser scans and cursor advances. Ten DT callbacks traverse the existing tree, including one relative `defaults` path. |
| records-162-191 | 1,623 | 754 | 29 per-CPU pointer adjustments plus `stack_init`. The cursor advances to AC70440. |
| record-192-uuid | 209 | 85 | The 23rd Mach-O load command supplies the UUID. The call to `snprintf` is pending. |

The four matching properties were copied from the composed tree
into kernel variables by the guest and the C implementation. The
following values describe this input tree.

| Key | Width | Value |
| --- | ---: | ---: |
| kern.max_task_pmem | 4 | 5,120 |
| kern.entitled_max_task_pmem | 4 | 6,144 |
| kern.vm_reclaim_max_threshold | 8 | 536,870,912 |
| kern.swap_min_capacity | 8 | 69,793,218,560 |

At 872CE20 TPIDR_EL1 supplies thread AC15D88. Its CPU pointer at
offset 0x1A0 identifies AB4C630, whose signed 16-bit logical ID is 6.
Each callback subtracts 6 × 16 KiB from its own format8 pointer.
The intervening `stack_init` scans the same `cpumask=64` command line
and publishes 0x4000, 0x3FFF and 0xFFFFFFFFFFFFC000 as the size,
address mask and kernel mask.

The first part of `panic_init` scans the inner kernel header at
700C000 and publishes 700D350 in the kernel UUID pointer slot.
The 16 zero-extended stack words match the UUID bytes in that command.
At 8497994 the format string address is 70A2108, the output buffer
address is AB9A308 and its capacity is 37. Resume with
`record-192-uuid/{step-target.json.gz,C-v1/step-C.json.gz}`.

The sibling `startup-format` continues both saved machines through
the format engine and returns to the dispatcher at 8730CC4.

| Checkpoint | Guest instructions | Ordered accesses | Next PC |
| --- | ---: | ---: | --- |
| snprintf | 18 | 5 | 8036178 |
| doprnt | 3,466 | 777 | 84979DC |
| terminated | 10 | 7 | 872CF1C |
| record-192-advance | 233 | 71 | 8730CC4 |

The format engine calls the character writer 36 times. One byte of
capacity remains for the zero written by the caller. The result at
AB9A308 is `54435F5F-1FB9-373A-9FEF-D4640A2C54FB`, matching the
archived iPad panic. The final command-line lookup for `debug` uses
the same boot arguments. The next cursor is AC70458, at record 193.

### Completing TUNABLES on CPU6

`pmap_bootstrap_startup_tail_check.py` consumes the two record-192
return frames. The 48 remaining records take 3,646 guest instructions
and 1,620 ordered memory accesses including the first TIMEOUTS dispatch.
The split is 24 per-CPU declarations, 16 SFI classes, four SMR domains,
and one each of zone fixup, SK boot check, BSD options and console setup.

Each SFI row receives the class continuation and both strings' pointers
from the original registration. Each SMR domain publishes its embedded
storage address minus 6 × 128. The live SK argument copy has a clear
bootstrapped byte. Zone limits are 95 and 5,000, darkboot is zero and
serial output is disabled. The first two trace records survive. Record
three contains `timeouts` at software tick 0x100030. The next frame is
`startup-tunable-tail/records-193-240`, PC 8033060, cursor AC708D8,
X0 AB30290, LR 8730CF4.

### The ten TIMEOUTS records

`pmap_bootstrap_startup_timeout_check.py` runs both saved inputs from
8033060. The public algorithms are in `osfmk/kern/machine.c:1305-1495`
and `osfmk/arm64/machine_routines.c:643-701`.

| Checkpoint under `startup-timeouts` | Guest instructions | Ordered accesses | Next PC |
| --- | ---: | ---: | --- |
| records-241-249 | 91,434 | 18,409 | 8736B94 |
| record-250 | 1,130 | 337 | 872FF20 |

The first nine callbacks build four names each on the live stack.
The 36 stack probes run before the corresponding buffer writes.
Both machine-timeout paths miss on this tree. SecureDT uses 54 property
calls to walk node names. The callbacks make 18 more for global scale.
All 27 argument scans miss on `cpumask=64`. The published defaults in
ticks are debug-ack 240,000, ticket-lock 3,000,000, lock 6,000,000,
mutex-spin 240, lock-panic 12,582,912 and zero for all four physical
access delay thresholds. Nonempty timeout nodes and non-null skip
predicates remain separate execution boundaries.

Record 250 scans four legacy arguments and uses the 24 MHz RTC to
publish 250,000 microseconds. It writes the ticket timeout as half of
the lock timeout and publishes 240 ticks in both spin thresholds.
In this KC the `max_wfe_us` parser returns directly to the epilogue.
The fourth trace record is `locks` at software tick 0x100048.
Resume `record-250/{step-target.json.gz,C-v1/step-C.json.gz}` at
872FF20 with SP 7E7EC0 and cursor AC709C8.

### LOCKS and the return from kernel_startup_bootstrap

Run `pmap_bootstrap_startup_groups_check.py` and then
`pmap_bootstrap_startup_locks_check.py` from the same CPU6 checkpoint.
The first entry consumes the live phase, thread and stack after record
250. The second starts with the first compact-table lock.

| Checkpoint under `startup-locks` | Guest instructions | Ordered accesses | Next PC |
| --- | ---: | ---: | --- |
| records-251-568 | 68,286 | 32,187 | 7FFD990 |
| records-569-806 | 12,982 | 7,520 | 873169C |
| records-807-810 | 11,159 | 6,443 | 8730D00 |
| arm-init-return | 31 | 22 | 814FAB4 |

The first callback creates the compatibility group with ID zero, then
clears its pointer in the array. The bit remains consumed. After 55
attribute declarations and 262 named groups, both count and first free
ID are 263. The allocator traverses four exhausted bitmap words and
leaves 0xFFFFFFFFFFFFFF80 in the fifth. This run uses the preallocated
first slab and the early single-CPU path.

Three compact-table mutexes, 152 other mutexes, 38 RW locks, 31 spin
locks, four simple locks and ten ticket locks follow. They perform
223 increments in 180 group counters. The final four callbacks publish
the workload mutex with group ID 52, link 512 and 64 hash buckets to
themselves and initialize the master SMR worker at AB48100. The target
and C sides both use the preceding group records for the IDs and counts.

The first record in subsystem 4 remains at AC73E48. The upper bound of
this invocation is 3. The final startup log call finds the phase already
logged, leaves the four trace records intact and commits phase 3.
Both actors restore SP 7E7F00 and X19–X29 from their respective pre-sort
callers. The C side also restores its opaque register origins. Continue
from `arm-init-return/{step-target.json.gz,C-v1/step-C.json.gz}` at
814FAB4, the call to `timer_call_init` in `arm_init_sptm.c:725`.

### CPU6 timers, identity and cache geometry

`pmap_bootstrap_arm_init_check.py` resumes both actors from their own
LOCKS return. Outputs live under `cpu-selection/arm-init/`. The target
executes the 21G93 kernel words. The public 10063.141.1 tree provides
the algorithms in `kern/timer_call.c`, `arm64/cpu.c`, `arm/cpuid.c`
and `arm/machine_cpuid.c`. The CPU6 tree, single-CPU execution and
software register inputs are carried in the saved input files.

| Stage | Original words | Ordered accesses | State at the next PC |
| --- | ---: | ---: | --- |
| timer-call | 405 | 148 | 814FAB8, global timer queue and callback published |
| cpu-before-midr | 27 | 14 | 8153034, CPU6 local queue initialized, MIDR missing |
| donan-p | 87 | 20 | 81544FC, type 2 claimed, CLIDR missing |
| cache-l2-16way | 87 | 22 | 8153064, 64 colors, DFR0 missing |
| cache-l2-8way | 87 | 22 | 8153064, 128 colors, DFR0 missing |
| cpu-running | 41 | 17 | 81679AC, CPU6 running, X0 points to BootCpuData |
| pmc-restore | 7 | 4 | 81679C8, CPU snapshots written to PMC0 and PMC1, PMCR1 missing |
| cpu-return | 54 | 8 | 814FABC, mt_cpu_up returned to arm_init |
| processor | 206 | 157 | 8043138, master processor and first pset linked |
| running-timers | 119 | 107 | 8038A50, three running timers initialized, DAIF missing |
| processor-return | 119 | 66 | 814FAC0, CPU6 published and caller restored |
| vm-call | 3379 | 618 | 814FEDC, arm_vm_init receives the memory cap and BootArgs pointer |
| vm-entry | 111 | 52 | 8150028, memory bounds and root translation published |

The actual `longterm` lookup misses. The disabled threshold still leads
to queue and callback initialization. At 24 MHz the 10 µs adjustment is
240 ticks and the 400/40 µs scan limits convert to 9600/960 ticks.
The independent conversion check uses the kernel's nanosecond tables.

The first hardware boundary is the MIDR read. In the `donan-p` child,
[m1n1](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/midr.h#L46-L47)
and [Linux](https://github.com/torvalds/linux/blob/e1a93c1918306748a44cba93fdb3acc0cbfc2c68/arch/arm64/include/asm/cputype.h#L166)
identify the performance core as part 0x053. Linux's
[model encoding](https://github.com/torvalds/linux/blob/e1a93c1918306748a44cba93fdb3acc0cbfc2c68/arch/arm64/include/asm/cputype.h#L43-L52)
gives 0x610F0530 under mask 0xFF0FFFF0. The projection uses zero for
the unknown variant and revision. XNU replaces the architecture
nibble with 0xD. The [T8132 device tree](https://github.com/torvalds/linux/blob/e1a93c1918306748a44cba93fdb3acc0cbfc2c68/arch/arm64/boot/dts/apple/t8132.dtsi#L126-L182)
supplies P0 affinity 0x10100. The AND at 8154494 leaves 0x100, matching
the seventh probe of the iPad table. The type bitmap changes from 0 to 4
before the first CLIDR read. Cache slot ABEB98C is still invalid here.

The two sibling cache projections share the DTS capacities of 128 KiB
L1D, 192 KiB L1I and 16 MiB L2. The CPU6 row independently supplies
the L2 size. Both choose split L1, unified L2, 128-byte lines, 8/12
L1D/L1I ways and zero policy bits. Each CSSELR write takes effect at
its ISB. Selectors 0, 2, 1 read L1D, L2, L1I respectively. Cache
capacity alone leaves the page color count undetermined, since XNU uses
`L2 bytes / L2 ways / 16384`. RETAB authenticates the destination and
retains the signed X30. The continuation uses the 16-way branch and an
asymmetric DFR0 test vector to check the order of both SIMD lanes. XNU
publishes subtype 2 and transfers the inherited sleep token 0x50535553
to the previous-token field. Physical MIDR stepping, cache register
contents and debug resource counts remain unobserved.

The monotonic counter path restores the two 64-bit snapshots at
BootCpuData + 0x240 and + 0x248. The `cpu-return` branch sets both
software PMCR inputs to zero. The original KPC query reads its
compiler-initialized data and returns zero. The authenticated return
restores SP 7E7F00. This path models register contents, with no elapsed
hardware counter increments.

The first processor set takes its cluster identifier (1) and type (2)
from the published boot cluster. The existing node lock and thread's
preemption depth are used in the serialized single-CPU transaction.
Five global queue heads link to themselves. The master processor
AB4C028 has CPU identifier 6 and points to pset0 at AB52400.
`sched_update_pset_load_average` observes zero available CPUs before
membership publication and takes its early return. The three running
timers receive callbacks 80377AC, 804BC08 and 8126DD0, each with the
master processor argument and the unset deadline.

### From processor_init to the memory layout entry

The earlier CPU6 caller carried opaque X20 and X21. The independent
`caller-x20` and `caller-x21` inputs execute their last address definitions
at 814F86C and 814F75C–814F760 (three instructions). Their results resolve
the two tagged slots of the active processor_init frame at SP+0x20 and
SP+0x18. The live registers still contain the processor and pset pointers
until the original epilogue restores 7AD5000 and AB28000. The DAIF input
is the previous software AP projection 0x3C0, read separately from each
`thread/ap/mapped` endpoint. The pset low/high IDs are both 6, count is 1,
and its four membership masks are 0x40. The head, tail and array slot 6
all contain AB4C028. The thread's preemption count returns to zero.

The command line contains `cpumask=64`. The original scalar parser and
SecureDT services find neither a `maxmem` override nor a `hw.memsize`
property under `/defaults`. The caller passes X0=0 (uncapped) and
X1=79D89E8, the same BootArgs pointer held by PE_state. The 24 MHz RTC
produces a six-second acknowledgement timeout of 144000000 ticks.

The typed adaptation of `arm_vm_handoff.c:memory_prefix` uses the current
stack, signed return, saved origins and the existing `call_translate`.
The software BootArgs supply 0x20001234 bytes, 0x20000000 after rounding
the end down to a 16 KiB boundary, and 0x28000000 in the separate actual-size
field. The second of two software rows translates root PA 0x3000048000
to VA 0xFFFFFE0040048000. These values describe the software memory map.
The saved layout entry at SP 7E7E40 has 426252 known RAM bytes and 88
bytes with symbolic origins.

The 12 stages on the 16-way path total 4642 original instructions and
1233 ordered accesses. The sibling 8-way run and two isolated address
definitions bring the full comparison to 4732 instructions and 1255
accesses. Resume the layout step from `arm-init/vm-entry/step-target.json.gz`
and `arm-init/vm-entry/C-v1/step-C.json.gz`. The earlier independent
Mach-O layout implementation is in `arm_vm_layout.c`.

## First registration and the guarded entry

`sptm_register_cpu_entry.c` implements the actual first registration call
at 815B890, the five-word stub at 8727460, and the guarded-entry pre-hook.
The stub selects request 14. Its X0 is the parsed physical CPU identifier.
The hook at 7FC5358 saves two nested PAC frames and X20/X21, reads
TPIDR_EL1, increments thread.preemption_count at +1A8 when it has a thread,
and requires GXF_STATUS_EL1 to be zero before returning. The wrapper then
restores its input SP and reaches GENTER #0 at A8C8CDC. This vendor word
is 00201420 and requires an explicit decoder entry.

The checker resumes each saved running-case original parser frame.
The independent C entry uses its own topology output for X0 and the
statically known parser stack depth of 0x120 bytes. Other incoming
registers are typed opaque values. New stack spills carry these origins.
Comparison resolves origins against the original input only after C has
finished. Ordered accesses, all public RAM, the newly written stack,
known registers, preserved opaque registers and PAuth events agree.
The pending parser is retained; the C entry is an explicit callee ABI.

Six new cases execute 117 original instructions. The default three
stop after 14 words at 7FC5368 because TPIDR is unknown. The other three
declare a software CPU with TPIDR_EL1=0 and GXF_STATUS_EL1=0. Each runs
25 words to the real GENTER boundary with request 14, physical identifier
0, 256 or 259 and restored SP. The public start_sptm.s has an earlier
TPIDR-clear instruction at A8C4020; this analysis lifecycle has not
executed that entry. The software declarations are stored in each input.
SPTM response, post-hook and topology return remain pending.

Run `sptm_register_cpu_entry_check.py` in the same WSL environment.
Each case is under `cpu-selection/<case>/registration/<mode>`, with
separate original and C inputs, checkpoints and comparison reports.

The same C entry also accepts the live A8C8CC4 wrapper with the
already produced selector. `sptm_cpu_id_entry_check.py` resumes each
actor's saved active pmap state for request 19. Its inherited TPIDR
addresses the existing bootstrap-thread producer's record at
FFFFFE000AC15D88. The actual pre-hook reads the four-byte nesting count
at thread+1A8, adds one and writes it back. The original and C both
change zero to one before the next system-register boundary.

These six additional cases execute 105 new words. The three GXF-unknown
cases stop after 13 words at 7FC537C, retaining the increment and nested
frames. The three explicit inactive-GXF cases run 22 words to GENTER,
restore the pmap caller's SP and retain request 19 with physical IDs
0/256/259. C retains its own full pmap CPU state, known SIMD values and
24 inherited opaque stack bytes. All public RAM, previously produced
caller bytes, ordered accesses, known CPU/SIMD and opaque origins match.
The increment stays pending until a real SPTM response allows the
post-hook to execute. Results are in
`<case>/active-pmap/guarded-entry/<mode>`.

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
