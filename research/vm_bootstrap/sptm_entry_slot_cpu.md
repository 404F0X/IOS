# CPU0 discovery from the J717AP firmware tree

Both runs start with the existing physical-entry translation roots, active
stack and software CPU. The earlier entry configuration supplies MPIDR_EL1
`80000000`. The MRS at `896AC` executes on each recipient's own CPU.
`72DFC` receives the low 16 bits and compares this identifier to the
device-tree `reg` property. This is a software boot-CPU selection.

## The missing directory and the new input

The original analysis tree reaches the `/cpus` lookup failure at `73174`.
The branch with CPU nodes begins at `896A8`, before the second DT call.
The project parser records the J717AP template subtree at byte offsets
[22024, 32556). All 10,532 bytes are identical to the local
`DeviceTree.j717ap.im4p.payload` in both published copies. This particular
subtree has zero property-length bit-31 edits.

Each side uses its own saved BootArgs producer with the extended analysis tree
and its own serializer (the original m1n1 implementation or the C model).
The input delta increments the root child count and appends the CPU subtree.
It preserves prior entropy writes and every existing node offset. The tree
grows from 1,888 to 12,420 bytes in the existing 311,296-byte reservation.
The new tree is introduced at the stated checkpoint. Earlier loader stages
ran with the smaller tree. A full runtime ADT remains an external input.

The second initializer finds the same chosen node and advances phase
`17B → 17F`. The new CPU search finds `/cpus/cpu0` with `reg=0` and
checks three 16-byte properties. Their 16 KiB page counts are 3
(`cpu-impl-reg`), 17 (`acc-impl-reg`) and 4 (`cpm-impl-reg`).
The template contains six identifiers in the first cluster and four in
the second. Only CPU0 is selected in this execution.

## Compared stages

| Input or stage | Instructions | Data accesses | Endpoint |
| --- | ---: | ---: | --- |
| Original analysis tree | 1,191 | 345 | 73174, missing directory |
| J717AP branch, second DT initialization | 954 | 328 | 896AC |
| CPU0 lookup and range publication | 4,542 | 1,006 | 730A4 |
| First resource reservation and allocation | 1,645 | 2,152 | 877A8 |
| Page writer and maintenance dispatch | 340 | 100 | 86EE0 |
| Same-stack CPU resource continuation | 14,047 | 4,352 | 896B8 |

At `730A4` the first resource call enters the existing reservation logic.
The published-region search resolves the current root and first child.
The next table is absent. Allocation consumes one page. Exactly 2,048
ordered 8-byte stores clear that 16 KiB page. The allocator calls the
existing writer with its own X0/X1, SP and LR, preserving the nested frames.
The DSB runs in the project single-PE synchronous Normal RAM model.
The dispatcher reaches the maintenance request at `86EE0` with zero
requests issued. That checkpoint retains all three pending resource mappings.

`sptm_entry_slot_cpu_permissions_serial_check.py` resumes it in the
existing single-PE synchronous Normal RAM model. The target executes the
actual TLBI and writer return, allocator return, parent-PTE publication,
reference updates, table reclassification and its maintenance operation.
The original reservation returns to its real caller. Both actors then
complete all three resource mappings on their own retained CPU and stack.

The continuation publishes 24 leaf PTEs for 3/17/4 pages. Its three
returned resource VAs are FFFFFE004A000000, FFFFFE004A00C000 and
FFFFFE004A050000. The release store at 730D8 writes byte 1 to CPU0's
record and the actual RETAB returns to 896B8. All 14,047 new words,
4,352 ordered VA/PA accesses, 234 architecture events and 1,065,640
mutable bytes match. Original targets are retained. The final C-v2
rerun follows a C lifetime fix that places setjmp inside separate
execute helpers; it reuses those targets.

The final pair is under
`permissions/serial-cpu/cpu-resource-return/{target.json.gz,C-v2/C.json.gz}`.
`checks-C-v2.json` aggregates the eight saved stages and
`publications-C-v2.json` records the actual PTE and release writes.
Run the new script with `--reference-name C-v2` for a fresh reproduction.
The resource-return pair is the starting state of the boot CPU initializer below.

## Runtime registration and CPU-ID lookup

The class-0 request table at linked offset 5B830 contains these two
authenticated chain records. The image base for their low-32-bit offsets
is the linked image base plus 4000.

| Request | Slot | Raw chain record | Handler |
| --- | --- | --- | --- |
| 14 | 5B8A0 | 801000000006EDFC | 72DFC |
| 19 | 5B8C8 | 801000000006F4E4 | 734E4 |

Request 14 uses the same 72DFC implementation as the startup call.
Its 72F9C write increments the 16-bit registration count. 72FA0 stores
the old count in record+DC8, and 72FA4 stores the physical ID in
record+DC0. Record stride is E40. The completed resource routine
publishes the record with the release byte at 730D8. Duplicate physical
IDs take an earlier return. X0 follows the executed path and carries
the third mapping VA on the new-record path.

`sptm_cpu_id_lookup.c` implements request 19's fixed ten-slot lookup.
It compares each record's 64-bit physical ID and returns the matching
record's 16-bit registration index. An absent identifier leads to the
diagnostic boundary. This function reads neither the registration count
nor the record's release byte.

`sptm_cpu_id_lookup_check.py` consumes the final original/C resource
producer pair. It binds the physical scalar from the pending AP
request 19 to a separate SPTM handler-function ABI, retaining the paused
boot frames as metadata. Actual CPU0 lookup runs 18 new words, reads
the produced physical ID and index, and returns logical zero. All six
ordered memory accesses, both PAuth events, known CPU state and
1,065,640 mutable bytes match. The original main invocation and the AP
GENTER invocation remain suspended. This result is saved in
`permissions/serial-cpu/cpu-id-handler/{target.json.gz,C-v1/C.json.gz}`.

The request table records still require same-domain runtime fixup and
authentication before indirect dispatch. The new handler experiment
uses an explicit function entry and return PC. GENTER/return world
transitions remain the next integration boundary.

The comparison includes all ordered memory bytes and VA/PA paths,
architecture events, known GPRs, SP, NZCV and complete mutable RAM.
The last comparison covers 1,065,640 mutable bytes. The firmware instruction
trace and independent C state use separate checkpoints throughout.

## CPU0 initialization and the ten stack records

At 896B8 the boot caller passes index zero to 89D5C. The selected record
is FFFFFE0018720030. Its state bytes at +410 and +438 are cleared. The
first published region maps the CPU arena at PA 30090C0000 to VA
FFFFFE003E044000, which is stored at +E38. Both halves of the constant
loaded into Q0 pass through the real stack. The initializer reads the
same software MPIDR as CPU discovery. LDSETH changes the cluster bitmap
from 0 to 1 and the first-in-cluster byte becomes 1.

The next caller publishes X24 to TPIDR_EL2. The software EL1 CPU uses
an explicit register-storage projection for this single instruction. Its
bytes are checked through the active root and its value is retained in
each actor's architecture checkpoint. The instruction counts below
exclude the projected write. Data accesses use the existing single-PE
synchronous Normal RAM model.

| Stage | Original instructions | Ordered accesses | Architecture events | Endpoint |
| --- | ---: | ---: | ---: | --- |
| CPU0 initialization | 72 | 32 | 3 | 896C0 |
| First pool-2 page | 1,834 | 2,234 | 22 | 89714 |
| Remaining pages and layout return | 115,712 | 142,272 | 1,185 | 74F90 |

The allocator consumes six 16 KiB pages per CPU slot. The sequence of
page kinds is 1, 2, 1, 2, 1, 0x22. The CPU records receive two stack tops
at +420 and +428, a context page at +430 and a pointer to +438 in the
global table. For CPU0 the monitor stack top is FFFFFE003E0A0000.
These are ten preallocated records. CPU0 is the registered processor.
Five shared pages follow the loop. The pool-2 counter advances from
35 to 100, LDSETL changes the phase from 17F to 37F and the layout
function authenticates its original saved LR and returns to main at
74F90. The final comparison covers 2,130,714 mutable bytes, every
ordered access and translation path, known registers, Q0, preserved
vector lanes, stack, NZCV and architecture events.

Run `sptm_entry_slot_cpu_init_check.py` then
`sptm_entry_slot_cpu_stacks_check.py`. The checkpoints live under
`permissions/serial-cpu/cpu-init`. Its `stacks/all-stacks` directory
contains the main return pair in `target.json.gz` and `C-v1/C.json.gz`.

## Reuse

Run `sptm_entry_slot_cpu_check.py` then `sptm_entry_slot_cpu_map_check.py`
in the project WSL environment. Results are under `Q/sptm-entry-slot-cpu`.
The CPU cases use `C-v2`. The first reservation uses `C-v1` with identical
CPU input across both serializer runs. The maintenance checkpoint is under
`j717ap-cpus/reservation/permissions/{target.json.gz,C-v2/C.json.gz}`.
The original and C frames can resume independently there.
