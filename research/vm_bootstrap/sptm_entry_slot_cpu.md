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

At `730A4` the first resource call enters the existing reservation logic.
The published-region search resolves the current root and first child.
The next table is absent. Allocation consumes one page. Exactly 2,048
ordered 8-byte stores clear that 16 KiB page. The allocator calls the
existing writer with its own X0/X1, SP and LR, preserving the nested frames.
The DSB runs in the project single-PE synchronous Normal RAM model.
The dispatcher reaches the maintenance request at `86EE0` with zero
requests issued. All three resource mappings and the enclosing CPU routine
are pending. The release-store and return code in the outer C routine
have static coverage only.

The comparison includes all ordered memory bytes and VA/PA paths,
architecture events, known GPRs, SP, NZCV and complete mutable RAM.
The last comparison covers 1,065,640 mutable bytes. The firmware instruction
trace and independent C state use separate checkpoints throughout.

## Reuse

Run `sptm_entry_slot_cpu_check.py` then `sptm_entry_slot_cpu_map_check.py`
in the project WSL environment. Results are under `Q/sptm-entry-slot-cpu`.
The CPU cases use `C-v2`. The first reservation uses `C-v1` with identical
CPU input across both serializer runs. The maintenance checkpoint is under
`j717ap-cpus/reservation/permissions/{target.json.gz,C-v2/C.json.gz}`.
The original and C frames can resume independently there.
