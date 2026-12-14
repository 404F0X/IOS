# Descriptor-produced SPTM-ro reclassification

The fixed T8132 SPTM image supplies729F8 and884C8. The new
`sptm_boot_region_transition.c` implements93 bound words and uses
caller-owned full-state services for the actual6DC94 string comparison
and87B68 retype tail call. It checks phase bit8 and bit17, scans its own
40-byte descriptor inventory, matches names and reads the selected PA/page
count. PACIBSP, AUTIBSP and RETAB use the retained actor's CPU and keys.

The current scope is an explicit729F8 function ABI on each actor's retained
UAT state: only PC is selected. It preserves the active I/O frame and
does not represent a real return from I/O to main. No phase, region,
metadata or register values are supplied.

| Continuation | Original instructions | Ordered accesses | Actions | Actual boundary |
| --- | ---: | ---: | ---: | --- |
|729F8 ->884C8/strcmp |779 |193 |47 |87B68 pending |
|87B68 ->877A8/87100 |469 |129 |5 |8783C BL86C4C |
|86C4C dispatcher |75 |24 |5 |RETAB to87840 |

The descriptor produces PA3004EC0000,23 pages, expected kind2 and new kind3.
The second stage changes the first matching page's metadata and PTE and
executes the original DSB. The third stage reads the real root metadata,
selects VAALE1IS/D50883E9 and issues it on the retained software CPU before
the true return. These stages cover1323 original instructions with full
RAM, known CPU, ordered VA/PA accesses and architecture events matched.
Only the first of23 pages has reached this boundary; the remaining loop
and outer returns follow next. Native multi-PE/DMA completion is unknown.

Evidence is in `Q/sptm-boot-region-transition-live`, its `retype` and
`retype/tlb` children. The checkers preserve both actors' complete input
and output. Read-only guarded source projections are carried per actor;
the helpers execute no guarded register writer.

`sptm_main_io_return.c` separately implements the49 bound words74FC4
through75084, with required-DT and PA-to-VA service interfaces. It is
prepared and compiled, with zero guest execution. Its real caller must first
finish UAT/GPU and execute the I/O epilogue8AC2C/8AC3C/8AC44. That epilogue
restores outer X20/X28; the current I/O X28=10000000 was produced at89F14
from mem_size. Replacing those registers would skip the original producer.
