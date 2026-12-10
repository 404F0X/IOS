CTRR/CTXR range producer and its actual loader input boundary
===========================================================

The first writer of B+58818 is **765a4 STR X0,[X10,#818]** inside the complete
76524 function. X10 is produced by765a0 ADRP B+58000. The caller is the actual
74ef8 BL76524, within enclosing73638. These globals are caller-supplied range
arguments, not values obtained from reading protection registers.

Actual caller input chain
-------------------------

74db0..74ef4 gathers required16-byte `(base,length)` properties using72858.
That wrapper calls the original726a0 property reader against the node at
global586f8 and the published DT wrapper selected by589a0. Each end argument
is inclusive: `property.base + property.length - 1`, with target64-bit wrap.

| Range | Begin source | Inclusive end source | Destination globals |
| --- | --- | --- | --- |
| CTRR-C | CL4-rx base | SPTM-rx end | 58818 / 58820 |
| CTRR-D | TXM-ro base | BootKC-rs end | 58828 / 58830 |
| CTXR-A | SPTM-rx base | SPTM-rx end | 58838 / 58840 |
| CTXR-B | CL4-rx base | CL4-rx end | 58848 / 58850 |
| CTXR-C | TXM-rx base | TXM-bx end | 58858 / 58860 |
| CTXR-D | BootKC-rx base | BootKC-bx end | 58868 / 58870 |

X0..X7 carry the first eight values. Entry SP+0,+8,+10,+18 carry the final
four. Producer76598/7659c loads those real stack arguments after its prologue.
765a4..76600 publishes the twelve globals before its ordinary nonzero/-1/order
validation. It first checks58810's skip flag and containment against
59238/59248, then59230/59240 unless a51b0 requests the latter omission.

766c0..76718 writes the core CTRR/CTXR registers; the original tail performs
ISB/VMALLE1/DSB NSHnXS/ISB and authenticated return74efc. The complete producer
and all diagnostic paths are admitted in `ctrr_range_words.py`, together with
the complete caller's input-gathering block (311 new original words).

`ctrr_range.c` independently expresses required-property lookup, caller
range arithmetic, prechecks, publication order and range validation. Writes
stop immediately on callback failure, retaining prior successful writes.
The finite register interface follows the already pinned m1n1 low12-bit mask
model; default missing hardware/component context stops before a register
write. Unprovided maintenance scope remains an original-PC boundary. Those
unexecuted producer paths have not been reported as a successful producer run.

One new original/C check
------------------------

Output is only
`C:/Users/Color_Fox/apple-research-generated/20261210/sptm-ctrr-range`.
`checks.json`: PASS,1107 new target instructions. The original-word oracle
matches the full Frame, physical storage and independent LAB stack. Independent
readable C parses the published memory-map node and reports the identical
required-property failure, name pointer, status and diagnostic origin.

The stage reuses the accepted counter checkpoint's physical bytes, CPU/PAC,
worlds and original75300 consumer Frame. Entry74db0 uses an explicitly declared
unused middle portion of the existing independent LAB stack atB+3d8000; nested
BL/prologues produce their own LR/FP/PAC. The original active consumer stack
at the high end is retained. The initial unused slice is the saved A5 fill,
not newly manufactured memory or a physical mapping result.

The published wrapper points to the old experimental runtime DT interval
B+410000, outside all PA-backed regions. A separately declared, read-only
loader interval supplies the existing299284-byte j717 template with its86
property-length bit31 fields cleared. No properties or numeric values are
added. The executor resolves this explicit interval; Unicorn maps it
independently alongside pages obtained by its own physical page-table walk.
The C parser directly indexes its own source template/first physical region,
without using the executor translator. There is no identity fallback.

The actual first lookup is **74dc0 BL72858("CL4-rx",required=1)**. The input
template lacks that runtime property. Original726a0 returns -1;728ec selects
the required-property diagnostic, and the genuine94a44 wrapper reaches947d4.
The C parser independently returns the same -1 and CL4-rx property pointer.

Therefore76524 is not entered; no range field is written and the saved75300
consumer cannot advance. Its zero58818 is a consequence of this staged path's
missing earlier producer/input, not an observed hardware protection behavior.
The next external input is the loader's real published memory-map CL4-rx
property and the other named properties above. Original boot still stops at
890b0's loader gap; its TTBR publication remains unexecuted.

Small checkpoint format
-----------------------

There is one `continued.json` plus a64KiB `continued.stack.bin`. The unchanged
physical4MiB image is referenced by absolute path to the prior immutable
counter checkpoint, with zero copied physical bytes. Loader bytes are
reconstructed from the referenced existing template/projection descriptor.
`ctrr_consumer_frame` retains the original75300 continuation for a future
successful producer handoff. Only summaries are written, with no large trace
or duplicate RAM image. No previously passed target check was rerun.
