# Actual post-counter caller and CTXR finalization

Input: `P/runs/sptm-ctrr-control-tail-20261210T194645.604923Z/continued.json`.
The same restored Frame, PA backing, ordered Bus, world/SP/PAC banks and
finite inventory execute74fac BL768b4. No completed producer is rerun.

The58 target words in `post_counter_words.py` contain complete768b4..76980
and74fac..74fc0. With the inherited LAB58810 byte zero, the function writes
four CTXR_EL1 controls in three rounds:4000000000000000, then4000-prefixed
configured values, thenc000-prefixed configured values. Fixed m1n1
`1c6e5d8914628250709350418546f6bdc426f8cd` names these encodings at
`src/cpu_regs.h:799..802`, enumerates their VREGs in `src/hv/hv_sprr.h`, and
routes them to the independent shadow fallback at `src/hv/hv_sprr.c:1791`.
The ACC_EL2 controls remain separate slots. The four finite software slots
admit only12 original MSR PCs in order; native permission effects require
an explicit architecture contract and are absent by default.

The complete function includes two real VMALLE1 operations, two DSB NSHnXS
and five ISBs. The existing complete cold inventory gives local issuer-PE,
all-ASID, all-XS invalidations with all old accesses already complete. The
actual DSB/ISB PCs close each window; no PC is remapped. Epoch81 becomes86.
Actual RET reaches74fb0, then74fb4 writes1 to CPU+1 and74fb8 loads X0/X1
from the existing BootArgs pair.

The next actual instruction74fbc is `LDR X2,[X20,#9a0]`. X20 is the prior
explicit component caller's11110014 sentinel, so the precise8-byte read at
111109b4 stops. The target's real producer for this enclosing73638 caller
register is736f8 `ADRP X20,B+58000`. That earlier caller segment has not
been joined to this staged suffix. X20 is retained, and X2 retains its old
value. This is a caller-ABI resource gap, rather than a device MMIO result.

Accepted new output:
`P/runs/sptm-post-counter-20261210T195309.686629Z/continued.json` and
`checks.json`: PASS. A single new run covers56 visited original words
(55 completed and the faulting LDR). The independent original-word oracle
maps shared physical pages through its own page-table walk and reproduces
the exact READ_UNMAPPED PC/address/width, complete Frame, physical bytes
and stack. Compiled independent C reproduces all12 CTXR shadow writes.
Only one physical byte changes (the actual CPU+1 store); stack bytes do
not change. Two new finite requests are complete. All active checkpoint
references are relative, physical changes are sparse, and zero-target
restore passes. No physical dump or long trace is duplicated.

`post_counter_check.restore(args)` resumes this saved boundary on the same
component banks/storage. The enclosing original boot remains890b0 before
loader/TTBR installation; this LAB suffix does not publish TTBR or infer
hardware access permissions from software control storage.
