# ACC protection control source and actual75300 continuation

`S3_0_C11_C8_2` is `ACC_CTRR_C_CTL_EL2` in pinned
[m1n1 cpu_regs.h:843](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/cpu_regs.h#L843).
The target executable-text scan finds one SPTM reader at75634 and no direct
SPTM/TXM MSR writer for this encoding. The j717ap DT has no property named
CTRR/CTXR; BuildManifest identifies boot components, not a control-register
observation. The native M4 bank remains an external hardware/firmware input.

There is an executable software producer in the fixed source:
[hv_sprr_init:2047](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.c#L2047)
calls `sprr_init_cpu` for the emulated CPUs.
[sprr_init_cpu:177](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.c#L177)
initializes the ACC CTRR controls to8000000000000001 and the four ACC CTXR
controls to the explicitly listed constants. These are emulator initializers.
The source's named enabled/locked expectation is not an M4 bit specification.

[VREG_MASKED_ALIAS:1713](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.c#L1713)
maps the twelve ACC address reads to the prior per-core CTRR/CTXR writes,
masking the lower12 bits. Its source comment explicitly calls this a hack
because real hardware aliasing is unclear. The component exposes that exact
software contract as an explicit LAB protection-slot projection. It retains
the existing MMU/SP/PAC banks rather than rerunning the full CPU initializer.

`ctrr_control.py` binds the18 real read PCs/words, ordered accesses, selected
CPU/world and same-instance actual76524 range register outputs. Absent context
stops at75634 before supplying a value. The source-backed LAB context executes
the75 new original instructions through all six cluster protection checks.
Original-word execution uses an independent compiled C initializer/alias bank;
full Frame, physical bytes and independent stack agree. Readable C also
validates the six control/range triples against the target-produced bounds.

Result: `P/runs/sptm-ctrr-control-20261210T193809.690424Z/checks.json`, PASS.
The next stop is75760, `MSR S3_6_C15_C8_5,X8`, operand3030000ffff00.
The pinned register table identifies the following75764 encoding as
PMCR1_GL1; this first encoding has no matching entry in that table. Its write
effects require a separate architecture contract. The enclosing75300 return
has not executed. Physical bytes, stack bytes, finite requests and TTBR state
are unchanged. The native M4 path still requires the actual75634 hardware bank.

The checkpoint refers to the new loader/base and stack/DT with relative paths.
`ctrr_control_check.restore(args)` restores it without target execution.
