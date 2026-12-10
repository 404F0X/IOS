# Enumerated control writes and the real75300 return

Pinned m1n1 `1c6e5d8914628250709350418546f6bdc426f8cd` explicitly
includes `(3,6,15,8,5)` in `proxyclient/m1n1/hv/sprr.py:290` and
`HV_VREG_S3_6_C15_C8_5` in `src/hv/hv_sprr.h:314`. The Python
rewriter maps this exact encoding to its enumerated HVC slot at331..334.
`PMCR1_GL1` is a different slot atPython241/header265. Neither has a
special handler in `hv_sprr_emulate_sysreg`; the bounded default case at
`hv_sprr.c:1791..1798` stores the complete operand in that slot. This
provides exact software storage semantics while the native M4 effects of
the unnamed encoding remain unknown.

The source also defines the next complete GXF finalizer: GXF_ENTER_EL1
is `cpu->gxf_enter` at1640, and VBAR_GL1 is the selected guarded world's
exception vector at1647 (SPTM selected at1610..1622). GXF_CONFIG_EL1
writes the active MMU's gxf_config field through MMU_REG at1489;
the source locked write path at1530 and following switch has no extra
GXF_CONFIG side effect. Our same-domain synchronous serial section
projects the completed storage write, without emulating m1n1's host lock,
changing worlds, or granting native hardware permission. ISB synchronizes
the existing immutable-code fetch epoch once all same-domain operations
have completed, under the inherited complete inventory.

`ctrr_control_tail.py` admits only five exact MSR PCs/words in original
order, plus the original6b8c8 ISB. It uses named finite slots, separate
SPTM/XNU exception banks, and the existing active control bank. Absent
explicit LAB context stops at75760 before writing any slot. The target's
actual X8 operand3030000ffff00 is written to both enumerated shadow
slots; the two slots remain independent. The C implementation separately
expresses the two shadow stores, saved-register loads, required PAC
authentication, vector stores, ISB, GXF_CONFIG write and return.

New accepted continuation:
`P/runs/sptm-ctrr-control-tail-20261210T194645.604923Z/continued.json`.
Its20 original instructions start75760, execute the original LDP/ADD SP/
AUTIBSP epilogue using the preserved75300 PAC producer and saved LR,
branch to6b8b0, finish through6b8e0 RET, and return to the actual74fac.
The produced GXF_ENTER isB+603f8, SPTM VBAR isB+64000, and GXF_CONFIG
is2d. SP returns toB+3dff30; the existing active SP/world bank is updated
by the actual ADD SP. XNU's exception bank and both MMU/PAC configurations
are retained. Native M4 input still defaults to the strict75760 stop.

`checks.json`: original-word Unicorn and independent readable C match the
full Frame and semantic bank; physical and stack bytes are unchanged;
no new finite requests; ISB epoch80->81. The output restores with zero
target instructions, including the produced GXF slots and consumed PAC
signer. The restore wrapper explicitly reloads the new GXF bank because
the older loader-only restore selects the earlier base bank.

Development's first new-tail run passed original/C comparisons, then its
expected-world assertion omitted ADD SP's bank update. The corrected new
run passed and was saved; a following zero-instruction restore exposed
and fixed the older restore's base-bank selection. No75634 prefix, ACC
reads, loader producer or old business checks were rerun. Only one final
checkpoint is used; no physical payload or long trace was copied.

Real boot remains890b0 before loader/TTBR installation. This is the
explicit PA-backed LAB function-suffix ABI. Execution stops at the real
function return74fac before executing its enclosing caller.
