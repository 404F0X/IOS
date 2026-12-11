# Same-Bus runtime traps

`enter_svc(arch, frame, word, PROFILE)` and `eret(arch, frame, word)` operate on
the caller's existing MMU architecture and Native Frame. Call at the real
instruction stop, retain that strict snapshot, then clear error/detail only
after success. Each function returns the identical event appended to
`arch.events`. No guest instructions execute in this adapter.

The implementation reuses `EL1State.pstate/capture_active_sp/enter_svc` and
`WorkerState.eret`. The SVC receipt alone accepts unknown FAR as `None`, using
the same source transformation as `bootstrap_svc.py`; it supplies no FAR value.
All validation and semantics run on a Frame copy and local bank write set.
Failure becomes `KeyError` before caller state is changed. Success retains
Frame diagnostics/GPR/SIMD, all unrelated registers, MMU profiles/domain,
previous events, and existing dictionary/list identities.

Bank lookup follows runtime MRS: `arch.values` first, then `arch.inputs`.
Missing/None/non-integer required banks fail. CurrentEL is encoded `4` and is
bridged to EL1 value `1`; SPSel and DAIF remain their architectural encodings.
The bounded exception routing profile is separate from the MMU/TLBI profile.
SVC receives it explicitly and records `inputs['exception_profile']=PROFILE`
on success. A first ERET without a prior SVC requires that explicit profile
input to be declared by the caller; it has no implicit routing profile.

SVC requires currentel, spsel=0, daif, vbar_el1 and sp_el1. The live Frame
produces SP_EL0, ELR=PC+4, SPSR and ESR; then SP/PC select SP_EL1/VBAR and
SPSel/DAIF become 1/0x3c0. ERET requires currentel, spsel=1, daif,
spsr_el1, elr_el1 and sp_el0; live Frame SP produces saved SP_EL1.
The existing ERET rule accepts only aligned AArch64 EL1t return state.
An opaque current stack is rejected. No FP, thread, context, page table or
registry state is invented or imported; vector/context-save instructions
must obtain those banks and pointers from this same Bus when reached.

Host-only guard result: `PASS_MISSING_VBAR_ATOMIC_GUARD`, zero guest words.
It used a copy of `ane-mmu-runtime-tlbi/checkpoint.json.gz` architecture state
with VBAR removed and its 800-byte Native Frame ABI. Strict reason was
`current architecture bank missing: vbar_el1`; the complete Frame, bank/input
dictionaries, events, domain and all container identities stayed unchanged.
Real SVC/ERET target-word execution belongs
to the root's same-reset continuation; the former 758/664 cases are not run.
