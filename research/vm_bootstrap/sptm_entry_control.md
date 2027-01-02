# SPTM cold entry control prefix

`vm_sptm_entry_control_reference(bus,image_load_base,input,result)` reconstructs
the actual cold path `6B374 -> 6B3A0 -> 6B544 -> 6B610`, stopping before the
PAuth-status MRS at610. Linked offsets use `S=FFFFFFF027000000`; physical
PC is `image_load_base+offset-4000`. Actual ADRP uses the executing PC page.
The warm path `6B400..6B540` is skipped by the original cold branch.

Input is seven uint64 values, in order:
`raw_bootargs,virt_base,phys_base,root0,root1,sp,nzcv`. Bases and roots come
from the same recipient's independent entry-tables C result. Raw BootArgs and
initial SP/NZCV are explicit software component inputs, not target Frame
extractions. `nzcv` uses full PSTATE bit positions. This body preserves NZCV.

Result layout is `x[31]`, then uint64 fields
`defined_mask,sp,pc,nzcv,stop,missing,width,reads,writes,actions,failed_kind,failed_operand`,
then unsigned `status`. Only masked GPRs are known; other array slots are
storage, not architectural zeros. Entry defines X20/22/23/25/26; actual body
writers additionally define X0/1/21/24/30. An action failure retains their
precise pre-instruction values, PC/SP and all earlier private-bank effects.

The Bus action contract is module-local and mandatory at every site:

| Kind | Operation | Operand | Result |
|---|---|---|---|
|11|DSB ISH / ISB|actual instruction word|unused|
|12|MRS|actual instruction word|private-bank value|
|13|MSR, including SPSel#0|written value; physical PC binds exact sysreg/word|selected active SP for SPSel; otherwise unused|
|14|TLBI VMALLE1|D508871F|unused|
|15|MOV SP at6B398|new active SP|unused|

The caller binds exact words/PCs and owns the same explicit software CPU bank.
SPSel selects SP_EL0 and returns its current value; the following actual MOV SP
updates that bank through kind15. Unknown bank, unsupported operation, absent
callback or rejected action stops status3: `missing` is the actual instruction
word, width0, with failed kind/operand retained. `actions` counts accepted
operations only. No action is silently completed, no guest RAM is accessed,
and reads/writes remain0. NULL input/result returns4.

The cold body produces physical main LR via `6B378/37C` ADRP+638, X21 from
raw BootArgs, and the linear stack end from relocated ADRP's linked BC000 plus
adjusted virt minus phys. It then sets X24=1 and enters the actual SPRR sequence:
SPRR_CONFIG=1; ISB/TLBI/DSB; SPRR_PERM_EL1=2020A52A302AFAF5; SPRR_CONFIG=0;
ISB/TLBI/DSB. It constructs TCR_EL1=000800336511A511, writes masked root0/1
to TTBR0/1, constructs MAIR with the actual MOV/ORR constants, then performs
ISB/TLBI/DSB and reads/rebases/writes VBAR_EL1. These effects require a supplied
explicit bank/domain; native locks and readiness are not inputs inferred here.

With no action model, the first stop is the initial DSB at6B374. A serialized
standard software CPU domain may reach the first unknown SPRR MSR at6B548.
An explicitly declared virtual SPRR/private-bank model may reach6B610. The
readiness instruction itself, PAC-key setup, SCTLR continuation and later
main caller are outside this boundary. Root's physical original/checker owns
the new experiment and compares masked GPRs, SP/NZCV, bank effects and strict
stops without importing its target Frame into C.

## Actual execution and composition

`Q/sptm-entry-control/C/checks.json` reports
`PASS_SAME_DOMAIN_PHYSICAL_ENTRY_CONTROL`. The unknown ordering case stops
before6B374; the explicit single-PE synchronous Normal RAM/MMU-off case
executes13 new original instructions and stops before6B548. The independent
C path composes the new seed, tables and control bodies from raw source bytes.
It reproduces all8212 predecessor public accesses and the final table SUBS
NZCV, then matches defined GPRs, SP/NZCV, every control action and the strict
boundary. Cached original instructions are not rerun.

`C/seed-prefix-checks.json` checks the new seed against all five saved original
prefixes: aligned, identity-crosses-32MiB, unknown CPU, missing mem_size and
revision3 missing debug pointer. All pass;49666 original words are reused with
zero new guest execution. Successful cases compare complete produced table
RAM and all8212/8213 ordered accesses; partial cases compare strict faults and
all defined GPRs. This restores the pre-table producer rather than taking its
outputs from the original Frame.

The first comparison exposed an omitted continuation bookkeeping field:
the original prefix had actually executed `MSR OSLAR_EL1,XZR`, whereas its
saved continuation bank listed only SCTLR/VBAR. The checker derives OSLAR=0
from that retained original word `9f1010d5` and actual-execution record,
saving `*-inherited-bank-proof.json`. Original targets remain unchanged.

`sptm_entry_source_control_check.py` adds a separately named explicit software
SPRR scenario, described in `sptm_entry_source_control.md`. It reaches6B610
through the pinned community source's actual prepare/activate/deactivate
functions; the default unknown-hardware cases above retain their stops.
