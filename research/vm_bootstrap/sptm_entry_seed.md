# Raw physical SPTM entry seed

`vm_sptm_entry_seed_reference(bus,image_load_base,input,result)` implements
the actual `68388 B -> 6B000` cold pre-table producer through the internal
`6B0D0` boundary. Linked coordinate S is `0xFFFFFFF027000000`;
`image_load_base` corresponds to linked S+4000. Callback PCs are
`image_load_base+offset-4000`; actual ADRP uses the executing PC page.

Input consists of three uint64 values `raw_bootargs,sp,nzcv`; the Bus owns the
raw BootArgs, actual image bytes, debug storage and private architecture bank.
Initial X0 is raw_bootargs. The result has the same layout as entry_control:
`x[31]`, uint64 `defined_mask,sp,pc,nzcv,stop,missing,width,reads,writes,actions,failed_kind,failed_operand`,
then unsigned status. Unmasked incidental GPRs remain unknown. NZCV uses full
PSTATE bit positions and is calculated from the actual64-bit CMP operations.

The structured sequence performs:

1. MSR OSLAR_EL1=0 and DAIFSet=F. Rejected or absent actions stop at their
   actual physical PC before later memory effects.
2. X20=raw BootArgs; read its first64 bits and signed-CMP against3. The GE
   branch reads the +480 debug pointer. A nonzero pointer receives four actual
   eight-byte stores: magic4D545053 at+0, version2 at+8, zero at+10 and+48.
   A missing +480 or debug-store byte retains its exact fault/partial effects.
3. Read the actual image flag at relocated linked S+6A008 as uint32. Flag0
   executes the three metadata stores: image's physical S+4000 address at
   S+6A010, flag1 at S+6A008 (four bytes), debug pointer at S+6A020. Nonzero
   flag skips all three writes.
4. Write VBAR_EL1 from relocated ADRP's S+69000. Actual reads at6B090/94/98
   produce X22/X23/X24 from BootArgs+8/+10/+18. Those registers, not host field
   extraction or an original Frame, are the next table producer's inputs.
5. MRS CurrentEL and CMP#8. EL2 executes the original HCR_EL2 read/OR/write,
   ISB, CNTVOFF_EL2=0, S3_1_C15_C9_4=0 and HCRX_EL2 read/OR8/write. Every
   unknown EL2 bank or action stops exactly before its dependent work.

Actions follow the fixed control contract: kind11 barrier operand=instruction;
kind12 MRS operand=instruction and output=bank value; kind13 MSR operand=value,
with exact sysreg/word bound by the physical PC. Accepted effects belong to
the caller's same explicit software CPU bank. No successful-service fallback,
native SPRR/ready assumption or old physical/VA bank is supplied.

Status0 stops before6B0D0. A failed read/write is status1/2 with exact address
and width; rejected action is status3 with missing=instruction, width0 and
failed kind/operand. All previous writes and produced/known GPRs remain.
NULL input/result returns4. Root's checker owns the original execution and
compares this independently recomputed seed plus tables against its already
saved original prefix without rerunning those original cases.
