SPRR control, GXF vector publication and actual GENTER boundary
=============================================================

The first6b7bc register is **SPRR_CONFIG_EL1**, encodingS3_6_C15_C1_0.
GXF_CONFIG_EL1 is a different register, encodingS3_6_C15_C1_2. The earlier
generic GXF-control boundary name did not identify this first register precisely.

Pinned primary sources
---------------------

The already fixed m1n1 commit is1c6e5d8914628250709350418546f6bdc426f8cd.
Its local hv_sprr.c/.h and the same commit's original register definitions agree:

* [cpu_regs.h:697](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/cpu_regs.h#L697)
  defines SPRR_CONFIG bits0 enable,1 configuration lock,4 permission lock,
  and5 kernel-permission lock; GXF_CONFIG bit0 enable; GXF_STATUS bit0 guarded.
  It also identifies SPRR permission registers and GXF enter/abort registers.
* [apple_regs.json](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/proxyclient/m1n1/apple_regs.json)
  identifies S3_6_C15_C3_1 as32-bit SPRR_PMPRR_EL1, not SPRR_AMRANGE_EL1.
  The64-bit permission-register names are SPRR_UPERM_EL0 and SPRR_PPERM_EL1.
* [hv_sprr.c:1488](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.c#L1488)
  selects the active MMU bank for EL1 register accesses.1530 derives SPRR
  enable from bit0;1575 handles enable/disable and changed permission state
  through its emulator's activation/rebuild paths. This source provides a
  software model, rather than a complete Apple M4 hardware specification.
* [gxf_asm.S](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/gxf_asm.S)
  and [sprr.py:312](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/proxyclient/m1n1/hv/sprr.py#L312)
  identify00201420 as GENTER. Its actual world/context handling is described
  separately in [hv_gxf_genter:1361](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.c#L1361):
  exception state, selected world, SPSel, translation and effective keys matter.
* [QEMU9.2 helper.c:5002](https://github.com/qemu/qemu/blob/v9.2.0/target/arm/helper.c#L5002)
  distinguishes local VMALLE1 from its forced-broadcast case. The new component
  explicitly declares no forced broadcast, instead of inferring that control
  from the instruction's spelling.

An available official Apple XNU10063.121.3 proc_reg.h was also consulted; its
public contents do not supply the needed M4 SPRR/GXF semantics. Original source
downloads and their URLs are in `runs/sptm-gxf-control/source/primary-source-downloads.json`.
The compact source/line/encoding receipt is gxf_control_sources.json.

Explicit service boundary and component ABI
------------------------------------------

Entry is saved6b7bc from `runs/sptm-mapped-return/20261210T102337.233365Z/continued.json`.
The completed88770 frame proof, original returned SP, PA backing, separate LAB
stack,65 prior maintenance operations and cold stateless cache are reused.
The previous13 return instructions do not execute again.

With control_context absent, the same actual MSR immediately stops:
NEED_EXPLICIT_SPRR_GXF_COMPONENT_BANK. Complete Frame, storage, cache inventory
and epoch remain unchanged. A LAB experiment explicitly supplies:

* Current world bank, currentEL1, guarded state and CPU pointer matching the
  saved Frame/context; a named selected active-EL1 register-storage bank.
* Accessible listed operations, an ordered exact-original-PC operation list,
  no forced TLBI broadcast, and explicit LAB provenance.
* Initial slots: SPRR_CONFIG=1, SPRR_UPERM=0, SPRR_PMPRR=0, GXF_CONFIG=1,
  both GXF vector slots0; SPRR_PPERM=2020a52a302afaf5.

That PPERM value is an explicit LAB read sample. The target independently
constructs the comparison constant; constructing it does not establish a device
register observation. The actual MRS reads the declared slot. If they differ,
the original code's self-branch at6b7e4 remains a wait loop.

The service executes register-storage operations against this bank, tracks the
known configuration fields and refuses writes needing locked-SPRR semantics.
The observed program writes permission slots before setting the named locks.
The bank does not change mapped-view permissions, TTBRs, selected world, SP
banks or effective PAC keys. M4 permission/lock/transition effects need a richer
architecture service; no success for those effects is inferred from storage.

Two actual local VMALLE1 instructions operate on the existing complete cold
finite inventory. They create requests66/67 with empty invalidation sets,
current-PE scope, all ASIDs and both XS classes. No valid witness is inserted.
The real DSB NSH/DSB SY complete their corresponding local windows. Four real
ISBs advance the immutable fetch epoch69 ->73 while retaining the same world.

Actual producers and result
--------------------------

`runs/sptm-gxf-control/20261210T103735.307332Z/checks.json` is PASS.
The45 new original instructions execute the complete remaining6b7ac body,
return naturally at6b834 to74f94, execute the actual caller ADR/MOV/BL, then
enter6b884. Seven MSRs and one MRS produce:

| Register | Final component value | Actual writer/read |
|---|---|---|
| SPRR_CONFIG_EL1 | fb |6b7bc=1,6b820=fb |
| SPRR_UPERM_EL0 |2010002030100000 |6b7f8 |
| SPRR_PPERM_EL1 |2020a52a302afaf5 |6b7dc reads declared LAB sample |
| SPRR_PMPRR_EL1 |40010 |6b80c |
| GXF_CONFIG_EL1 |1 |6b888 |
| GXF_ABORT_EL1 |B+72844 |6b894 |
| GXF_ENTER_EL1 |B+6b838 |6b8a0 |

SPRR_CONFIG=fb sets all four named bits. Bitsc8 remain uninterpreted raw bits.
GXF_ABORT's value points at the actual72844 diagnostic stub; GXF_ENTER's value
points at6b838. They are different slots, both produced by real ADRP/ADD/MSR.
The final actual6b8a8 MOV gives x1 the preserved caller SP=`B+3dff30`;
x0 is the CPU address `B+9c030` produced by actual74f94/74f9c.

At6b8ac, word00201420 is GENTER #0. Execution stops before it with
NEED_EXPLICIT_GENTER_WORLD_MMU_PAC_CONTEXT. No hardware transition is executed.
The real source boot remains890b0 missing loader properties, with the earlier
89384..893c8 TTBR block unexecuted. The existing PA-backed/cold-cache component
ABI remains the basis of the new result.

Oracle, readable C and continuation
-----------------------------------

The original-word oracle maps virtual pages into a single shared physical mmap
using its independent original-root PA walk, with a separate LAB stack. It
decodes system-register direction/encoding/Rt directly from the original word
and maintains an independent register bank and cold local maintenance state.
It does not call the executor's register dispatch or VA translator. Complete
integer/SIMD Frame, every physical/stack byte, final bank and the ordered16
register/maintenance service events match. All storage bytes are unchanged.

Independent readable C matches the complete Frame/bank, ordered eight register
operations and2 TLBI/2 DSB/4 ISB counts. The missing-ABI C case also leaves the
Frame/bank unchanged. `--compare-recorded` runs only that C comparison against
the saved new native/original result.

The same directory's continued.json/.physical.bin/.stack.bin preserve the
PA-backed format. Original frame-proof.json/frame-evidence.json are copied as
receipts, without replacing any storage bytes. New checkpoint fields retain
the component context, produced register bank, operation index8, requests66/67
and the closed maintenance window. A next consumer may call
`gxf_control_check.restore(args, expected_pc=B+0x6b8ac)` to reconstruct it.
