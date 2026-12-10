Guarded permission view, maintenance and the real caller
=======================================================

The fixed source resolves the previous boundary: `locked` in the m1n1 MMU
register handler is the **host hypervisor lock**, not SPRR_CONFIG's permission
lock bits. Its locked handler stores the changed PPERM and rebuilds software
permission views. It does not reject that write by testing CONFIG=fb.

Primary facts
-------------

All source references use commit1c6e5d8914628250709350418546f6bdc426f8cd.
`guarded_permissions_sources.json` retains the specific source excerpts.

* [hv_exc.c:478](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_exc.c#L478)
  acquires bhl. After the unlocked fast path declines an operation,595 enters
  that locked path and632 invokes hv_hvc_dispatch. The dispatch variants pass
  false/true to the MMU handler's locked argument. This establishes the lock's
  identity from its caller, rather than from the variable's name.
* [hv_sprr.c:1471](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.c#L1471)
  selects the active MMU bank for SPRR_PPERM/CONFIG.1526 retries with the host
  lock when necessary;1529 stores the actual operand. CONFIG updates sprr_en
  from bit0. The current fb->ff keeps bit0 enabled and causes no enable edge.
  A changed PPERM invokes hv_sprr_rebuild at1587.
* [hv_sprr.c:594](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.c#L594)
  defines R/W/X as4/2/1 and distinct EL/GL nibble-to-RWX tables.631 selects
  kernel/user nibbles for all16 indices. The new finite service derives every
  EL/GL kernel/user RWX row, not just the register value.
* [hv_sprr.c:1081](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.c#L1081)
  describes the emulator's full rebuild using shadow tables and VBAR updates.
  This experiment explicitly substitutes a finite permission-table backend;
  it does not allocate m1n1 shadow tables or publish host/guest TTBRs.

This source is a software model, not an M4 guarded permission-lock hardware
specification. Native default still stops at6b84c without the explicit ABI.

New component ABI and path
--------------------------

Input is the accepted genter checkpoint at6b84c. `permission_context` explicitly
declares the pinned locked-handler software semantics, a complete16-index
permission view, no hardware access enforcement, and complete empty local
instruction-cache inventory/no pending fills. The accepted finite translation
and synchronous CompletionMemory contracts continue to apply.

The actual source is already guarded SPTM. Both exception banks, its effective
PAC configurations and PA-backed MMU/storage view survive. The new service:

1. consumes actual PPERM=2020a52a302afae6 from X0 and rebuilds the finite view;
2. consumes actual CONFIG=ff, retaining its enabled bit;
3. executes real ISB6b864 with fetch epoch74->75;
4. issues actual local VMALLE1 request68 at6b868, all ASIDs/all XS, bound to
   the issuer PE and the existing finite domain; DSB ISH6b86c completes its
   maintenance window;
5. executes actual IC IALLU6b870 against the declared complete empty local
   instruction-cache inventory, creating a completed operation receipt;
6. executes SPSel=0 at6b874, retaining SP_EL1 and loading the independent
   SP_EL0 slot; real MOV SP,X1 then supplies the saved caller SP;
7. executes PAN=0 at6b87c and actual RET6b880 to74fa4;
8. executes actual MOV/BL74fa8 to75300, genuine PACIBSP, stack allocation,
   two STPs, FP publication and MOV W8,3.

The private driver splits at the original IC PC because the shared executor
does not dispatch IC. The service reads/binds d508751f at that PC and records
its modeled invalidation/completion before advancing to6b874. No instruction
replacement or fake-PC barrier/TLBI dispatch is used.

Permission rows are a distinct component artifact. They are not consulted as
M4 hardware access approval; the accepted stateless PA-backed storage remains
the storage interface. Original TTBR publication remains unexecuted and real
boot still stops at890b0 for missing loader attributes.

New evidence and next boundary
------------------------------

`runs/sptm-guarded-permissions/20261210T105408.244027Z/checks.json`: PASS,
22 new executed instructions,23 bound original words. No prior6/45/65 path was
replayed. Complete Frame, produced register bank, exception/SP banks, physical
storage and separate stack match an original-word Unicorn oracle with its own
PA page-table walk and independently decoded architecture services.

Independent readable C matches all16 permission rows, final Frame/PSTATE/SP
slots, one ISB/TLBI/DSB/IC operation each and every stack-write byte. Its PAC
callback uses the already accepted APIB algorithm/key configuration; native
PACIBSP and the original oracle both actually sign the real call LR.

The new stack frame is SP_EL0=B+3dfee0; signed LR=52f5fff027074fac.
The four actual75308/7530c stores reuse the former88770 frame's upper stack
slots after that function has returned. Original prologue receipts are retained
as historical files; no old stack contents are overlaid onto the new frame.

The next exact stop is75318/d519f1a8, MSR S3_1_C15_C1_5,X8 with X8=3.
The fixed [apple_regs.json](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/proxyclient/m1n1/apple_regs.json)
identifies it as AGTCNTRDIR_EL1 (AGT Counter Redirect Register);7531c writes
its EL12 alias. Bit/redirect effects require the next explicit architecture
service, so the first write has not occurred.

`continued.json/.physical.bin/.stack.bin` preserve the PA-backed format and
new architecture fields. Restore using
`guarded_permissions_check.restore(args,expected_pc=B+0x75318)`. It verifies
the saved genuine75300 PAC receipt and restores that active signer; the
read-only restore check passes with zero target instructions executed.
