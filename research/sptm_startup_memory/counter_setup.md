Complete75300 scope: counter setup to the real missing protected-range input
=========================================================================

The new continuation is no longer stopped after individual MSRs. It admits
the complete original75300 function and its diagnostic tails through75a80,
executes the actual counter/MMU/context setup, and reaches the first real
protected-range validation failure in the saved RAM.

Fixed source: storage, aliases and actual timer effects
------------------------------------------------------

Sources remain m1n1 commit1c6e5d8914628250709350418546f6bdc426f8cd;
`counter_setup_sources.json` contains the relevant source excerpts.

* [hv_sprr.h:152](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.h#L152)
  gives AGTCNTRDIR_EL1 and EL12 separate virtual-register indices. Neither has
  a special handler. The fallback [hv_sprr.c:1790](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.c#L1790)
  reads/writes `cpu->shadow[vreg]`. Thus their software slots are distinct;
  the source does not implement counter-routing bit effects for these writes.
  The actual function writes3 to both slots. No alias is invented between them.
* [hv_sprr.c:1486](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.c#L1486)
  explicitly routes CNTKCTL_EL1 to the active MMU and CNTKCTL_EL12 to mmu_el10.
  The AGT fallback does not use this special MMU alias routing.
* [hv_sprr.c:1764](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.c#L1764)
  gives APL_CNTV_CTL/TVAL real timer behavior: enable/mask/status, signed
  deadline delta, interrupt update and arming.110 reads the live Apple counter;
 146..160 convert guest1000MHz ticks to host24MHz ticks. Such operations need
  explicit counter/timebase/interrupt context. They are not pure shadow writes.

The full75300 original-word inventory contains AGTCNTRDIR writes followed by
TTBR/context setup and CTRR/CTXR verification. It does not read a ticking
counter or call the APL virtual-timer path. The present experiment therefore
needs no invented counter progression, frequency or timer deadline.

New input ABI and actual execution
---------------------------------

Default absence of `counter_context` stops at75318 before either write. The
explicit LAB ABI binds independent m1n1 AGT shadow slots, the existing cold
maintenance inventory, a TTBR0 read sample and ordered architectural read
samples. Unknown register bits remain raw stored values with no hardware
counter/TTBR effects.

The TTBR0 sample is800028000, chosen to equal the already target-produced
prospective root in global5bb38. It is a declared component sample, not an
observation that the earlier TTBR installation ran. The actual comparison
takes its equal branch, so75340's TTBR write is not executed. The existing
PA-backed storage/page-table view continues unchanged.

The actual path then executes:

* two AGT shadow writes, three ISBs and the first DSB ISH;
* real local VMALLE1 request69 and DSB NSHnXS. The request covers all ASIDs/XS;
  nXS completion records XS0 scope, while all old XS1 accesses were already
  complete in the supplied finite inventory;
* actual75354 TPIDR_EL2 publication from X0=B+9c030;
* LDAPR of target flags37b, whose bit17 is clear, skipping the VBAR path;
* current guarded mode and target-produced TPIDR_GL2 reads;
* CPU+dc8 and CPU+1 reads, both zero. The otherwise discarded MIDR_EL1 read
  to XZR still consumes an ordered explicit LAB sample0 at753a0;
* existing global58810=0, followed by global58818=0.

The target's SUB/CMN/B.HS at753c0..753c8 rejects that zero protected-range
begin address. It selects the real "CTRR-C" string and "%s begin invalid:
%#llx" diagnostic, stores both arguments and executes the actual94a84 varargs
wrapper through its BL947d4. No loader bounds are filled to obtain success.

The next boundary is therefore the missing **CTRR-C begin producer atB+58818**
and the real diagnostic service947d4. Subsequent input globals58820..58870
contain the other protected-range ends/begins; later function code validates
them and compares core/cluster CTRR/CTXR registers. Those values remain their
saved input state. The full original481-word function inventory includes all
of these checks, normal AUTIBSP/tail branch and diagnostic branches.

Evidence and checkpoint
-----------------------

`runs/sptm-counter-setup/20261210T135024.974920Z/checks.json`: PASS.
56 new executed instructions;481 complete function words plus8 wrapper words
are bound to the target firmware. The prior22/6/45/65 paths are not replayed.

The original-word oracle independently walks target page tables and maps
Unicorn onto one physical buffer plus a distinct LAB stack. Its separately
decoded shadow/register/maintenance model agrees with the executor's full
Frame and produced bank. Independent readable C covers this entire new
continuation through the actual first invalid-bound branch and diagnostic
wrapper, matching Frame, all data-read/write bytes and final stack. The C
callbacks directly index the explicit first physical region and separate LAB
stack, without calling the executor's address translator. Failed callbacks
stop subsequent effects.

Continued PA storage is unchanged. The diagnostic wrapper writes the actual
LAB stack frame atB+3dfec0. The two world exception banks, SP/PAC configuration,
permission view and physical mapping remain in `continued.json`; current NZCV
is synchronized into the physical-PSTATE snapshot (200003c4). The saved
original-word/C result also supports a read-only PSTATE snapshot consistency
check with zero target instructions replayed (`pstate-sync-check.json`).

Restore with `counter_setup_check.restore(args,expected_pc=B+0x947d4)` and the
same directory's `continued.physical.bin/.stack.bin`. The real boot890b0 loader
boundary and earlier unexecuted TTBR publication remain recorded.
