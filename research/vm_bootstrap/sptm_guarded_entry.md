# Same-main source-backed GENTER and guarded entry

The current main executes raw GENTER6B8AC and guarded routine6B838..880,
returning to74FA4 on its retained stack. The accepted branch contains
20 new original words. The independent C matches all2130714 mutable RAM
bytes, known CPU/SP/NZCV, full PSTATE, roots, standard PAuth keys and
architecture events. No data access occurs in this stage.

The instruction backend is the pinned m1n1 community model, not Apple's
unpublished hardware implementation. `sptm_genter_source.py` extracts the
original world switch, table switch and GENTER functions onto each actor's
own existing handle. The admitted input is logical XNU/mmu_el20 with both
current shadows null; native MMU roots remain owned by the actual CPU.

The original patcher and HVC dispatcher establish immediate0 and exception
ELR=GENTER PC+4. The source saves that link, saves the XNU SP, selects the
SPTM SP/context, branches to its stored ENTER address, masks exceptions and
selects SP1. Only its PC/SP/PSTATE result is projected to the retained CPU.
Standard GPRs, SIMD, translation roots and keys are retained.

The source performs four table-switch sysops and one PAC-update ISB.
Each of these five newly induced operations executes on the retained CPU
using checked original instruction helpers87824,6B7C0,6B7C4,6B7C8.
Their helper fetches and source context are recorded separately; old guest
main code is not replayed. Host SCTLR/PAC software fields remain in the
source bank and are not written over the live CPU's translation bank.

The real guarded body writes TPIDR_GL2 through original REMAP to host
SCXTNUM_EL1, writes PERM_EL1=2020A52A302AFAE6 and CONFIG=FF, then performs
its original ISB/VMALLE1/DSB ISH/IC IALLU, SPSel0, stack restore and PAN0.
The final RET uses actual LR74FA4; X0=FF and SP equals the pre-GENTER SP.
Ordinary SPSel/PAN and maintenance instructions execute on each own CPU.

`sptm_guarded_entry.c/.h` exposes the explicit three-field vendor transition
backend and structured body. `_domain.py` reconstructs only that actor's
source journals; `_check.py` executes the new original/independent actors.
Outputs are under
`Q/sptm-entry-slot-cpu/j717ap-cpus/reservation/permissions/serial-cpu/cpu-init/stacks/all-stacks/post-layout-sprr/source/gxf-setup/source/guarded-entry`.

The new GXF/setup and guarded C contexts place setjmp in a separate
execute frame, preserving defined C11 state after strict longjmp stops.
Their C-v2-defined-context records equal the complete saved C-v1 JSON
outputs; the already passed original words were not rerun for this fix.

Native GXF enforcement, native BootArgs and full native boot remain open.
The next actual call is main74FA8 to75300, before the IO producer89ED8.
