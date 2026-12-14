# Retained physical-main GXF setup

The current post-SPRR main at74F94 produces CPU0's record address
S+9C030, puts it in X0 and calls6B884. The new structured C follows the
actual 21G93/21G101 T8132 SPTM words through6B8AC.

| Input | New original words | Actions | Exact end |
| --- | ---: | ---: | --- |
| Strict | 5 | 1 attempted MSR | 6B888 CONFIG |
| Pinned original MMU_REG/VREG_STORED | 14 | 3 MSR + 1 ISB | GENTER6B8AC pending |

The source case produces CONFIG=1, ABORT=S+72844 and ENTER=S+6B838.
X1 then holds the original SP; X0/X19 remain S+9C030 and X30 is74FA4.
Both actors match on2130714 mutable RAM bytes, current roots, standard
PAuth keys, known GPRs, SP and NZCV.

Each source handle is reconstructed from that actor's own cold journals
and accepted post-layout SPRR suffix:56 source calls plus12 provider actions,
zero old guest instructions and zero completed source-field assignments.
The optional original stored-register extension attaches to that handle;
the source host remains MMU-off while the actual CPU retains its own roots.
The ISB executes on each retained CPU.

The new sources are `sptm_gxf_setup.c/.h`, `_domain.py` and `_check.py`.
Outputs are under
`Q/sptm-entry-slot-cpu/j717ap-cpus/reservation/permissions/serial-cpu/cpu-init/stacks/all-stacks/post-layout-sprr/source/gxf-setup/{strict,source}`.
The latter contains full pending GENTER input and physical-word fetch.
`sptm_guarded_entry` continues this saved boundary separately.

This setup stage reports `GENTER_executed=false` and
`native_hardware_completion=false`; the original source-backed transition
and native isolation are separate facts.
