# Continuous main after layout: ordinary SPRR finalization

`sptm_post_layout_sprr.c` implements the actual BL at 74F90 and
6B7AC..6B834. It consumes the saved physical-main CPU0 stack result.
The current base is FFFFFE0018684000; result files are under
`Q/sptm-entry-slot-cpu/j717ap-cpus/reservation/permissions/serial-cpu/cpu-init/stacks/all-stacks/post-layout-sprr`.

| Input domain | Retired original words | Architecture actions | End |
| --- | ---: | ---: | --- |
| strict | 5 | 1 attempted | 6B7BC, missing first vendor operation |
| pinned m1n1 source | 36 | 12 | 74F94, real RET |

The routine enables SPRR_CONFIG, requires PERM_EL1=2020A52A302AFAF5,
writes PERM_EL0=2010002030100000, PMPRR=40010 and CONFIG=FB. It performs
two VMALLE1 operations, two DSBs and three ISBs. A mismatching permission
value retains the real nonprogressing branch at 6B7E4.

`sptm_post_layout_sprr_domain.py` rebuilds each actor's omitted source
handle from its own source-control/PAuth/MMU journals: 56 architecture
calls per actor, zero guest instructions and zero assigned completed-state
fields. The fixed m1n1 revision is 1c6e5d8914628250709350418546f6bdc426f8cd.
The provider supplies the four named vendor registers. The existing owned
Unicorn CPU executes every accepted maintenance instruction using its
current roots. Source host callbacks keep their original MMU-off context;
the unavailable m1n1 MMU-on shadow-table builder is excluded.

Both actors match on ordered accesses, architecture events, physical RAM,
roots, PAuth keys, known GPRs, SP and NZCV. There are no data accesses in
this routine. The comparison retains 2130714 mutable bytes, returns X0=FB,
X1=2020A52A302AFAF5 and real LR=FFFFFE00186F8F94. The main frame stays live.
Native Apple register enforcement remains an unresolved hardware input.

Run `sptm_post_layout_sprr_check.py` from the repository with the existing
WSL Python. `--strict-only` and `--source-only` select the two new cases;
passing saved cases are reused. The next continuous call is GXF setup at
6B884, reached from main's BL at 74FA0.

The next pinned-source gap is ABORT at 6B894: CONFIG uses the existing
MMU_REG bank, while ABORT/ENTER use distinct VREG_STORED fields not yet
exposed by `sptm_entry_sprr_source.py`. The original implementation is at
`P/runs/sptm-ctrr-control-source/src_hv_hv_sprr.c:1439` and 1638.
The later GENTER6B8AC requires the original `hv_gxf_genter` at 1361 and
world/SP-bank transition at 1336; no transition is assumed here.
