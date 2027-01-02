# CPU registration: explicit AP GXF input and pending call

Result: `Q/ane-topology-gxf/checked/checks.json` **PASS**. Only **9 new target
instructions** complete after the accepted `7fc537c` stop. The strict-default
case still stops before its MRS with unchanged Frame/RAM. The explicit case
requires both `--lab-ap-nonguarded` and a caller-supplied `--lab-daif 0x3c0`;
neither GXF_STATUS nor DAIF has a numeric default.

The contract checks this lifecycle's enabled AP PAuth/EL1 profile, live
TPIDR_EL1 -> retained thread -> thread+1a0 CpuDatap -> CPU0 identity, and its
aligned LAB SP_EL1 storage. Hardware MPIDR stays unknown. The requested CPU
physical ID comes from X0=0, already read from the first original DT CPU;
it is distinct from the calling CPU's logical identity.

The actual MRS returns the explicitly chosen XNU world's guarded bit0=0.
The real CMP/B.NE and helper LDP/MOV/RETAB execute, authenticating the helper
return to `a8c8cd4`. The actual trampoline restores its FP/signed LR and SP,
then stops at **`a8c8cdc`, original word `00201420`**. There are no new target
RAM writes. The observed caller LR authenticates to `815b894` with modifier
SP=`6e007ee0`, binding the pending request to the actual topology call chain.

The new architecture service exports the complete native Frame at the real
GENTER instruction boundary, then checks that exact word and processes it.
Native's running C Machine is private until a stop: inspecting its outer
ctypes Frame from inside an arch callback would read stale registers. No PC
rewrite or source-to-destination branch substitutes for GENTER.

`Q/ane-topology-gxf/lab-request/checkpoint.json.gz` retains the complete own Bus,
AP PAuth context, both paused PE/VM Frames, and a **pending** selector14 CPU
registration request. The request records X0=0, all argument registers, source
Frame/SP, signed/authenticated caller LR, proposed link PSTATE `600003c9`,
GENTER ESR `fe010000`, and actual monitor return PC **`a8c8ce0`**. Its return
protocol identifies `7fc5398` preemption-enable and final `a8c8cf4` RETAB;
no monitor result or return is manufactured.

Primary sources:

- Public XNU `machine_routines.c:1147` calls `sptm_register_cpu(cpu->phys_id)`.
  `arm64/sptm/sptm.h:36..37` imports its protocol from external
  `sptm/sptm_xnu.h`, absent from this public source tree. The target wrapper
  `8727460..7470` supplies actual selector14 and its trampoline branch.
- Fixed m1n1 `1c6e5d8914628250709350418546f6bdc426f8cd`, newly retained in
  `Q/ane-topology-gxf/sources`: `hv_sprr.c:1743..1746` implements GXF_STATUS;
  `1336..1386` saves the exception link, switches from an unguarded source,
  selects the destination SP/GXF_ENTER, and forces physical EL1h/DAIF masking.
- `hv_sprr.h:6..8,326..327` and `hv_sprr.c:1998..2001`: **0x1420 is the HVC
  dispatch base; this word's GENTER immediate is 0**. The old map's descriptive
  `#0x1420` label is not used as an architectural immediate.
- Existing `research/sptm_startup_memory/genter.py` supplies the already-guarded
  model's encoding/constraints for comparison. Its Bus, world banks and keys
  are not inputs here. Pinned m1n1 XNU/SPTM share mmu_el20, with distinct
  exception/SP banks; separate monitor key arrays are not invented.

The precise remaining boundary is a same-domain SPTM GXF_ENTER/config,
destination exception bank (SP/ASPSR/VBAR), complete shared mmu_el20 controls
and SPRR mapping/permission views, plus the native transition binding.
Current world remains XNU; destination SPTM/CL4 banks remain unknown. No GENTER
transition, SPTM registration completion, topology return or ANE allocation
continuation has committed.

`prepare_gxf(...)` restores the pending checkpoint with zero target instructions;
without a retained context it uses the two explicit LAB keyword options only
when the caller supplies them. The new original-word comparison matches the
full Frame/RAM. Independent readable C matches the nine-instruction prefix
and request arithmetic; the pending architecture checkpoint also restores
exactly. The passed 22162-word prefix and all old seed/VM checks are reused.
