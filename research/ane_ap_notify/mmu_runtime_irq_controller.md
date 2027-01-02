# Actual9739C command1: mapper, heap and IRQ programming

`Q/ane-mmu-runtime-irq-controller/combined-checks.json` records
`PASS_IRQ_CONTROLLER_CONSTRUCTION_AND_PROGRAMMING`.

This implementation composes the actual command1 with the already-passed
scalar Device mapper and the generic boundary-tag allocator/serialized mutex
algorithms. It operates on each cached target's own initial RAM, architecture
and Device port. No allocation address, callee write or mapping return is
supplied as a service. No guest or Unicorn is run by this checker.

## Construction and original strict Device write

Inputs are the saved original
`actual-finite-device-caller-2-code-9739c.json.gz` initial and
`actual-finite-device-caller-3-code-97b04.json.gz` continuation in
`Q/ane-mmu-runtime-peripherals`. The stale zero-retirement diagnostic is not
used. Root's original CPU/SIMD/stack execution checks are separate inputs.

`runtime_irq_controller()` executes9739C command1:

* Clear receiverD9F70+50, run actual96BA8 base behavior and the real
  `runtime_device_map()`. The existing mapped region is reused and its reference
  is incremented; the returned VA2E0000000 is computed from this Bus's PTEs.
* Initialize +20=0, +28=13, +30=0. Actual C9F4A0 heap/mutex behavior supplies
  four requests **130/4/1/40**, returning **D9140/D9120/D9100/D90B8** from
  runtime heap50AD40. These addresses appear only as computed outputs.
* Publish +38/+40/+48/+58; initialize all19 sixteen-byte descriptors as
  `[0,self]`, +24=0, the four-byte allocation toFFFFFFFF and the64-byte mask
  buffer toFF. The actual935B4(ff,40) path has four initial STPs and four
  overlapping tail STPs; C preserves this ordered duplicate traffic.
* Actual97580 branches to974DC's direct `BL97B04`. The C callee runs and
  strictly fails its first Device write at **97B0C**, VA2E0000C88,
  PA501600C88/4B/MAIR00: the initial finite port has exhausted ten transactions.

`checks.json`: **100 original nonstack stores /135 canonical C stores**
(STP split into adjacent eight-byte stores) match in order; all
**6,348,464 nonstack RAM bytes**, complete architecture values/domain and
Device state match. The internal generic heap callback does not carry a PC:
these C writes are taggedPC0 and must match an explicitly enumerated original
heap/mutex writer. Other writes match their exact original PC as well as
address/width/value/order. Original traces contain1519 instruction fetches,
including their strict-boundary fetches; new original execution is0.

## New admitted37-write successor, without constructor replay

`runtime_irq_controller_resume97b0c()` consumes the new saved
`actual-finite-device-caller-4-irq-writes-97b0c.json.gz` initial. Root explicitly
added37 write-only admissions in `irq-write-admission.json`; no read value was
added. First-store base/value come from this native Frame's actual X8/X9.
The existing software buffer and object remain in this same Bus.

C performs the complete97B04 tail: C88=1;16 pairs of A00 mask and A80
complement writes;1000/1004=A;1018=2 twice. It then executes the command's
successful return rule and reads its actual saved caller LR from the live
SP+18 frame at97500. **W0=0 returns to9E4F4**. This second check does not call
the constructor, allocator or mapper again.

`programming-checks.json`: all **37 Device writes** and the complete47-transaction
port state match; Device reads0. Full nonstack RAM, architecture values and
domain match. The later native caller reaches **94638 MRS CNTFRQ_EL0** without
another nonstack store or architectural operation; the checker verifies those
facts before using that stage's final RAM as the oracle for this narrower
controller-return scope. It does not execute or supply the frequency. The
controller scope contains233 cached instruction fetches, new guest execution0.

## API and artifacts

`mmu_runtime_irq_controller.h` exposes complete command1, an optional explicit
comparison cut before97B04, direct97B04 apply, and retained97B0C resume. The
same `mapper_bus` read/write/physical/action callbacks preserve the caller's
own context. Device attributes are routed through existing `mmu_runtime_io`;
Normal RAM backing never supplies Device data. `result.daif` is meaningful for
the full command entry; the apply/resume entries do not consume or modify a
DAIF bank. Their architecture is owned by the caller's Bus.

`experiment.json`, `input-target.json.gz`, `C-observed.json.gz` retain the first
scope and exact native strict Frame. `programming-*` retain the changed-input
successor. Inputs/targets are written before C execution and C outputs/full RAM
before comparisons. These checks did not run the earlier mapper two cases,
dispatcher35 cases, peripheral parent or any original guest.

Conditional reproduction, only after related implementation/input changes:

```
.venv/bin/python research/ane_ap_notify/mmu_runtime_irq_controller_check.py
.venv/bin/python research/ane_ap_notify/mmu_runtime_irq_controller_check.py --programming-only
```

Remaining native input is CNTFRQ_EL0 at94638 on the changed-input main branch.
The original99E68 Device-read stop and97B0C missing-write stop remain saved.
Other9739C commands, cold first-use heap initialization, contention/fatal paths
and the mapper's documented unsupported geometries remain explicit strict
boundaries; no fake callee success or native hardware observation is introduced.
