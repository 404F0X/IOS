# Original live start/config with a produced AP thread context

`Q/ane-driver-start-context/independent-checks.json` records **3,309 new
original instructions / 86 phases PASS**, 1,374 different words checked against
the21G93 KC, independent C equality for full CPU/thread/lock objects, and
checkpoint restoration. Parent29,550 and other accepted inputs execute zero
instructions. The original live config now really returns to `8eb3170` in
its original start caller; start subsequently takes its real missing-device-
memory error path and pauses in an IOSurface object factory's metadata read.

## Actual native lock dependency and its production

The starting RAM is the completed `driver_config_boot` Bus. Only the pending
original Frame is read from `original-config-after-boot-input.json.gz`;
no ancestor RAM is imported. The already completed independent config method
and its returned Frame remain archived in that parent directory. Driver
`490000`, provider `4b0000`, their vptrs, `ane-type=100` and variant `c0`
remain the same objects and target-produced fields.

`native-start-TPIDR-missing.json.gz` retains the actual original `802dc28`
MRS boundary before the new component input is provided. The real registry
rwlock at `aba21a0` is already sleepable: state `+8=400000`, owner `+c=0`.
Target `802dc34` therefore selects `thread+204` rwlock accounting, rather
than requiring a nonzero `thread+1a8` preemption level. The missing input is
the current AP thread, not an acquire-completion bit.

This new explicit CPU0 cold-component ABI reuses the already recovered
`initializer_registry_thread.py` / `xnu_bootstrap` producer boundaries,
rebinding original words from the current KC:

* `814f730..814f818` initializes fresh static BootCpuData `ab4c630`.
* `814f998..814f9a4` produces that CPU address and publishes CPU0, using the
  explicitly selected cold `master_cpu` image value0.
* `814f9fc..814fa50` clears the real template's transient field, copies its
  `578` bytes into fresh static boot thread `ac15d88`, and publishes thread
  state, ctid `fffff`, CPU association and preemption count.
  The `ab2c7f0 -> abc8240` nonauthenticated loader fixup is bound from this KC;
  original `814fa34` publishes the actual newly constructed thread there.
* `7fc5a44..7fc5a64` executes actual current-thread MSRs in Unicorn and writes
  `CPU+28=thread`. The captured original `MSR TPIDR_EL1,X0` value is retained
  in the software architectural register ABI. Subsequent MRS sites consume
  that publication, not the older detached `4d3000` thread record.

All initial storage/template/constant bytes come from this target image.
`AP-context-published.json.gz` saves the produced objects and register record
before returning to the original live caller. This is a CPU0 bootstrap
component call, not a complete native boot/scheduler/CPU-domain transition.
Its helper stack is fresh `1600000..1610000`; the original `753xxx` stack is
continued directly after context production.

The real original registry methods then execute their fast paths:

| Target path | Count | Actual result |
| --- | ---: | --- |
| `802dc10` exclusive acquire | 1 | CASA sets want-exclusive; `802dca8` publishes owner `fffff` |
| `802dcbc` shared acquire | 6 | CASA increments shared count |
| `802e72c` done | 7 | CASL releases; original exclusive owner-clear writer `802e7b0` runs |

The complete owner sequence is `0 -> fffff -> 0`; final rwlock count and
preemption count are both0. No host operation clears the owner or supplies
thread accounting fields. Independent C starts from the real pre-consumer
objects, consumes these14 observed method operations, and matches the
complete16B lock and578B thread. Independent CPU C matches all430B; the
unchanged existing `initializer_registry_thread.c` models thread construction.
The old detached thread record's500 bytes remain byte-equal.

## Original caller progress and remaining native boundaries

The original config's real `RETAB 8eb3040` reaches original start `8eb3170`.
The first empty-provider configuration branch and the separately completed
DT-driven method remain distinct in the history; this continuation resumes
the former's already paused tail on the now updated same Bus.

With TPIDR available, native OSSymbol retirement advances from its old MRS
to the actual missing native pool mutex at `85bfa80`, read `abf7880`,8B.
`native-pool-retire-lock-missing.json.gz` preserves that Frame. The existing
finite local intern removal contract then runs the real hashed-bit clear
and epilogue; no native pool mutex/hash table or SMR result is supplied.
Inherited finite allocation, logging and intern lookup/insert contracts keep
their native boundary Frames. Registry rwlock acquire/release here execute
the native instructions instead of the earlier detached lock-return service.

Start next reaches actual `IOService::getDeviceMemoryWithIndex(0)` at
`860130c`, initially missing `gIODeviceMemoryKey` at `8601324/aba23d0`.
`IOService::initialize`'s real component `861a574..861a588` constructs the
`IODeviceMemory` symbol and publishes that key at `861a584`. The actual
provider property lookup then returns NULL because this fresh provider has
no produced resource array. Original `8601398` returns NULL, and H11
`8eb3e30` sets its local result `W21=0` before entering its error tail.
No IOMemoryDescriptor, mapping, MMIO address or resource-array pointer is filled.

That original tail calls `8eb42bc BL a169008` with `X0=1`. The target function
belongs to `com.apple.iokit.IOSurface`. It has no covering fileset function-
starts index entry; actual PACIBSP, internal branches, RETAB at `a169098`
and next PACIBSP at `a16909c` delimit the complete factory, which is bound
from the KC. Execution stops at **`a169024 LDR X16,[X0]`**, missing8B at
**`adf6390`**, the real metadata object needed before virtual `+68` allocation.
No substitute object/allocation return is provided at this new dependency.
The original start has not yet returned its failure result to its caller.

Full PE still stops in the parent `8702eb4` read of `boot_args+60`.
That address remains absent. The present software register context supplies
no live-device boot_args/DT physical address and no full native SMR lifecycle.

## Commands and restore

From R, with WSL `Codex-AppleResearch`, user `researcher`, Python
`/home/researcher/apple-research/.venv/bin/python -B`:

```text
research/ane_ap_notify/driver_start_context.py --kernel ../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload --q Q --output Q/ane-driver-start-context
research/ane_ap_notify/driver_start_context.py --kernel ... --q Q --output Q/ane-driver-start-context --resume
research/ane_ap_notify/driver_start_context_check.py --kernel ... --output Q/ane-driver-start-context
```

`run.log`, `resume-pool.log`, `resume-device-memory-key.log` and
`resume-IOSurface-factory.log` record the actual incremental executions.
The checker only reads saved guest runs and executes independent C.
`independent-checks.json` records the complete GCC command and results.

`restore(Path('Q/ane-driver-start-context/current.json.gz'))` returns
`(saved,state,frame,code)`, with current original start Frame, same-Bus RAM,
persistent written-byte provenance and published register state in
`saved['arch']`. All per-phase incoming Frames, original words, ordered
accesses and full RAM remain in `phase-*.json.gz`. The next input is the
actual IOSurface metadata lifecycle at `adf6390`; successful hardware start
also needs the provider's real IODeviceMemory resource-production path.
