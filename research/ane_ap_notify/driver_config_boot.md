# Real PE/DT input and complete new ANE configuration method

The retained H11 driver `0x490000` and AppleARMIODevice provider `0x4b0000`
now execute a complete new `initializeANESoCConfig` call, entry
`fffffe0008eb1904`, through the actual virtual registry `setName` and
`RETAB` at `8eb3040`. The target produces `driver+15c=100`,
`driver+e118=c0`, a real 96-byte sensor table at `1249000`, and a target
`IOService::nameMatching("AppleT8132ANEHAL", NULL)` dictionary at `124c000`.
The copied device-name bytes are `AppleH16CamIn`; registry name is `H11ANE`.
`X0` after this void-style tail call is the symbol pointer, not a success flag.

`Q/ane-driver-config-boot/independent-checks.json` records **29,550** new
original instructions in 202 phases, 2,026 distinct original words checked
against the target KC, and independent C equality for the complete `0xe380`
driver window and 96-byte table. Old parent checks execute zero instructions.

## Actual publishers and preserved native boundaries

* Target `PE_init_platform` starts at `8702e2c`; the native first missing
  `PE_state.initialized` read at `8702e60` is retained. A separate fresh PE
  component ABI supplies `initialized=false` and software container `1230000`.
  Original `8702eb0` publishes `PE_state.bootArgs` at `7ad5568`.
* The container contains exactly one known byte: `CommandLine+6c=0` from the
  accepted native stackshot empty `boot_args`. No other boot_args bytes exist.
  Full PE resumes to the actual missing `deviceTreeP` read at `8702eb4`,
  `1230060`, width 8 (`native-PE-successor-missing.json.gz`).
* Unmodified public XNU `10063.141.1/pexpert/pexpert/arm64/boot.h` compiles
  offsets `CommandLine=6c`, `deviceTreeP=60`, `deviceTreeLength=68`.
  Target kernel `10063.142.1~1` original words independently select `+6c`;
  the available public header is version141.1, not an exact142.1 source tree.
  The unmodified public `pexpert/gen/bootargs.c` parser returns false on the
  new empty `aneType` input without changing its destination. The target
  parser `870136c` executes its own NUL read at `87013a4` and returns false.
* Archived `DeviceTree.j717ap.im4p.payload` is parsed through the existing
  `sptm_startup_memory/device_tree.py::project_template` code. Only its
  property-length flag projection is reused. Blob bytes at software address
  `1400000` feed the actual inlined `SecureDTInit` publisher `8702f2c..2f60`.
  This address is a parser-component input; no boot_args DT address is filled.
* The actual bounded chip-revision producer `815c240..815c304` calls the
  original SecureDT find/property routines, reads archived `/arm-io`
  `chip-revision=0`, then writes `topology_info+38` (`7a65270`) at `815c300`.
  This component does not complete the full CPU-topology or platform boot.
* Target provider virtual `+e8 -> 85fabc0` performs full
  `setProperty("ane-type", bytes, 4)`. It executes the real OSData static
  constructor `85870ac`, actual object construction/init/copy, symbol
  construction, provider dictionary insert, and reference operations.
  `/arm-io/ane` has compatible `ane,t8132exclave` and `ane-type` bytes
  `00010000`. These are archived property contents imported through real
  producers, not a device live registry object.

OSData metadata is newly constructed on this same Bus at `aba16f8`; object
`1243000` owns four bytes at `1244000`. The inherited detached tracking,
allocator, class counter and pool contracts remain explicit. Cold OSData
zone declaration is null under that tracking branch. The absent OSObject
root superclass is supplied as the public root-class value at the actual
class-lineage call boundary; no root metadata object is fabricated.

## Changed input, call ordering, and function services

The first live start/config call had already observed an empty provider
dictionary. It subsequently consumes the real PE empty-string branch and
the chip-revision publisher, then pauses in the native registry rwlock MRS
at `802dc28`. `original-config-after-boot-input.json.gz` preserves that Frame.
Its original `740000..758000` stack bytes remain equal after the new method.

After the real DT property import, a **new complete configuration-method ABI**
on a separate `120cf00` stack consumes the changed provider. Its complete
return is the result described above. The original start/config call is
still pending; it has not returned in sequence through this second call.

The missing OSDictionary metaclass factory dispatch uses the existing
`matching_service.create_factory_component.construct` code to execute a fresh
real concrete constructor, then resumes the actual factory at `861fab8`.
The actual IOService initialize key producer `861a2f8..861a30c` publishes
`gIONameMatch` at `861a308`; complete IOService global initialization is pending.
The name factory, dictionary init/insertion, config stores and `setName` all
execute original target code.

The finite intern service now executes the original native found-symbol CAS
retain suffix `85c0ac0..85c0ae8`, writer `85c0adc`, before returning a pool hit.
Native find/insert/SMR Frames remain saved. Registry rwlock acquire/release
use the existing detached single-thread method service; actual CPU-dependent
Frames are saved. Its already executed acquire prologue returns through the
actual `802dcac` epilogue. No native thread/preemption/lock-completion bits
are supplied. Restore explicitly excludes native lock probe code, as it
already excludes allocator and symbol-pool probes.

Two new development attempts remain archived: missing pool-hit retain
(226 instructions), and an ancestor native unlock probe incorrectly admitted
as a live service implementation on restore (254 instructions). They were
corrected in this adapter and retained under `superseded-*`; they are separate
from the 29,550 retained-path instructions. The native unlock dependency probe
also preserves its actual downstream panic/PE dependency Frame.

## Run and restore

From R in WSL, using `/home/researcher/apple-research/.venv/bin/python -B`:

```text
research/ane_ap_notify/driver_config_boot.py --kernel ../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload --q Q --output Q/ane-driver-config-boot
research/ane_ap_notify/driver_config_boot.py --kernel ... --q Q --output Q/ane-driver-config-boot --resume --stage dt
research/ane_ap_notify/driver_config_boot.py --kernel ... --q Q --output Q/ane-driver-config-boot --resume
research/ane_ap_notify/driver_config_boot_check.py --kernel ... --output Q/ane-driver-config-boot
```

The saved run used resumptions at newly discovered dependencies; logs and
`phase-*.json.gz` contain exact incoming/returned Frames, RAM, provenance and
word traces. The final checker reads those runs and compiles C; it executes
zero guest instructions. Its GCC command is recorded in `independent-checks.json`.

`restore(Q/.../current.json.gz)` returns `(saved, state, returned_frame, code)`.
The same `state.memory` dictionary owns all objects. `restore_original_live`
returns that current Bus plus the separately pending original Frame, reading
only the Frame from the ancestor checkpoint. No ancestor RAM is imported.

Next native inputs are full PE boot_args fields and native allocator/zone,
SMR and CPU/thread lock context. Driver start remains at its original
registry lock boundary; the independently completed config method and its
real fields are available on the same Bus for the next lifecycle component.
