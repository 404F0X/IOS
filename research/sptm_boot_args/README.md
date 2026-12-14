# SPTM's real XNU bootstrap-argument producer

Current source-state execution: [typed constructor and physical resolver](../vm_bootstrap/sptm_boot_args_state.md).
The constructor now executes its real RETAB to75D54 on each actor's retained
source-published ANS/NVMe state, under an explicit function ABI and declared
counter input. Continuous main remains at the earlier missing-SGX-node UAT
diagnostic on that source tree. The historical R71/template scopes below retain
their own inputs and later missing-property boundary.

The source object is **SPTM `fffffff0270a5018`**, built by the complete local
function **`75e14..7615c` (210 instructions)**. Its `sk_bootstrapped` byte is
copied from **`58220`** by `76028/7602c`; it is not a caller-supplied Boolean.
All short SPTM addresses below use base `fffffff027000000`; XNU addresses use
base `fffffe0000000000`.

## Actual field production and the missing input

The target produces the byte as follows:

1. `74ff4`, `75008`, `7501c` call actual DT helper `72858` with required=1,
   asking for **`CL4-entry`**, **`CL4-rx`**, **`CL4-virt`** respectively.
2. `74ff8/7500c/75020` load each property's first u64. `75024..75030`
   calculate **CL4-rx.base + CL4-entry.base - CL4-virt.base**, modulo u64,
   and store it in **`586e0`**.
3. `751a0/751a4/751a8` compare that actual global with UINT64_MAX.
   `751b4` writes byte **1** to `58220` when different; `751d4` writes
   byte **0** when equal. The true path next calls `75a84` to construct the
   secure-world bootstrap arguments, then `60e18`; the false path calls
   `729f8` and `75b70`. These calls are real remaining boundaries in this map.
4. `76018` establishes X8=`a5070`; `76028/7602c` copy the byte into
   `a5070+68 = a5018+c0` during XNU argument construction.

`72858(X0=NUL property name, W1=required)` obtains a property through node
global `586f8`, DT wrapper `589a0` and actual helper `726a0`. Success requires
length **0x10** and returns its data pointer in X0. Missing required properties
or a wrong length follow the target diagnostic paths. No host property lookup
or property result is installed. The archived j717ap DT JSON has none of these
six CL4/BootKC/TXM dynamic memory-map property names; it supplies no runtime
values for them.

This code follows the real main return at `74fc4`. The accepted existing R71
execution still stops inside main's UAT callback at `94a44`, LR=`722a4`, for
missing `gfx-shared-region-base`; it has not produced these later CL4 values.
That old result is reused, not rerun.

## Complete object and handoff

The complete target object copy is **0x188 bytes**. The public XNU type is
[`sptm_bootstrap_args_xnu_t`](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/arm64/sptm/sptm.h#L35-L42),
defined in the external `<sptm/sptm_xnu.h>` header rather than the public XNU
tree. Public
[`arm_init(boot_args *, sptm_bootstrap_args_xnu_t *)`](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/arm64/sptm/arm_init_sptm.c#L598-L643)
copies this separate SPTM object, publishes SPTMArgs, and initializes libsptm.
The named consumer remains
[`exclaves_check_sk`](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/exclaves_boot.c#L135-L150).

`75e14` obtains its context from C11_1 when C8_0 is nonzero, otherwise from
TPIDR_EL2, and reads context+e38. It also needs real stack/PAC state, published
monitor globals, RCpc flags/mapping tables, and the required `TXM-ro`,
`BootKC-ro`, `BootKC-le` properties. Its final CNTVCTSS_EL0 read stays an explicit
architecture input. The actual nearest caller `75cc8` publishes `a51a8` after
walking the real metadata, calls `884c8`, then `8b044`, then this constructor
at **`75d50`**. Stage and bank changes follow the constructor.

The e38 data producer is now executed on the newer same-domain boot RAM:
[89d5c CPU initialization and constructor consumption](../sptm_startup_memory/cpu_constructor_input.md)
use the real arena published by88770 and its region translation. The CPU
routine stops atMPIDR_EL1; the staged constructor consumes actuale38 and
stops at its required TXM-ro lookup.

The target layout, with anonymous fields deliberately named by their source:

| Offset / width | Target writer and value |
| --- | --- |
| 00/8, 08/8 | `75e50`: context+e38, global59228 |
| 10/8, 18/8 | `75e68`: globala5408+960000, globala51a8 (**first_avail_phys**) |
| 20/8 | `75eec`: translated global58268 |
| 28/8, 30/8 | `75f20`: rounded TXM-ro.base-global58268, pointer592d8 |
| 38/4 | `75f28`: a |
| 40/8, 48/8 | `75f3c`: global59278, global592d0 |
| 50/8, 58/8 | `75fac/76020`: translated BootKC-ro.base, BootKC-le.base |
| 60/8, 68/4 | `75e74/76038`: pointer65000, global59328 |
| c0/1 | `7602c`: global58220 (**sk_bootstrapped**) |
| c4/4, c8/8 | `76048/76044`: zero, pointer9c020 (**xnu_triggered_panic**) |
| d0/4 | `76050`: 3; XNU `814f824/828` passes object+d0 to **libsptm_init** |
| d8/8, e0/8 | `76064`: pointersa5a58, a5a60 |
| e8/8, f0/8 | `76074`: globals5bb40, 5bb48 |
| f8/8, 100/8 | `76084`: globals59228, a5e20 |
| 108/8, 110/8 | `76098`: globals5bb30, 594e0 |
| 118/8, 120/8 | `760d8`: pointer5c758, zero |
| 128/4 | `760ac`: global594c8 |
| 130/8, 138/8 | `760c0`: globals594d0, 59130 |
| 140/4 | `760cc`: global59138 |
| 148/8, 150/8 | `760e4`: pointers9c014, 59280 |
| 158/4, 180/8 | `760ec/760f4`: a, CNTVCTSS_EL0 |

The constructor does not write ranges 3c..3f, 6c..bf, c1..c3, d4..d7,
12c..12f, 144..147, 15c..17f. Their source bytes remain part of the caller's
complete object. No runtime zero initialization or field name is inferred
for those ranges.

After construction, `75e00` supplies **X2=a5018**, while X1=`58258` supplies
the separate iBoot arguments; `75e0c` calls `60e50`. The latter preserves X2
through the implemented prefix and reaches **GEXIT, raw word `00201400`, at
`60eb0`**. The fixed m1n1 patcher defines GEXIT at line313 and dispatches it
to `hv_gxf_gexit`; `00201420` at6b8ac is the distinct GENTER instruction.
The full-frame/bank/MMU exit transition is tracked by the current typed
continuation. XNU's
incoming X2 is saved to X27 at `a8c406c`; after its own unresolved boot operation
at `a8c4084`, the suffix moves X27 to arm_init X1. The known XNU chain then is
X1→X21 (`814f6a8`)→0x188-byte copy to `79d8e68`→SPTMArgs `7ad54b0`
(`814f714`). No object alias or cross-monitor handoff is manufactured.

## Implementation, one new probe, and boundary

`build.py` emits **274 target words**: the complete 210-word constructor,
both byte writers, the three-property arithmetic prefix, and the genuine
X2 handoff/transition prefix. It reuses the existing translator and 800-byte
Frame/Bus/Arch ABI; the old R72 constructor implementation is prior evidence,
not a newly discovered algorithm. Missing callees stop at their actual PCs.
LDAPR requires an explicit same-backing RCpc provider through
`arch.operation(pc, word, address, width)`, and missing MRS/MSR/PAC input stops.
The custom operation at60eb0 is outside executable coverage.

`adapter.run` resumes the caller's existing PC and state. Once a caller has a
real post-handoff arm_init prestate, `adapter.resume_xnu_publication` connects
that same Frame/Bus to the existing actual 0x188-byte copy and pointer store,
stopping at814f718. It requires PC814f6f8 and the actual X21; it injects no
registers, object bytes, source address or global pointer.

```sh
PY=/home/researcher/apple-research/.venv/bin/python
P=/mnt/f/QQ下载/zz/research_artifacts/apple-m4-ipados-17.6.1-20261202
"$PY" -B research/sptm_boot_args/build.py --artifact-root "$P" --run-root runs/sptm-boot-args
timeout 90s "$PY" -B research/sptm_boot_args/check.py --artifact-root "$P" --run-root runs/sptm-boot-args
```

The one new input-independent producer probe executes actual `74fe8..74ff4`,
then stops at **SPTM72858**, X0=`6a75` (full address `fffffff027006a75`,
`CL4-entry`), W1=1, LR=`74ff8`. It provides no writable SPTM data, DT values,
object or architectural state. The 274 words are independently aligned against
the raw payload. Compilation is bounded to45 seconds; the case uses60 CPU
seconds/2GiB/64MiB per output and an external90-second timeout.

The existing XNU result is read directly: **205 initializers, PC872d324,
fault addressc0, cursorac70590**. The new probe does not resume that startup
Frame. Closing this gap needs genuine dynamic CL4/BootKC/TXM memory-map values,
the monitor's complete state before75e14, and the actual60eb0/XNU boot handoff.
The next useful step is to connect those producers or captured handoff inputs;
a standalone Boolean or incomplete188-byte object cannot provide them.

Outputs: `runs/sptm-boot-args/{checks.json,layout.json,source-receipt.json,
producer-evidence.asm,discovery.asm,build-result.json,map.so}`.
