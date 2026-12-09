# M4 iPadOS internals reconstruction

Target: M4 iPad Pro (T8132), iPadOS 17.6.1 build 21G101.

This repository contains target inspection tools and executable reconstructions of selected functions. Public XNU code is reused as a source baseline; the target kernel identifies itself as `10063.142.1~1`, while the available baseline used by this project is `10063.141.1`.

| Area | Current work |
|---|---|
| VM/VFS/UPL | Target code produces swapout completion context and executes its callback; the running path unlocks, destroys UPL mutex/group state and reaches bitmap free. I/O handoffs and allocator execution remain open |
| XNU | 205 initializers complete; actual SPTM BootArgs relocation/DT publication and required-property lookup implemented; dynamic CL4 values and monitor handoff keep startup at 872d324 |
| SPTM | Owner metadata/synchronization, signed caller return and event5 dispatch execute; the current state reaches the actual TXM-not-fixed-up diagnostic. Runtime context and fixup publication remain open |
| TXM | Readable constructor/DER implementation and actual relocation/signing reach the panic SVC. A staged SPTM receiver restores the target-produced environment and publishes the same panic pointer; hardware exception delivery remains open |
| AVD | Ten Cortex-M/Thumb payloads; 13-revision selector and this/map accessor; descriptor physical-segment service and runtime MMIO remain explicit inputs |
| ANE | SET2 queues its barrier and blocks; exception/save, empty-ready selection and register restoration execute through the ERET boundary. Worker construction, reply delivery and device notification remain open |

`research/` contains executable analysis tools. Original firmware and generated run data remain external inputs. Tools that depend on previous research accept an artifact-directory argument or `APPLE_RESEARCH_ROOT`.

Current functional implementations and explicit entry contracts are documented in
[UPL lifetime](research/vm_upl_lifetime/README.md),
[TXM/SPTM panic reception](research/txm_sptm_panic/README.md),
[SPTM event5](research/sptm/event5-source.md), and
[ANE thread selection](research/ane_thread_switch/semantics.zh-CN.md).
Readable C, generated target instruction maps and fixture/check drivers are identified separately in each module.

For example, inspect the H16 ANE member using an existing Apple research directory:

```powershell
python research/ane/ane_inspect.py --project <artifact-directory> --output runs/ane --download
```

The ANE target member is `Firmware/ane/h16_ane_fw_leto_j7x.im4p`. The first target run decoded a 4,980,736-byte ARM64 Mach-O with UUID `ccdf9835-1b7b-3e14-b2f9-a57ed24f0167` and RTKit string `2419.140.12.release`.

Component software tests, instruction coverage and hardware execution are tracked separately. Full system boot, real device execution and SEP internal firmware reconstruction are open work.

See [STATE.md](STATE.md) for current findings and [EXPERIMENTS.md](EXPERIMENTS.md) for the experiment record. External artifacts are required for the target-bound checks; each module documents its inputs. Public XNU reference snapshots remain a local cache, with upstream links in the XNU module documentation.
