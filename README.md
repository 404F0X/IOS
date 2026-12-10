# M4 iPadOS internals reconstruction

Target: M4 iPad Pro (T8132), iPadOS 17.6.1 build 21G101.

This repository contains target inspection tools and executable reconstructions of selected functions. Public XNU code is reused as a source baseline; the target kernel identifies itself as `10063.142.1~1`, while the available baseline used by this project is `10063.141.1`.

| Area | Current work |
|---|---|
| VM/VFS/UPL | Actual UPL acquisition and vnode_pageout dispatch reach APFS. Staged APFS execution reaches cluster_io and VNOP_BLOCKMAP, with target-produced NXSB/geometry and volume/container/device bindings. Device block-size querying needs allocator state; the continuous VM snapshot still needs its mount association |
| XNU | 205 initializers complete; actual SPTM BootArgs relocation/DT publication and required-property lookup implemented; dynamic CL4 values and monitor handoff keep startup at 872d324 |
| SPTM | Actual request dispatch, authenticated TXM-rx publication and CPU initialization/event0 are implemented. The bootstrap allocator now produces 21 pages and ten caller pointers, with actual unmap/permission/TLBI maintenance. DT continuation, physical first-avail and hardware transitions remain open |
| TXM | Readable constructor/DER, relocation/signing and panic SVC. Staged reception consumes the initialized CPU state2, publishes state15 and executes the complete panic action, loading its saved diagnostic pointer and parking at WFE. Hardware exception delivery and wakeup state remain open |
| AVD | Ten Cortex-M/Thumb payloads; 13-revision selector and this/map accessor; descriptor physical-segment service and runtime MMIO remain explicit inputs |
| ANE | The scheduler restores the original saved sender and barrier returns. Actual dispatch2 enqueue/consume produces two rings, registers IRQ68, replies and restores the sender; 1a72c returns with its mutex released. Controller post-processing, original context association and real device/HAL binding remain open |

`research/` contains executable analysis tools. Original firmware and generated run data remain external inputs. Tools that depend on previous research accept an artifact-directory argument or `APPLE_RESEARCH_ROOT`.

Current functional implementations and explicit entry contracts are documented in
[UPL lifetime](research/vm_upl_lifetime/README.md),
[TXM/SPTM panic reception](research/txm_sptm_panic/README.md),
[panic address translation](research/txm_panic_translation/README.md),
[panic diagnostic dispatch](research/txm_panic_dispatch/README.md),
[CPU initialization and TXM entry](research/sptm_cpu_entry/README.md),
[complete panic action](research/sptm_panic_action/README.md),
[SPTM startup allocator](research/sptm_startup_memory/README.md),
[APFS pageout](research/apfs_pageout/README.md),
[SPTM event5](research/sptm/event5-source.md), and
[ANE sender and command continuation](research/ane_sender/COMMAND.md).
Readable C, generated target instruction maps and fixture/check drivers are identified separately in each module.

For example, inspect the H16 ANE member using an existing Apple research directory:

```powershell
python research/ane/ane_inspect.py --project <artifact-directory> --output runs/ane --download
```

The ANE target member is `Firmware/ane/h16_ane_fw_leto_j7x.im4p`. The first target run decoded a 4,980,736-byte ARM64 Mach-O with UUID `ccdf9835-1b7b-3e14-b2f9-a57ed24f0167` and RTKit string `2419.140.12.release`.

Component software tests, instruction coverage and hardware execution are tracked separately. Full system boot, real device execution and SEP internal firmware reconstruction are open work.

See [STATE.md](STATE.md) for current findings and [EXPERIMENTS.md](EXPERIMENTS.md) for the experiment record. External artifacts are required for the target-bound checks; each module documents its inputs. Public XNU reference snapshots remain a local cache, with upstream links in the XNU module documentation.
