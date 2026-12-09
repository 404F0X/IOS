# M4 iPadOS internals reconstruction

Target: M4 iPad Pro (T8132), iPadOS 17.6.1 build 21G101.

This repository contains target inspection tools and executable reconstructions of selected functions. Public XNU code is reused as a source baseline; the target kernel identifies itself as `10063.142.1~1`, while the available baseline used by this project is `10063.141.1`.

| Area | Current work |
|---|---|
| VM/VFS/UPL | Actual vm_swap_put selects a free slot, acquires its vnode and produces the I/O arguments. Completion callback, mutex/group destruction and bitmap/header free return through the actual allocator. UPL acquisition and vnode_pageout remain open |
| XNU | 205 initializers complete; actual SPTM BootArgs relocation/DT publication and required-property lookup implemented; dynamic CL4 values and monitor handoff keep startup at 872d324 |
| SPTM | Owner metadata/synchronization, signed caller return and event5 dispatch execute. The actual fixup publisher changes a matching page/PTE, completes TLBI/barriers and releases bit14. Runtime context and the physical first-avail caller remain explicit inputs |
| TXM | Readable constructor/DER, actual relocation/signing and panic SVC. Staged reception restores the target-produced environment; actual VA translation and three-level table walking write the converted panic pointer back into its record. Hardware exception delivery remains open |
| AVD | Ten Cortex-M/Thumb payloads; 13-revision selector and this/map accessor; descriptor physical-segment service and runtime MMIO remain explicit inputs |
| ANE | Actual allocation produces the worker stack/thread/context and schedules it through SVC/ERET. The worker reads accounting ticks, consumes its target-produced startup signal and enters the callback. Owner registry lookup, barrier/reply delivery and device notification remain open |

`research/` contains executable analysis tools. Original firmware and generated run data remain external inputs. Tools that depend on previous research accept an artifact-directory argument or `APPLE_RESEARCH_ROOT`.

Current functional implementations and explicit entry contracts are documented in
[UPL lifetime](research/vm_upl_lifetime/README.md),
[TXM/SPTM panic reception](research/txm_sptm_panic/README.md),
[panic address translation](research/txm_panic_translation/README.md),
[SPTM event5](research/sptm/event5-source.md), and
[ANE worker lifecycle](research/ane_worker/semantics.zh-CN.md).
Readable C, generated target instruction maps and fixture/check drivers are identified separately in each module.

For example, inspect the H16 ANE member using an existing Apple research directory:

```powershell
python research/ane/ane_inspect.py --project <artifact-directory> --output runs/ane --download
```

The ANE target member is `Firmware/ane/h16_ane_fw_leto_j7x.im4p`. The first target run decoded a 4,980,736-byte ARM64 Mach-O with UUID `ccdf9835-1b7b-3e14-b2f9-a57ed24f0167` and RTKit string `2419.140.12.release`.

Component software tests, instruction coverage and hardware execution are tracked separately. Full system boot, real device execution and SEP internal firmware reconstruction are open work.

See [STATE.md](STATE.md) for current findings and [EXPERIMENTS.md](EXPERIMENTS.md) for the experiment record. External artifacts are required for the target-bound checks; each module documents its inputs. Public XNU reference snapshots remain a local cache, with upstream links in the XNU module documentation.
