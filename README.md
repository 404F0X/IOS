# M4 iPadOS internals reconstruction

Target: M4 iPad Pro (T8132), iPadOS 17.6.1 build 21G101.

This repository contains target inspection tools and executable reconstructions of selected functions. Public XNU code is reused as a source baseline; the target kernel identifies itself as `10063.142.1~1`, while the available baseline used by this project is `10063.141.1`.

| Area | Current work |
|---|---|
| VM/VFS/UPL | UPL acquisition reaches APFS pageout/blockmap. Staged target code produces the device/request/specfs chain and an empty IOMedia registry; the real ioctl returns EBADF9 and APFS writes its own local fallback512 after logging. Context release needs slab metadata; the continuous VM snapshot still needs its mount association |
| XNU | 205 initializers complete; actual SPTM BootArgs relocation/DT publication and required-property lookup implemented; dynamic CL4 values and monitor handoff keep startup at 872d324 |
| SPTM | Actual dispatch, TXM-rx publication, CPU initialization and 21-page allocation are implemented. Target DT publication consumes 88 real j717ap I/O ranges, allocates/copies/sorts their internal table; a staged real pool0 producer publishes the record table and bit6. I/O mapping, complete boot layout, bit11 and hardware transitions remain open |
| TXM | Readable constructor/DER, relocation/signing and panic SVC. Staged reception consumes the initialized CPU state2, publishes state15 and executes the complete panic action, loading its saved diagnostic pointer and parking at WFE. Hardware exception delivery and wakeup state remain open |
| AVD | Ten Cortex-M/Thumb payloads; 13-revision selector and this/map accessor; descriptor physical-segment service and runtime MMIO remain explicit inputs |
| ANE | Original barrier/dispatch2 returns with two rings and IRQ68 produced. A separate lifecycle uses target boot defaults (registry128, semaphore2028), constructs the complete AneServer and worker/context, and publishes controller+178. The new lifecycle's request chain, done flag and real device/HAL binding remain open |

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
[ANE sender and command continuation](research/ane_sender/COMMAND.md),
and [complete AneServer construction](research/ane_sender/SERVER.md).
Readable C, generated target instruction maps and fixture/check drivers are identified separately in each module.

For example, inspect the H16 ANE member using an existing Apple research directory:

```powershell
python research/ane/ane_inspect.py --project <artifact-directory> --output runs/ane --download
```

The ANE target member is `Firmware/ane/h16_ane_fw_leto_j7x.im4p`. The first target run decoded a 4,980,736-byte ARM64 Mach-O with UUID `ccdf9835-1b7b-3e14-b2f9-a57ed24f0167` and RTKit string `2419.140.12.release`.

Component software tests, instruction coverage and hardware execution are tracked separately. Full system boot, real device execution and SEP internal firmware reconstruction are open work.

See [STATE.md](STATE.md) for current findings and [EXPERIMENTS.md](EXPERIMENTS.md) for the experiment record. External artifacts are required for the target-bound checks; each module documents its inputs. Public XNU reference snapshots remain a local cache, with upstream links in the XNU module documentation.
