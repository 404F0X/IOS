# M4 iPadOS internals reconstruction

Target: M4 iPad Pro (T8132), iPadOS 17.6.1 build 21G101.

This repository contains target inspection tools and executable reconstructions of selected functions. Public XNU code is reused as a source baseline; the target kernel identifies itself as `10063.142.1~1`, while the available baseline used by this project is `10063.141.1`.

| Area | Current work |
|---|---|
| VM/VFS/UPL | Existing public-source model migrated into the repository: finite resident UPL, submaps/COW, contiguous I/O, completion and abort |
| XNU | 205 initializers complete under explicit empty-command-line/no-DT inputs; zone/SFI state registered; next sk_bootstrapped read at 872d324 needs the SPTMArgs object |
| SPTM | Finite TLBI, DSB ISHNXS wait/resume and ISB fetch synchronization return to owner; next lock release STLRH at 8fbd0; real CPU/TLB inputs remain open |
| TXM | Target logs, connected DT/bootargs publishers, restore parsing and constructor policy writes; next PACIA 1b378; embedded-DER execution and readable C caller retained |
| AVD | Ten Cortex-M/Thumb payloads; 13-revision selector and this/map accessor; descriptor physical-segment service and runtime MMIO remain explicit inputs |
| ANE | Full ring constructor and finite heap/lock path produce shared state; message dispatch writes 212 bytes and publishes offset; next unbound notification write at 267cc |

`research/` contains executable analysis tools. Original firmware and generated run data remain external inputs. Tools that depend on previous research accept an artifact-directory argument or `APPLE_RESEARCH_ROOT`.

For example, inspect the H16 ANE member using an existing Apple research directory:

```powershell
python research/ane/ane_inspect.py --project <artifact-directory> --output runs/ane --download
```

The ANE target member is `Firmware/ane/h16_ane_fw_leto_j7x.im4p`. The first target run decoded a 4,980,736-byte ARM64 Mach-O with UUID `ccdf9835-1b7b-3e14-b2f9-a57ed24f0167` and RTKit string `2419.140.12.release`.

Component software tests, instruction coverage and hardware execution are tracked separately. Full system boot, real device execution and SEP internal firmware reconstruction are open work.

See [STATE.md](STATE.md) for current findings and [EXPERIMENTS.md](EXPERIMENTS.md) for the experiment record. External artifacts are required for the target-bound checks; each module documents its inputs. Public XNU reference snapshots remain a local cache, with upstream links in the XNU module documentation.
