# M4 iPadOS internals reconstruction

Target: M4 iPad Pro (T8132), iPadOS 17.6.1 build 21G101.

This repository contains target inspection tools and executable reconstructions of selected functions. Public XNU code is reused as a source baseline; the target kernel identifies itself as `10063.142.1~1`, while the available baseline used by this project is `10063.141.1`.

| Area | Current work |
|---|---|
| VM/VFS/UPL | Real UPL cleanup, APFS blockmap failure and swap rollback are connected. A separate AVAILABLE-retype component ABI changes 147 pages from kind0 to11; VM passes ownership. Actual vm_map_init/zone_create_ext publish entry-zone state, and the consumer enters real zone expansion, executing SHA256/HMAC-DRBG to its real return under explicit LAB entropy/counter inputs. Real static early inventory now supplies map/entry/hole zones and constructs a submap. Its parent-map range remains a finite zero-bound input; vm_map_enter returns KERN_INVALID_ADDRESS and reaches the nofail panic. Actual root-mount field/queue producers and insmntque feed the same mount into APFS: its read-only flag produces EROFS, real UPL cleanup and swap rollback. Mount/label allocation and full disk creation remain open; the original ownership page stays held |
| XNU | 205 initializers complete; actual SPTM BootArgs relocation/DT publication and required-property lookup implemented; dynamic CL4 values and monitor handoff keep startup at 872d324 |
| SPTM | Actual boot-layout producers create pools, region/page tables and CPU arena state. Target alias-pointer publishers connect a PA-backed component view; 65 real allocations publish all ten CPUs' stack fields under explicit LAB register/cold-cache inputs. The original enclosing frame authenticates its real return; subsequent SPRR/GXF setup, bounded already-guarded GENTER, permission views and real stack-bank return reach complete counter setup. A source-derived sparse LAB loader constructs target segment descriptors; real target code publishes all twelve CTRR/CTXR ranges and validates them, reaching the missing ACC_CTRR_C_EL1 control sample. Full boot stops at required loader properties with TTBR unexecuted; request return stops at GXF ERET/world/MMU |
| TXM | Readable constructor/DER, relocation/signing and panic SVC. Staged reception consumes the initialized CPU state2, publishes state15 and executes the complete panic action, loading its saved diagnostic pointer and parking at WFE. Hardware exception delivery and wakeup state remain open |
| AVD | Ten Cortex-M/Thumb payloads; 13-revision selector and this/map accessor; descriptor physical-segment service and runtime MMIO remain explicit inputs |
| ANE | Default server/manager/worker construction and the real barrier return are connected; SET2 needs AFPPLoaded/program input. The AP initializer produces its device path and enters the actual device-tree-plane constructor. Target boot-thread/SMR, OSSymbol metaclass and the real permanent-zone constructor feed symbol allocation. Its own Args/seed/SHA256/HMAC-DRBG path returns to expansion and reaches the shared missing zone-submap dependency; hash/plane allocation is pending. The real IOSurface/DMA-map prefix reaches the missing driver variant; descriptor getters, Host32/64 and IOVM output publication are implemented. Prepared DMA/program backing, full IOKit initialization and device/HAL binding remain open |

`research/` contains executable analysis tools. Original firmware and generated run data remain external inputs. Tools that depend on previous research accept an artifact-directory argument or `APPLE_RESEARCH_ROOT`.

Current functional implementations and explicit entry contracts are documented in
[UPL lifetime](research/vm_upl_lifetime/README.md),
[TXM/SPTM panic reception](research/txm_sptm_panic/README.md),
[panic address translation](research/txm_panic_translation/README.md),
[panic diagnostic dispatch](research/txm_panic_dispatch/README.md),
[CPU initialization and TXM entry](research/sptm_cpu_entry/README.md),
[complete panic action](research/sptm_panic_action/README.md),
[SPTM startup allocator](research/sptm_startup_memory/README.md),
[CPU allocation and address-view boundary](research/sptm_startup_memory/cpu_stack.md),
[APFS pageout](research/apfs_pageout/README.md),
[AVAILABLE ownership transfer](research/apfs_pageout/available_retype_semantics.md),
[SPTM event5](research/sptm/event5-source.md), and
[ANE sender and command continuation](research/ane_sender/COMMAND.md),
and [complete AneServer construction](research/ane_sender/SERVER.md).
[AP thread and SMR state](research/ane_sender/initializer_registry_thread.md),
[permanent allocator](research/ane_sender/initializer_registry_permanent.md),
[VFS mount association](research/vfs_mount/README.md) and
[guarded entry and permissions](research/sptm_startup_memory/guarded_permissions.md),
[root-mount creation and pageout](research/vfs_mount/root_alloc.md) and
[real seed/DRBG](research/apfs_pageout/zone_random_seed_semantics.md),
[zone VA and submap construction](research/apfs_pageout/zone_va_semantics.md), and
[ANE entropy and allocator continuation](research/ane_sender/initializer_registry_seed.md) document the current continuations.
Readable C, generated target instruction maps and fixture/check drivers are identified separately in each module.

For example, inspect the H16 ANE member using an existing Apple research directory:

```powershell
python research/ane/ane_inspect.py --project <artifact-directory> --output runs/ane --download
```

The ANE target member is `Firmware/ane/h16_ane_fw_leto_j7x.im4p`. The first target run decoded a 4,980,736-byte ARM64 Mach-O with UUID `ccdf9835-1b7b-3e14-b2f9-a57ed24f0167` and RTKit string `2419.140.12.release`.

Component software tests, instruction coverage and hardware execution are tracked separately. Full system boot, real device execution and SEP internal firmware reconstruction are open work.

See [STATE.md](STATE.md) for current findings and [EXPERIMENTS.md](EXPERIMENTS.md) for the experiment record. External artifacts are required for the target-bound checks; each module documents its inputs. Public XNU reference snapshots remain a local cache, with upstream links in the XNU module documentation.

New generated runs use `C:/Users/Color_Fox/apple-research-generated/20261210` after the original F: volume filled. Firmware and accepted input runs keep their existing paths.

The original F: repository and external artifact directory became unavailable on 2026-12-10. This source copy was recovered from the last pushed commit and exact recorded patches. New C: results remain available; target inputs and providers are being rebuilt at the locations in STATE.md.

Recovered legacy source providers are now also versioned under `reconstruction/`
and `vm-vfs-upl/evidence/target/r40-upl-fault-return/`. Populate an explicit external
artifact directory and reacquire the exact target firmware with:

```text
python -m research.recovery.materialize_sources --artifact-root <P>
python -m research.recovery.firmware_restore --artifact-root <P>
```

The second command uses bounded Apple CDN ZIP ranges. It checks the 21G101
BuildManifest, ZIP member CRCs and pinned kernel/SPTM/TXM/ANE UUIDs. Decoding
compressed payloads requires `lzfse`.

The original R26 LAB input can be regenerated with
`research/recovery/legacy_fixture_generate.py` in the analysis Python environment;
the generator requires its historical byte digest before publishing the file.
`recovery-data/20261210-core-checkpoints.tar.gz` preserves the retained component
checkpoints, instruction maps and small loader inputs under their original
directory names. Extract it into a chosen generated-results directory. Firmware
and missing old physical bases remain explicit inputs to those checkpoints.

[Community source index](notes/community-sources.md) links the reacquired papers,
researcher articles, Asahi documentation and The Apple Wiki snapshots, with their
target/version boundaries. Recovered historical project documents retain their
original excerpt labels under `notes/recovered-documents/`.
The complete 21 downloaded source files are backed up in
`recovery-data/20261210-community-materials.tar.gz` (4,288,952 bytes). Extract it
into the external artifact directory to restore their original relative paths;
the backup includes the complete papers and article bodies. The source index is
versioned separately in `notes/community-sources.json`.

Newly produced SPTM physical backing, Frame/stack and loader results are preserved
in `recovery-data/20261210-rebuilt-sptm-checkpoints.tar.gz`. Extract this archive
into the external artifact directory. The loader checkpoint uses a relative base
reference and restores at `B+75634`, pending the explicit `ACC_CTRR_C_EL1` input.
These are LAB component states generated from the recovered producer code.

The next implemented continuations are documented in
[kernel-map bootstrap](research/vm_bootstrap/semantics.md),
[T8132 ANE configuration](research/ane_sender/program_surface.md),
[TXM exception entry](research/txm_exception_entry/README.md), and
[SPTM post-counter initialization](research/sptm_startup_memory/post_counter.md).
Further producer connections are documented in
[real pmap bootstrap](research/vm_bootstrap/bootstrap_semantics.md),
[ANE's own early VM state](research/ane_sender/initializer_registry_vm.md) and
[SPTM caller provenance](research/sptm_startup_memory/caller_prefix.md).
`recovery-data/20261210-component-continuations.tar.gz` preserves 64 input/result
files (1,879,460 bytes compressed). Extract it into the generated-results root
(`C:/Users/Color_Fox/apple-research-generated/20261210` in this checkout), retaining
the `source-recovery/recovered-artifacts/` prefix and ANE result directories.
`recovery-data/20261210-startup-producers.tar.gz` adds 29 files
(1,714,689 bytes compressed) at the same extraction root: the pmap producer,
SPTM caller, pre-TXM save/entry-publisher results and ANE's own early VM state.
`recovery-data/20261210-loader-field-fix.tar.gz` preserves the corrected new DT,
its real publication/publisher results and the PCIe-range analysis (7 files,
384,874 bytes compressed), also relative to the generated-results root.
