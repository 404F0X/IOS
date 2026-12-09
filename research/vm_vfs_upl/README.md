# VM / VFS / UPL source model

This directory migrates the existing source-derived implementation into the repository. The five Python modules and their source inputs are copied without behavioral changes. It runs with the Python standard library and includes a small complete VM → UPL → contiguous I/O → wait → abort example:

```sh
python research/vm_vfs_upl/kernel_cli.py research/vm_vfs_upl/kernel-example.json
```

The migration smoke run returned errno=0, advanced the file offset to 512 with residual 0, and released UPL 1. Its output is in local `runs/vm-migration/stdout.json`. Existing semantic and C-oracle results remain in the external research artifacts; they were reused, rather than rerun for a file move.

| Module | Implemented behavior |
|---|---|
| `replay.py` | Public `cluster_read_contig` / `cluster_write_contig` control flow, explicit external-call protocol, UIO progress and UPL release |
| `producer.py` | Finite map/object/page-based UPL acquisition, page-info and abort; resident wiring; allocated-extent in-memory device, completion/wait and align behavior |
| `submap.py` | Finite nested-map traversal, offset translation, entry truncation and reference lifetime |
| `cow.py` | Finite resident shadow/COW, first-page copy and subsequent bypass/collapse/page-rename behavior |
| `kernel_cli.py` | Connects those models for the example and emits the resulting state and call trace |

The public source baseline is XNU `10063.141.1`, commit `d8b80295118ef25ac3a784134bcf95cd8e88109f`. The target M4 kernel identifies itself as `10063.142.1~1`. This directory is a source model; target-bound instruction implementations remain separate. The second source snapshot, `bbb1b6f9e71b8cdde6e5cd6f4841f207dee3d828`, is retained as the existing comparison profile. Full original contiguous-I/O C files retain their upstream license headers, and `source/provenance.json` records the upstream URLs. VM/COW source and header provenance is recorded in the two `vm-source-provenance*.json` files; those larger source snapshots remain external inputs to the prior oracles.

Existing verification includes the original contiguous-I/O C comparisons, finite submap comparisons, COW primitive comparisons and resident-chain cases described in `P/vm-vfs-upl/README.zh-CN.md` (`P` is defined in the repository state file). Those checks cover their respective finite domains. The original caller's `unknown_coverage` output describes that caller profile; the injected producer supplies the local finite implementation documented here.

Open behavior includes external pagers/compression, general concurrent VM activity, complete filesystem/APFS behavior, real DMA/device scheduling and whole-function equivalence to the M4 target. Unsupported complex object states raise the existing explicit boundaries. The original implementation and detailed historical results remain preserved at `P/vm-vfs-upl/`.

The separate [target UPL completion increment](../vm_upl_target/README.md) adds the previously unsupported non-null `upl_iodone` dispatch on ordinary last release. It exposes the existing Frame/Bus/Arch ABI, a 99-word target map, and a readable C fast path. Two new explicit-input cases compare the original target words against the lift and readable persistent state: refcount 1 → 0 unlocks and dispatches the authenticated callback with its real ABI; refcount 2 → 1 returns without reading the context. The actual callback body remains the next boundary.
