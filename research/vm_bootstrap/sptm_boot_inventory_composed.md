# Workspace, descriptors and root inventory on one fresh Bus

`sptm_boot_inventory_composed_check.py` composes actual SPTM21G101
BootKC-rs workspace production, three883D4 descriptor invocations and the
existing88770..88F14 bootstrap layout data algorithm. Each independently
produced original/C memory image begins at the same earliest raw input.
The original executes or reuses proved real instruction executions; C links
the established component implementations and data algorithm directly.

This is an explicit **software function-scheduling ABI**. The functions are
invoked with independent documented Frames on the same retained byte Bus.
The scheduling does not reconstruct original main-caller control flow. C
descriptor arguments come from the original source list `c['descriptors']`;
neither target Frames nor target-produced memory provide C parameters.

## Earliest raw input

`prepare(k)` starts from `sptm_boot_layout_reuse_check.fixture(k)`, with its
explicit PHYS=0x3000000000, virt=S=0xfffffff027000000, size0x400000 and
first available PHYS+0x180000. Before any producer executes it removes the
old standalone fixture's completed descriptor/workspace inputs:

| Field | Earliest replacement |
|---|---|
| descriptor count S+A5410 | actual original cold-zero4B declaration |
| all40 descriptor rows S+A5418 | rawA5,1600B |
| workspace S+59250 / S+59218 | rawA5,8B each |

`initial-output-removal.json` records the old fixture values, exact replacements
and cold-count source segment/file/zerofill provenance. Actual input bytes are
in `input.json.gz`; `prepare` checks count0/all rowsA5/both workspace outputsA5
after every merge. Old completed-source metadata is removed from `input_sources`.
Pool/root/metadata/page/free-list outputs retain the layout fixture's rawA5
backing and actual isolated-group cold cursor.

The workspace fixture adds its raw serialized memory-map node containing the
explicit software BootKC-rs PA=PHYS+0x100000/span0x40000, wrapper, raw BootArgs
virt/phys inputs, immutable literal windows, private stack and A5 workspace
backing. This node is the software function environment. Native loader/DT
publication remains upstream. Actual firmware template properties are not
invented. Immutable and other raw input overlaps must be equal; raw output
storage preserves recipient bytes. Every retained/identical/added overlap is
recorded under `composed_input_sources.workspace_merge`.

## Real producer stages

1.73878..73914 performs two actual72858/726A0 BootKC-rs queries, derives
   VA=S+0x100000, clears262144B using the linked actual bzero/DC ZVA profile,
   and publishes59250=S+104000,59218=S+140000 and5B820/594E8/59AF0.
2. Three actual883D4 calls use source-ABI descriptors:

   | Label | kind | PA | pages | flags |
   |---|---:|---|---:|---:|
   | PHYS_SLIDE |11|PHYS|64|0|
   | BootKC-rs |2|PHYS+100000|16|0|
   | AVAILABLE |0|PHYS+180000|160|0|

   Each call reads the count left by its predecessor, increments it and
   publishes actual fields in the raw40B row. Count3 is thereby produced.
3. The actual88770..88F14 prefix consumes this produced inventory/workspace,
   creates pools/metadata, allocates the record/root/secondary pages and
   publishes the root PA. C independently calls `sptm_boot_layout_prefix`
   from existing `boot_layout.c` plus `allocator.c` using its own recipient.

Workspace, descriptor and layout stacks are separate declared private ranges.
Software execution uses MAX/CPU3, inactive PAuth/opaque returns; workspace's
explicit CPU profile is DCZID=4/ZVA allowed/native-observation false. C's known
ZVA actions retain actual aligned64B writes and compare with original events.
Successful callee services, imported old LAB state and target-RAM import to C=0.

## Results and reuse

`Q/sptm-boot-inventory-composed/checks.json` reports
`PASS_REAL_WORKSPACE_DESCRIPTORS_LAYOUT_INVENTORY`:

| Stage | Words | Original execution |
|---|---:|---|
| workspace |16900|CPU/words/all ordered reads proved and reused |
| descriptor0 |31|new source-parameter invocation |
| descriptor1 |31|new source-parameter invocation |
| descriptor2 |31|new source-parameter invocation |
| layout prefix |40505|CPU/words/all ordered reads proved and reused |
| total |57498|93 new /57405 reused |

Workspace and descriptors match262142 PC-aware public access beats and their
architecture sequences. Every stage's non-private RAM matches, including the
final **571294 bytes**. The prefix uses its existing **data algorithm** semantic
boundary: final RAM/products match; prefix ordered-PC accesses and complete CPU
are not C outputs. Original full Frames/accesses remain saved for later use.

Actual original and independent C products agree:

| Product | Value |
|---|---|
| root PA S+5BB30 |0x3000024000|
| root VA |S+24000|
| root metadata |S+180090;kind8,byte9=2,byteA=0|
| dense metadata S+594E0 |S+180000|
| record pointer S+594D0 |S+20000|
| secondary PA S+5BB38 |0x3000028000|
| pool0 first/used |8/3|
| pool1 first/used |65/0|
| pool2 first/used |96/11|
| phase |0x73;MMU bit8 clear|

Read-proof reuse checks identical initial entry/GPR/SP/NZCV/Q, software CPU
model/profile/architecture, every executed instruction byte and every ordered
read. It replays target writes only into the original recipient. C recomputes
all producer stages from `input.json.gz`. A reuse mismatch saves its reason
and executes only that changed-input original stage.

## Evidence and command

Artifacts under
`C:/Users/Color_Fox/apple-research-generated/20261210/sptm-boot-inventory-composed/`:

* `experiment.json`, `source.json`, `input.json.gz`, `initial-output-removal.json`.
* `workspace-{input,target}.json.gz`, `workspace-read-proof.json`.
* `descriptor-0-return-{input,target}.json.gz`,
  `descriptor-{1,2}-{input,target}.json.gz`.
* `layout-prefix-{input,target}.json.gz`, `layout-prefix-read-proof.json`.
* `C/C-result.json.gz`, stage difference files, `C/checks.json`, `checks.json`.

The first descriptor driver inherited the prefix stop_pc and probed beyond its
already completed RETAB. Its raw `descriptor-0-{input,target}.json.gz` remains
untouched. `return-boundary-correction-experiment.json` and
`descriptor-0-return-read-proof.json` verify the same initial CPU/words/allreads,
last instruction88450 RETAB and actual PC/X30=opaque return. The corrected
function-boundary view retains that actual Frame/RAM; no instruction was rerun.
Its31 executed words are counted once among this experiment's93 new words.
All targets were saved before C compilation/execution, and existing passed
component scopes were not re-executed.

```powershell
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_boot_inventory_composed_check.py
```

Exports are `prepare(k)`, `stages(c)`, `bind(k)`, `reference(lib,c)` and
`compare(...)`. The linked sources are workspace/debug-header/bzero/descriptor
C components and existing startup-memory boot_layout/allocator C. Original
and C final product dictionaries are saved separately in checks.json.

The88F14 boundary precedes actual page-table construction and8909C bit8
publication. Native BootArgs/loader state and original main-caller scheduling
remain outside this software component ABI.

## Earliest inventory through table stores (`--tables`)

`--tables` selects the separate
`C:/Users/Color_Fox/apple-research-generated/20261210/sptm-boot-inventory-tables-composed/`
output directory. The default case is unchanged. Its new `experiment.json` was
saved before preparing the input or reusing any target.

`prepare_tables(k)` starts with `prepare(k)` and admits exactly 49 immutable
firmware bytes (three level geometry pairs and the first descriptor kind's
attribute byte) plus one explicitly raw A5 16384-byte pool2 backing page at
S+1AC000. Every pre-existing byte is preserved. `earliest-admissions.json`
records these additions and the existing removal of completed descriptor and
workspace outputs: count is the firmware's cold zero, rows and workspace
endpoints are raw A5. Root/PTE/metadata results remain produced by the chain.

All seven original stages passed identical entry/GPR/SP/NZCV/Q/software CPU,
executed-word and complete ordered-read proofs against the saved original
scopes. Their actual Frames and writes were replayed only into the original
recipient. **60740 logical words were reused; 0 new original words ran**:
workspace16900, descriptors3x31, layout40505, reserve3049, commit193. The
default passed case was not executed again.

C independently runs workspace, all three descriptors and the layout prefix
exactly once from the new earliest input, then calls tables reserve and commit
on that same Bus. Each side derives reserve/commit VA and PA from its own
produced descriptor; commit resolves attribute selector16 through its own
metadata and immutable kind byte. Original table stages retain their actual
predecessor Frame. This is an explicit software function scheduling ABI.
The prefix retains its existing data semantic boundary.

`checks.json` and `C/checks.json` report
`PASS_EARLIEST_WORKSPACE_INVENTORY_TABLES`: **266354 PC-aware public accesses**,
architecture/strict agreement and **587727 applicable RAM bytes** agree.
Table reserve contributes4177 public accesses and commit35. Final original/C
products are identical:

| Product | Value |
|---|---|
| root PA |0x3000024000|
| L2 PA |0x300002C000|
| L3 PA |0x30001AC000|
| leaf slot |S+1AE000|
| stored leaf PTE |0x60003000000603|
| root/L2/L3 parent entry counts |513/1/1|
| L2/L3 child reference counts |1/1|
| pool0/pool2 used |4/12|
| phase flags |0x73|

The final stop is the first unknown action11 DMB at **S+88208**, instruction
`0xD5033BBF`. All preceding PTE and reference-count writes remain in both
recipients; no callee or hardware completion service supplies success.

New evidence comprises `input.json.gz`, `source.json`, `earliest-admissions.json`,
seven stage input/target pairs and read proofs, plus `C/C-result.json.gz`,
`C/inventory-prefix-checks.json` and table difference files.

```powershell
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_boot_inventory_composed_check.py --tables
```

The optional exports are `prepare_tables(k)`, `tables_originals(...)`,
`tables_reference(lib,c)` and `bind(k,include_tables=True)`. The table chain
links existing tables/boot-allocate/page-permissions C alongside the default
inventory components. Complete mapping and the DMB action are the next boundary.
