# Same-Bus SPTM pre-MMU tables and first leaf

`sptm_boot_tables.c` applies the existing `boot_layout.c:197/224`
reserve/commit algorithms with actual firmware access PCs. It directly links
`vm_sptm_boot_allocate_reference` for87334 and
`vm_sptm_page_permissions_reference` for87100. The small87A74/8C08C wrappers
retain their actual linear-translation and managed-metadata reads.

The new mainline consumes the earlier prefix's independently produced
root, pools and metadata. It creates two table pages and one leaf, then stops
at **88208 DMB ISH**, action11 with operand **D5033BBF**. The original DMB
is not retired; ISB8820C is not reached. The C preserves the same partial
PTE and metadata writes. No successful callee or hardware service is supplied.

## API and scope

The fixed header dispatches `vm_sptm_boot_tables_reference` by entry:

* `87DE4`: X0=VA, W1=lower pool, W2=upper pool, W3=kind9,
  W4=exclusive ending level3, W5=protected0. FrameA0; the normal nested
  allocator adds80. The genuine reserve returns at8807C.
* `8810C`: X0=VA, X1=PA, W2=pages1, W3=selector16, W4=mode0.
  Frame80; linked87100 adds70. Selector16 reads the produced metadata.kind
  and the actual firmware attribute byte. The first unknown operation is DMB.

All addresses use `S=fffffff027000000`. Profile7 is the existing CPU3,
single-PE inactive-PAuth/opaque-return software convention. The implemented
new path is pre-MMU with managed PAs and normal counters. Other modes and
unimplemented diagnostic branches stop at their real instruction boundary.
Result `root` records the reserve root, `pte` records the most recent parent
or leaf store, and `leaf_slot` records the commit leaf. `value/returned`
represent a real return; the strict DMB case has returned0.

Link `sptm_boot_tables.c`, `sptm_boot_allocate.c` and
`sptm_page_permissions.c`. The checker additionally links unchanged
`sptm_startup_memory/boot_layout.c` and `allocator.c` to recompute the earlier
prefix through its existing data semantic interface.

The checker exports `Result`, `bind(k=None)`, `declare_inputs(k,c)`,
`abi(c,entry=RESERVE,frame=None)`, `reference(lib,c)` and `products(c)`.
The original reserve ABI uses the prefix's actual saved Frame; commit uses
its own reserve-return Frame. Public VA/PA arguments come from each Bus's
first descriptor. C declares the corresponding next-component CPU ABI and
computes those arguments from its own prefix/previous-stage memory.

## Input and prefix proof

`raw-input.json.gz` starts from the earlier explicit software ABI:
physical base3000000000, size400000, first availablePHYS+180000,
virtual baseS, three raw descriptors and workspace inputs. New admission adds:

* the three original immutable shift/mask pairs atFCC8, FD00 andFD38;
* the original kind11 attribute byte at5BDBF;
* one A5-filled raw backing page `S+1AC000..S+1B0000`, covering the next
  table allocation without initializing a PTE or allocation result.

`prefix-read-proof.json` proves unchanged complete CPU entry and every ordered
read of the saved40,505-word prefix. Replaying its witnessed writes produces
the original recipient memory; none of those original instructions is rerun.
The independent C reruns the existing prefix algorithm from this extended
**earliest raw input**, producing its own root/pool/metadata bytes. Its entire
applicable RAM is compared with the proven original prefix before the new
PC-aware stages begin. The prefix comparison remains explicitly a data
algorithm semantic boundary.

## Actual new outputs

`Q/sptm-boot-tables/C2/checks.json` reports `PASS_SPTM_BOOT_TABLES`:

| Stage | New original words | Ordered public accesses | Outcome |
| --- | ---: | ---: | --- |
| reserve | 3,049 | 4,177 | real return, two new table pages |
| commit one leaf | 193 | 35 | precise unknown DMB88208 |

The target/C stages independently produce:

* rootPA=`3000024000`, L2PA=`300002C000`, L3PA=`30001AC000`;
* parent PTEs=`300002C003` and `30001AC003`;
* pool0 used3→4, pool2 used11→12; phase flags remain73;
* root metadata halfword+8: `0200→0201` (byte9 was initialized to2 by the
  prefix); L2 and L3 halfwords+6/+8 each become1/1;
* the descriptor-selected leaf at `S+1AE000`, PTE=`0060003000000603`, with the actual original
  kind attribute incorporated into its stored PTE.

The checks compare new-stage ordered public reads/writes in8-byte beats,
all323,599 applicable RAM bytes, exact strict PC/operand/width, architecture events and
actual reserve return. Private compiler stack is excluded. Target instructions
and PTEs are not supplied as a successful C service. The commit input/RAM is
produced independently by each corresponding reserve execution.

## Evidence and commands

`experiment.json` precedes new execution; `source.json` binds the actual
firmware bytes to existing word inventories. `reserve-target.json.gz` and
`commit-target.json.gz` are saved before independent C execution. C2 contains
`prefix-C-result.json.gz`, the two new-stage C results, difference files and
a clean `-std=c11 -O2 -Wall -Wextra -Werror` build log.

`C/` preserves the initial misleading-indentation compile diagnostic and
source. C2 contains the corrected source and final evidence. Original targets
were reused unchanged after that compile fix.

```sh
/home/researcher/apple-research/.venv/bin/python -u -B \
  research/vm_bootstrap/sptm_boot_tables_check.py --targets-only
/home/researcher/apple-research/.venv/bin/python -u -B \
  research/vm_bootstrap/sptm_boot_tables_check.py --reference-name C2
```

The new instruction count is3,242; the reused prefix count is40,505.
The next real dependency is hardware completion at88208. Remaining full
mapping loops, MMU publication and native admission are outside this scope.
