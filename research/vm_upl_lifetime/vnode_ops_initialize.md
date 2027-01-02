# Target vnode ordinals and APFS operation-vector registration

Target21G93, XNU10063.142.1~1; public semantic baseline10063.141.1
`bsd/vfs/vfs_init.c:158,249`, `kpi_vfs.c:1040..1115` and `vnode_if.c`.
All addresses below are offsets from FFFFFE0000000000.

## Actual producers

`vfs_op_init` is inlined in `vfsinit`. The executable slice
`81983A8..8198414` clears the builtin vector-pointer declarations, writes
`vfs_opv_numops@AB86B50=0`, walks the target's
`vfs_op_descs@AB30A40`, skips disabled descriptors and writes each ordinal
at8198400. Its real output is **63 enabled operations** and
**vnop_pageout_desc@AB316E8 ordinal47**. These values are calculated by the
writer; no historical AB31xxx registration overlay is an input.

The next actual BL8198414 enters `vfs_opv_init=[8198188,8198360)`.
For the first builtin vector, the original33-word prefix reaches the
permanent allocator8085140 with `(zone AB61000,size504,alignment7)` and
return819821C. This implementation leaves that real dependency pending.
It does not produce a builtin vector through an allocation service.

APFS registers its own operations through `vfs_fsadd=[81D0154,81D06AC)`.
Actual APFS caller A714C0C..A714C5C constructs vfs_fsentry:

| Field | Original writer/value |
| --- | --- |
| vfsops pointer | A714C0C..14:7F6A1D8 |
| vfe_vopcnt | A714C18 MOV W8,6;A714C1C store |
| vfe_opvdescs | A714C20..30:AE13CB8 |
| actual call | A714C5C BL81D0154 |

The six-entry descriptor array is counted, not NULL terminated. The primary
APFS vnode descriptor is7F6A278, with vector-pointer destination AE14DD8
and original operation-entry array7F69BA0. Its pageout implementation field
at7F69D58 is a real format8 authenticated fixup: target **A74492C**,
IA/key0, diversity307A, addrdiv0. Two additional APFS declaration vectors
also explicitly reference this implementation. These are source declarations,
not an earlier registration result.

## Implemented C and finite ABI

`vm_vnode_ops_initialize_reference` supports:

- Entry81983A8, return8198414: the complete inlined ordinal writer.
- Entry8198188: builtin registration prefix to the actual allocator boundary.
- Entry81D0408, return81D0504: the complete postallocator registration
  writer through all six APFS vectors and default fills. It writes the new
  vfstable descriptor metadata, publishes each vector pointer at81D0458,
  writes actual implementations at81D04B0, and fills unimplemented slots
  from that vector's real default at81D04FC. Disabled operations, missing
  reads/writes and genuine error call boundaries remain explicit.

The third entry is a **postallocator internal function ABI**. Its inputs are
X0=raw zeroed vector storage, X19=raw new vfstable, X21=vfs_fsentry,
X22=6, X23=AB86000, W24=6*declared storage geometry. The allocation stage
has not executed. The raw storage size is derived from target descriptor
flags and actual caller count, before any ordinal or slot is written.
There are no completed vectors, ordinal bytes or allocator-success services.

The loader declaration profile decodes only proved format8 members into
canonical target pointers. This matches the explicit PAuth-inactive AP CPU
profile; it does not claim native authentication. The original fixup raw
words/key/diversity/addrdiv are retained with each source admission.
The registration loop copies these actual source implementations; it does
not call filesystem operations or infer a function pointer.

## New original/C results

`Q/vfs-vnode-ops-initialize/checks.json` records three new scopes:

| Scope | Original instructions | Ordered nonprivate accesses | Result |
| --- | --- | --- | --- |
| Ordinal writer |605|336|numops63,pageout47|
| Builtin prefix |33|4|strict8085140,size504,align7|
| APFS registration |6091|2558|6 vectors,194 explicit entries,184 default fills|

All **6729 newly retired instructions** have independent C comparison.
Every ordered nonprivate access/value/PC, all9812 nonprivate RAM bytes,
architecture/Device events and exact strict boundaries agree on the first
C run. Original targets retain complete GPR/SIMD/SP/NZCV. Only private
software ABI stack spills are excluded from C RAM/ordered comparisons.
No old module or lost historical registration was executed/imported.

`producer-input.json.gz` declares the virgin source image and raw storage.
Scope-named INPUT/target/C files retain all stages. The APFS input uses this
same Bus's actual ordinal-writer output. `checkpoint.json.gz` is the real
registration-loop boundary81D0504, before vfstable_add; full vfs_fsadd has
not returned. `output-slots.json` records each published vector and its
computed pageout slot/target. The C result's pageout fields describe the
last explicit pageout entry encountered; use the output global AE14DD8
for the primary regular vnode vector.

The native vnode/vector allocation chain remains an upstream dependency:
`native_vnode_allocator=false`. The known builtin permanent allocator and
the real earlier dynamic allocator8026C54 are not replaced by successful
return services.

## Recipient-Bus API

Import `declare_producer_inputs(k,c,vector=...,vfe=...,vfstab=...)` from the
checker. It reads only target KC declarations/fixups and adds individually
sourced image bytes plus explicitly declared raw storage to the recipient
INPUT. It rejects conflicting live bytes and never reads a saved target.
It preserves the recipient's pending pageout CPU carrier.

`stage_abi(c,ORD)` and `stage_abi(c,REG)` expose the two explicit register
carriers. Call the C entry for ORD on the recipient mapper Bus, then REG on
that same Bus. The real ordinal C must run before registration C; do not
install `checkpoint.blocks` or completed vector bytes. `bind(k)` returns
the exact original words/decoded instructions for a recipient raw oracle.
The raw prefix can be reused only after every saved read matches that
recipient's declared inputs and ordered predecessor writes.

```text
python research/vm_upl_lifetime/vnode_ops_initialize_check.py --targets-only
python research/vm_upl_lifetime/vnode_ops_initialize_check.py
```

Existing targets/C results are cached. New parent composition uses the
recipient's own initial input and executes C producers on that Bus.
