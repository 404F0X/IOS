# AP DeviceMemoryManager typed producer and release

Experiment hypothesis (before execution): the driver+400 field is a
DeviceMemoryManager object, not a mapping or a free-list allocation result.
Actual8EB5554 calls IOMallocTypeImpl(view7C2E030), then8EA1C64(capacity40000,
debug0) and publishes at8EB556C. Existing constructor/64-byte first-fit split
and their typed→actual allocator connection are reused as code. New execution
will exercise this outer typed producer and the nearest unimplemented
8EA1FE4 release/coalescing method. It must preserve exact mutations before
typed-free/metadata stops. No successful allocation/free services are allowed.

Expected results: isolated release sets the existing segment free and returns0;
missing offset returnsFFFFFFFF. Neighbor merges update real links/ranges before
IOFreeTypeImpl reads its own actual typed view. Missing views stop85ECED4;
explicit zero-zone input enters actual kfree boundary808C2DC; explicit valid
zone address enters the actual zone-information read. The producer must stop
at absent view flags or the actual live heap hash, leaving driver+400 untouched.
Contradictory ordered reads/writes or source words reject the corresponding C.

Original class identity comes from target literal731C8C8:
`DeviceMemoryManager::DebugPrint Begin`. Its diagnostic names the fields
`isFree/startOffset/count/pPrev/pNext`; original reads bind next+0,prev+8,
free byte+10,32-bit offset+14,length+18. Manager+0 is head,+8 capacity,+C debug.
Release does not validate capacity, double-free, or adjacency before coalescing;
the exact target branch conditions are retained.

New software function ABIs contain explicit linked-list raw materials and
sparse typed metadata. They are not reconstructed native objects. No physical
address, IOVA, CPU mapping or foreign Bus is supplied. The original
865E3B8/kernel_task and VM inventories remain separate strict inputs.

`driver_shared_allocator_reference` accepts8EA1FE4 release,
8EA1CB4/8EA1D00 destroy,8EB5554 producer interior and85ECED0 typed-free
front end. Existing8EA1C64/8EA1D4C delegate to
driver_handshake_allocator_reference on the same mapper_bus. Arguments are
31 incoming GPRs and SP, with caller LR. Unknown actual invoke retains its
target/arguments/return PC. Ordinary stack scratch is outside function-ABI C
comparison; raw targets retain complete GPR/SP/private stack state.

## Executed result

`Q/ane-driver-shared-allocator/checks.json` records
`PASS_AP_DEVICE_MEMORY_MANAGER_TYPED_PRODUCER_RELEASE`:12 new function ABIs,
403 accepted original words, independently matched C. Inputs/source precede
raw targets; each C target precedes assertions. Complete nonstack RAM and all
ordered read/write beats match, as do actual return/strict PC, missing address
and width. These paths require no architectural operations or Device access.

| New path | Words | Exact result |
| --- | ---: | --- |
| Isolated segment after search |34| free byte0→1, return0 |
| Absent offset / empty head |29/13| returnFFFFFFFF |
| Next-head / previous-tail / both-neighbor merge |36/41/49| live links/ranges updated;85ECED4 lacks views7C2C930/8F0/870 |
| Merge, explicit zero-zone typed-free metadata |64| actual kfree small-object slab lookup808C2DC, with original arguments/stack output pointers |
| Merge, explicit valid zone address |65| actual808D6F4 lacks zone information79D69B0,4B |
| Debug search |16| actual8EA1E38 invoke, no log success sink |
| Destroy |15| head unlinked,85ECED4 lacks view7C2C7F0 |
| driver+400 producer, no flags |5|85ECCE0 lacks7C2E058,4B |
| Same producer, explicit zero-zone/size10 flags |36| typed→real kalloc8026C78 lacks live heap hash7A93B24,2B |

All PCs in the table omitFFFFFE0000000000. The three merge paths really change
range/neighbor fields before typed free; missing typed ownership inventory
preserves that partial state. The first typed producer has not returned from
allocation, so the existing driver+400 sentinel remains unchanged. Capacity
40000 and view7C2E030 are the original caller operands, not a new constructor
success fixture. Existing typed/constructor/split accepted cases were not run.

The initial zero-zone free attempt preserved a64-word instruction-fetch
binding diagnostic at808C2DC. Its original entry word was then added to the
code receipt and a separately named `-bound-entry` target reached the actual
strict callee hook. Both original outputs and the failed C comparison remain;
403 words count the12 accepted targets, not the preserved64-word diagnostic.

```text
python -B research/ane_ap_notify/driver_shared_allocator_check.py --targets-only
python -B research/ane_ap_notify/driver_shared_allocator_check.py
```

The same-directory `inputs.json.gz`, individual `*-target.json.gz` and
`C/*-C-target.json.gz` are recoverable original/C Frames and RAM. The next
dependencies are actual typed view/zone/slab ownership producers, the debug
method if enabled, and the preexisting AP/VM mapping lifecycle; none is
replaced with a successful allocation, free or mapping result.
