# Archived task-footprint policy producer on the retained AVD Bus

The target j717ap firmware tree contains `/defaults:kern.max_task_pmem`:
**`00 14 00 00` = 5120 MiB**, at payload offset **`44008`**. The actual
compiler record `K+ac70680`, spec `K+ab24f70`, selects callback `K+8730d20`,
four-byte destination `K+ab9a9b4`, and bootarg override `max_task_pmem`.

`task_footprint_producer.py` restores the existing
`Q/typed-kernel-task-producer/checkpoint.json.gz` Bus and retained task Frame
at `K+8058f68`. Its new component input is the archived tree with property
length bit31 serialized away; every property payload byte is retained. The
serialization changes are listed in `Q/typed-task-footprint/source.json`.
This is an explicit firmware-template function ABI. Native BootArgs and
runtime `/chosen` augmentation remain missing.

The actual checked inline `SecureDTInit` block `K+8702f2c..8702f60` takes
the input pointer/length in X8/X9 and publishes DTRootNode, DTSize, DTEnd,
DTInitialized. This function component starts with already loaded arguments;
the PE BootArgs caller is still pending. The callback then performs the real
full-tree lookup, recursive sibling skips, property comparisons, size check,
and target memcpy to write **5120** to `max_task_footprint_mb`.

The callback pauses at **`K+8730e18`**, missing the eight-byte
`PE_state.bootArgs@K+7ad5568`. It has not performed the bootarg override or
returned. The stack guard for this protected function is an explicitly
declared software canary `74534b465052494e`; it is not the native boot guard.

The retained `task_init` is an independent dependency diagnostic. Continuing
that same Frame with the actual DT-stage store produces
`max_task_footprint@K+ab56968 = 5368709120` bytes at **`K+8059218`**, then
pauses at **`K+8059220`** on native **`max_mem@K+aba2ac0`**. The pending
callback Frame is saved alongside it. This diagnostic uses a provisional
DT-stage value; native committed policy and startup ordering remain unknown.

## New execution and comparison

**84,968 original instructions PASS**: publisher 13, callback 84,947,
retained task continuation 8. Full Frame (GPR/Q/SP/NZCV), RAM and ordered byte
accesses match Unicorn executing the target words. Unmodified public XNU
`SecureDTInit`, lookup/property functions and tunable callback independently
find the same node/property offset and produce 5120, stopping at the bootarg
API boundary. Readable C also matches the task's policy read, byte conversion,
store and strict missing `max_mem` read.

The inherited lift initially selected an eight-byte load for `LDURSW` at
`8730df0`; the target word consumes four bytes. That unretired boundary was
corrected locally. The already checked 84,905-instruction tree prefix was
restored, then 42 following instructions completed the DT copy. Its old
eight-byte missing-read record is a lift diagnostic, not a native dependency.
Passed prefixes and old six-instruction/AVD inputs were not rerun.

Public source baseline: `P/sources/xnu-xnu-10063.141.1/`:

- `pexpert/gen/device_tree.c`: bounds checks, tree traversal and initialization.
- `osfmk/kern/startup.c:301`: original DT tunable callback and override order.
- `osfmk/kern/task.c:457,1023`: declaration, MiB conversion and warning policy.

`source.json`, `target.asm`, `map/` and `public-reference.c` contain target
bindings and original-source comparison inputs. `checks.json` records the
new execution. `checkpoint.json.gz` preserves the current task Frame, pending
callback and original AVD provider/map Frames, complete RAM, software PAC
profile and input provenance. `restore_checkpoint(q)` restores that state;
no RAM from another Bus is imported.

Next dependencies are the genuine BootArgs/command line for callback policy
commit, and native `max_mem` for the task warning calculation. `kernel_task`
allocation/publication still follows the already bound proc/task zone chain.
