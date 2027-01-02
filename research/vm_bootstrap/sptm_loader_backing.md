# Source-backed loader bytes

`sptm_loader_backing.py` consumes the committed rows from
`sptm_loader_plan.plan_loader`. File extents stay on disk and are read on demand;
only gaps explicitly produced by the pinned `MachO.prepare_image` become zero.
Alignment padding, the reserved DeviceTree, and missing runtime blobs remain
unknown until an explicit write. The arena has the plan's declared capacity.
No complete physical image or per-byte RAM dictionary is built.

Explicit writes form sparse copy-on-write intervals. Overlapping writes split
old intervals; adjacent small intervals coalesce within a 4 KiB storage page.
The physical allocation geometry remains the source loader's 16 KiB geometry.
Writes cannot enlarge the arena or change the source files.

`sptm_loader_backing_check.py` compares saved byte windows from the original
pinned m1n1 `prepare_image` and bundle functions with new file-backed reads.
It checks the first unknown byte at padding/reservation/runtime/capacity
boundaries, then exercises overlapping writes and unknown reservation neighbors
on a separate analysis instance. These write probes do not serialize a final
boot DeviceTree or supply native BootArgs, CPU state, or MMU translation.

Run in the research WSL venv:

```sh
python -B research/vm_bootstrap/sptm_loader_backing_check.py
```

Results are saved under the external `sptm-loader-backing` directory beside
`sptm-loader-plan`. Original source execution is reused from the producer's
saved windows; passing earlier guest instruction checks are not rerun.
