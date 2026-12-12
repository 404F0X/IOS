# Actual main arm-io continuation

`sptm_main_arm_io_check.py` continues the saved actual main at74D38,
after its own range checks and20 descriptor publications. The raw software
tree is unchanged and contains no arm-io child. Both original and C retain
their own live physical backing, generated tables, PAuth keys and main
stack. The C boundary consumes only defined X20/X29 and existing SP.

The original parent is reconstructed by a read-only proof of its saved
fetches, full CPU joins, ordered reads/writes and VA/PA paths. Old guest
words are not executed again. C independently redoes its complete raw
lineage and invokes the active explicit-base/profile8 arm-io implementation
on the same Bus. Every predecessor result is frozen before continuation.

The comparison covers ordered accesses, VA/PA walks, full physical RAM,
all PAuth events and standard keys, exact pending call and its defined
arguments, and defined input/output CPU state. This remains the declared
software raw-map control; native runtime ADT/BootArgs are upstream gaps.

`Q/sptm-main-arm-io/C-v1/checks.json` passed574 original words,
218 ordered accesses,24 actual PAuth events and320221 mutable physical
bytes. The real lookup returns absent, and75138 dispatches to94A44 with
the exact diagnostic argument. No caller register or query-global override
was needed. A571-word instruction-binding checkpoint was retained and
resumed for the final three diagnostic words; no retired word was rerun.

```
python -u -B research/vm_bootstrap/sptm_main_arm_io_check.py
```
