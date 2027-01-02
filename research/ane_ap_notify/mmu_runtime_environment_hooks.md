# Actual environment tree-registry hooks

`runtime_environment_hook_reference` executes1E190 and1E1C8 on the supplied
current reset Bus, with explicit serialized single-PE CAS/LDADD profile1.
It preserves original nonstack access PCs and returns a function ABI.

1E190 executes the real9BAA8 owner CAS. Recursive acquisition returns20002
and atomically increments lock+10. Another owner remains the strict native
A5AE0 contention boundary.1E1C8 calls the actual9C040 command0 path: current
record-to-ID, live thread registry lookup under its IRQ/spinlock, real command
table byte and the produced record pointer. Private output-stack scratch is
a C local. Only then does9C334 read the actual mutex owner and compare it.
Matching recursive ownership decrements lock+10; the final release executes
the actual9B964 owner CAS. A nonmatching owner returns without releasing it.

IRQ accounting calls the existing timer/phase algorithms under private
export names. Counter samples and trace services are strict same-Bus inputs;
no timer/CPU state is imported. Missing registry entries leave the query's
unproduced private-output branch strict rather than supplying a record.

The current whole environment target and its single combined C run are
owned by the root/typed runner under `Q/ane-mmu-runtime-environment`.
No old GPIO/environment case is rerun by this component.
