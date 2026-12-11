# Same-reset mailbox controller command1

`runtime_mailbox_controller` implements the target's97B84 command1 tail call,
98124 initializer and98480 shutdown algorithm. “Mailbox” describes the
target's generated control/data register layout and IRQ callbacks; it does not
identify this instance with m1n1's default ASC offsets. The other97B84 commands
are strict unsupported entries.

## Input and execution boundary

The new experiment is saved before C execution in
`Q/ane-mmu-runtime-mailbox-controller/experiment.json` and
`input-target.json.gz`. It consumes these cached same-reset targets:

- `actual-finite-device-caller-12-code-97b84.json.gz`
- `actual-finite-device-caller-13-code-98124.json.gz`
- `actual-finite-device-caller-14-code-98280.json.gz`
- `actual-finite-device-caller-15-mailbox-write-a56e4.json.gz`

Initial RAM, page tables, TTBR, DAIF and domain come from stage12. The single
`mailbox_initial_write` admission is copied from stage15's declared **port
input**, leaving its original position49. It admits A56E4's actual write11 at
VA2E0004100/PA501604100. Stage14's native missing-write Frame remains saved in
the input artifact. No register read is added or inferred from that write.

The model reads the command jump tableB41BB, follows command1 to98124,
performs the real96BA8 base algorithm and calls `runtime_device_map` with
the same-Bus PA501604000/length4000. The existing region is actually looked
up and its reference count incremented; the computed VA2E0004000 is published
by the C base method. No VA or allocator-return service participates.

98124 and shared A5538 derive the fields from the object's actual flags/index
and image literalsB4138/B4140. The exercised layout is:

| Object offset | Produced value |
|---|---:|
| +8 / +10 / +18 | VA2E0004000 /4000 /1 |
| +20 | actual controller D9F70 |
| +A8 / +AC / +B0 |100 /108 /110 |
| +B4 / +B8 |800 /810 |
| +BC / +C0 / +C4 |1 /10 /11 |
| +A0 / +C8 / +CC / +D0 / +D8 |0 |

After the admitted write, real vtable loads resolve97784 twice: IRQ40001
with handler985C4/contextDA380 and IRQ100A5 with handler985F4/contextDA380.
The existing C registration model performs its own bucket lookups, six real
heap allocations, initialization and inserts. The subsequent real976B8 enable
for IRQ100A5 stops at97ACC reading VA2E0000A94/PA501600A94, Device MAIR00.
The earlier97ACC read2 admission applies to1018 and supplies no value here.

## API and composition

```c
runtime_mailbox_controller(&bus, registers31, entry,
    own_ttbr, own_daif, stop_before, invoke, opaque, &result);
```

Entries97B84/98124 use X0 as receiver and X30 as enclosing caller return PC;
98480 additionally consumes W1. These are function inputs, not a binary
NativeFrame adapter. `stop_before=0` executes until return or strict missing
input;98124/98280 can be requested as code-binding cut points with status5.
No such cut is used in the checked composition.

The source includes the existing registration/controller/heap C algorithms
unchanged. Link only this C translation unit plus
`mmu_runtime_device_mapper.c`; do not link registration/controller separately.
Same-Bus read, physical-read, write and architecture callbacks remain mandatory.

Standard97784/976B8 virtual targets call their actual C implementations.
Other targets use `mailbox_invoke_fn` with exact target/caller/return PCs,
arguments and defined-argument mask. Absent implementation stops status4 at
that callee. Result preserves inner PC/address/width and DAIF. No successful
unknown-callee implementation is supplied by the checker.

## Result

`checks.json`: **PASS_CACHED_MAILBOX_COMMAND1_REAL_MAPPER_IRQ_CHAIN**.
One new C composition produced145 original/159 canonical ordered nonstack
stores and matched all6348464 bytes of nonstack RAM, the complete architecture
bank, translation domain and port state. Nine architecture actions matched.
Port49→50 accepted exactly one write; the new read remains strict. The
concatenated cached access logs contain2730 instruction fetch rows including
binding/fault boundaries. New guest instructions, Unicorn runs and parent
replay are all zero.

The C output was saved in `C-observed.json.gz` before assertions. The checker
initially expected only the successful Device access; the port also logs the
strict fault. That comparison was fixed using `--cached`, without reexecuting
the C composition.

```sh
python research/ane_ap_notify/mmu_runtime_mailbox_controller_check.py
python research/ane_ap_notify/mmu_runtime_mailbox_controller_check.py --cached
```

The unvisited98124 alternatives and98480 method have source-derived C bodies
but no new execution claim. The remaining current dependency is the independent
Device read at PA501600A94. Later extra-resource callback A3BCC and the final
9A97C mutex acquisition have explicit invoke boundaries; their results are not
invented. Original hardware values and the full native boot history remain
outside this finite software observation branch.
