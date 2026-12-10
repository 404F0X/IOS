CPU caller publication to first service
======================================

The saved CPU initializer return is `896c0`. Its first new architectural
operation is `896c4 MSR TPIDR_EL2,X24` (`d51cd058`). `896c0` first resets the
CPU loop index x20 to0. With the default absent architecture-write context,
execution stops at that original MSR, retaining the already executed index reset.

The saved initializer was invoked from a staged `896b8` call, so its inherited
x24 is `B+59000`; the earlier enclosing caller's base producer had not run.
Actual `89648 ADR X24,B+9c030;8964c NOP` supplies the required CPU array base.
The new case explicitly stages and executes those two original words, then
resumes the paused MSR in the same Frame/RAM/domain. No host assignment supplies
x24 or the resulting register value.

`CPUCallerArch` requires this explicit writable architecture interface:

```python
{
    'complete': True,
    'world_bank': saved_execution_context['bank'],
    'current_el': saved_execution_context['current_el'],
    'guarded': saved_execution_context['guarded'],
    'semantics': 'register-storage-projection',
    'provenance': {'kind': 'LAB', 'description': 'explicit writable TPIDR_EL2 slot'},
    'operations': [{
        'pc': B+0x896c4, 'word': 0xd51cd058,
        'register': 'tpidr_el2', 'operation': 'write',
    }],
}
```

The next operation must match original PC/word/register, current world/EL,
and actual x24=`B+9c030`. The declared operation is consumed once. Its value
comes from the target instruction; there is no supplied initial or final
TPIDR_EL2 value. The observable result is stored in `register_values` and the
existing `cpu_context['tpidr_el2']`, so subsequent TPIDR reads can consume the
produced value. This explicit LAB interface models register storage; hardware
access permissions/trapping and GXF register publication remain separate inputs.

The caller then produces x22=`e40`, x23=`B+59000`, x25=`B+a5a68`,
x26=`B+59280`, and branches through actual `89704..89710` to the first service
`87334(1,1,2)`, with LR=`89714`. The case stops at that callee entry before its
first instruction. CPU+420/+428/+430 and the per-CPU state-pointer table are
written later, after allocation services, and are outside this new path.

Result: `runs/sptm-cpu-caller/20261210T095417.259880Z/checks.json`.
Twenty-three original caller words are source-bound; fifteen execute across
the missing-context probe, actual base ADR/NOP and resumed caller. Complete
integer/SIMD Frame and architecture write match unchanged original words and
independent readable C. The complete RAM is byte-identical and no data-memory
access occurs. `continued.json` / `continued.ram.bin` contain the first service
entry; `architecture_registers` identifies896c4 and89648 as the value/source
writers, and `cpu_register_context` carries the produced TPIDR value directly.

The current GXF C11_1 CPU binding remains explicit. The TPIDR_EL2 value now has
its target MSR producer, while allocation and further enclosing-function work
remain at the actual87334 service boundary. No95-word initializer or previous
case is executed again.

The [first allocation continuation](cpu_stack.md) consumes that saved service
entry. It produces the pool/kind/zero writes and identifies the missing current
virtual-memory view before the caller can publish its stack fields.
