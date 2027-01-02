CPU constructor return from89e4c
================================

The existing95-word `89d5c..89ed4` initializer is reused. Its remaining normal
path is exactly fourteen words, `89e4c..89e80`:

* `89e4c` reads MPIDR_EL1; `89e50/58` derive the target's cluster-mask operand.
* `89e64 LDSETH` atomically ORs the low16 operand into `B+a53f2`, relaxed,
  using the existing same-domain synchronous serial RMW implementation.
* `89e68/6c/70` test the old bit and write CPU+2 to1 if it was newly set.
* `89e74/78/7c` restore the original four saved registers and SP.
* `89e80 RETAB` authenticates the actually saved signed LR and returns896c0.

`CPUConstructorTailArch(...,architectural_reads=None)` defaults to stopping
at original89e4c before any Frame/RAM mutation. The exact sample interface is:

```python
{
    'complete': True,
    'world_bank': saved_execution_context['bank'],
    'provenance': {'kind': 'LAB', 'description': 'explicit CPU0 observation'},
    'cpu_binding': {
        'cpu_pointer': B+0x9c030,
        'logical_index': 0,
        'mpidr_el1': 0x80000000,
    },
    'samples': [{
        'pc': B+0x89e4c,
        'word': 0xd53800a9,
        'register': 'mpidr_el1',
        'value': 0x80000000,
    }],
}
```

The supplied sample must match PC/word/register, the selected world/CPU,
the target-produced x20 index and x8 CPU address, and the declared CPU/MPIDR
binding. Each ordered sample is consumed once. Missing, exhausted, malformed
or mismatched input stops at the original MRS. The other provenance kind is
`hardware-observation`; device topology and register values are not inferred.

The check restores the saved producer stop from
`runs/sptm-cpu-constructor-input/20261210T093507.860421Z/cpu-producer-checkpoint.json`.
It also restores the already-produced PAC call context: the actual89d68 write
receipt must match saved stack bytes, originalSP must equal currentSP+50,
and the stored pointer must authenticate to896c0 under the same explicit LAB
APIB configuration. This reconstructs the suspended context without executing
the earlier prologue, changing stack bytes, re-signing LR or stripping PAC.

Result: `runs/sptm-cpu-constructor-tail/20261210T094631.854646Z/checks.json`.
Only the fourteen tail instructions execute. Original words and the independent
readable C agree on the complete integer/SIMD Frame, complete RAM, architectural
read and ordered access bytes. Both implementations stop unchanged with missing
architecture input. The LAB MPIDR=`80000000` produces mask0→1 and CPU+2=0→1;
SP restores and the authenticated return reaches896c0 with no live signer.
CPU+e38=`B+144000`, arenaPA=`800184000`, allocation state and regions remain
the saved target-produced values. `continued.json` / `continued.ram.bin` hold
the returned state. No earlier1246-instruction producer/consumer case executes.

The real device MPIDR observation remains unknown. The actual caller at896c0
and the complete75e14 loader-dependent constructor are separate boundaries;
this case ends at the CPU initializer's function return.

The subsequent [CPU caller](cpu_caller.md) now executes the actual CPU-array
base producer and896c4 MSR TPIDR_EL2, then reaches the real87334 allocator call.
