SPTM constructor tail
=====================

`760f0` is exactly `d53be0c9 MRS X9,CNTVCTSS_EL0`. `760f4` writes its result
to `X8+128`, i.e. SPTMArgs+180 (`B+a5198`) in the saved suffix state.
Four LDPs at `760f8..76104` restore the constructor's eight saved registers
and release its 64-byte frame; `76108 RETAB` authenticates the saved LR with
the original SP and the explicit effective APIB context, then returns.
There are no further architecture reads in these seven original words.

`ConstructorTailArch(..., architectural_reads=None)` defaults to an immediate
`NEED_EXPLICIT_CONSTRUCTOR_ARCH_READ` at the original `760f0`, preserving
Frame/RAM. A caller may supply this exact ordered sample interface:

```python
{
    'complete': True,
    'world_bank': saved_execution_context['bank'],
    'provenance': {'kind': 'LAB', 'description': 'explicit synthetic observation'},
    'samples': [{
        'pc': B+0x760f0,
        'word': 0xd53be0c9,
        'register': 'cntvctss_el0',
        'value': 0x123456789abcdef0,
    }],
}
```

The other supported provenance kind is `hardware-observation`; it labels an
externally supplied successful observation rather than reconstructing timer
hardware. Samples must match the admitted word, PC, register and world, have
a u64 value, and are consumed once in order. Missing, malformed, exhausted
or mismatched input stops at the original instruction. No host clock is read.

The accepted shared-export checkpoint staged its suffix without a constructor
prologue. Therefore the new LAB case first executes actual caller `75d50 BL`
to produce LR=`75d54`, then explicitly stages at `75e24` and executes the real
six-word PACIBSP/stack-save prologue. It resumes the existing tail at `760f0`
without executing the missing CPU/loader-dependent body. This produces the
return frame through target instructions and retains the same Frame/RAM/domain.
The saved world/DAIF/SP fields are restored from that checkpoint's separately
serialized execution and stack contexts.

`constructor_tail.c` independently implements the staged frame producer and
complete tail. Read/write/architectural-read/PAC services propagate failures.
Paired loads commit both destination registers after both reads succeed.
The explicit PAC service signs and authenticates with the same declared LAB
APIB configuration; an unsigned LR is never accepted as an authenticated return.

Result: `runs/sptm-constructor-tail/20261210T092704.018001Z/checks.json`.
Fourteen bound words executed once: one actual caller BL, six actual prologue
words and seven actual tail words. Original words agree on the complete Frame,
RAM and access-byte order; independent C agrees on integer Frame, complete RAM,
data order and architectural operations. The LAB counter is stored unchanged
at Args+180; SP is restored and RETAB returns to `B+75d54` with no live signer.
Missing architectural input also stops in the C implementation before any
read/write/PAC callback.

Full `75e14` remains blocked on selected CPU+e38 and actual TXM-ro, BootKC-ro,
BootKC-le loader properties. The real device counter observation and hardware
startup/handoff remain external boundaries. No earlier88770/shared-export
execution is replayed by this case.
