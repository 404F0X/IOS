# Actual wrapper construction and DECODE caller continuation

**3535 new target instructions, PASS.** The new `CPriorityQueueCatnip` object
at5c0000 is constructed by the target; its original full `89755dc` DECODE call
passes the actual virtual validation, builds/enqueues the command and reaches
the real provider read through the original enqueue/kick stack. Final stop is
**8919448**, missing **provider590010 mapped-base**. There is no direct call to
the24-word transport helper or sender in this branch. That payload-copy phase
is still downstream of the missing hardware register read.

The saved ancestor is `Q/avd-decode-request/checkpoint.json`; its268 target
instructions and the prior324/reset/IRQ inputs are not replayed. Existing
580000 communication and590000 provider objects are referenced on this same
Bus. Their saved native Frames remain in the resulting checkpoint.

## Constructor arguments and exact publications

The real upstream factory at `8966994..89669a8` uses declaration **7b5bd10**,
`site.CPriorityQueueCatnip`, size **268**. It loads X2 from driver+ b0 and moves
the driver X19 to X1, then calls `899f3e4 ->899f36c`. Thus X1 is the AppleAVD
driver; X2 is its existing `CAvdWrapCtrlCatnip` provider/controller reference.
The target base constructor `8974cc8` writes X1 to **+248 at8974cfc** and X2
to **+250 at8974d00**. The latter reference is used at8975c48/89762ac/89763dc:
its u32+8 becomes W2 to896bd84, selecting `driver+d8+index*8`, followed by that
object's virtual method+48. The controller constructor8919160 supplies this
index from its own W4 argument. It is an index/reference path, not a raw DMA
pointer or a guessed kernel object.

The target wrapper constructor actually produces:

- base and derived authenticated vptrs, driver/controller references;
- a declared lock reference, capacity256/mask255 and0x4800-byte request storage;
- original bzero for all18432 storage bytes and the256 per-request tag sentinels;
- the32 initialized16B tracking records and native queue/counter flags;
- actual **899f3c4** store of the existing communication reference into+8,
  +258=1, and the original constructor epilogue/return.

The0x268 wrapper storage starts writable but unreadable: target stores create
every byte later consumed. Padding is left absent. The independent C model
checks its exact validity mask as well as values, and all0x4800 queue bytes.

## The true inner-object producer

The ancestor's communication constructor was paused at85ecce0 for declaration
**7b5d950**, `site.CAvdMcpuCatnip`, size **1a0**. That original Frame and stack
are resumed at the genuine allocator-return PC89d910c with a declared fresh
Z_ZERO allocation at5e0000. The target executes
`89cab48 ->89caa6c ->899acb4`, including the original SIMD register-offset
tables, authenticated vptr stores and **+198=provider590000** publication.
The original communication constructor then writes **+5b0=5e0000 at89d9118**
and **+128=4000**, stopping at its next real allocation entry **85ed560**,
arguments X0=7b5f430/X1=10000. The whole communication constructor is pending;
its frame allocation and89d91d4 configuration writer have not returned.

This actual inner object makes the new caller's enqueue/kick take its nonnull
path. It naturally executes `899aff8 ->899b06c`, then authenticates the provider
read slot **7b55280 ->8919440**, diversity **a84f**. At the strict stop, X0 is
590000 and X1 is target-produced register offset **10a0048**. The mapped-base
field has no bytes and no MMIO access has completed.

## Request and single caller lineage

The new explicit software request uses tag3, H264 mode1, flag0, word3=87654321,
driver session mode0, and modulus4. Driver/session fields are declared method
inputs; they are not a reconstructed AppleAVD startup. `895ebe0` actually scans
the retained busy array, selects **slot1**, writes busy/tag and returns its
existing host/policy. Target8968a9c..8ab0 copies the whole72B request to7c4060.

The full **89755dc** invocation uses the newly constructed wrapper. Its actual
validation slot **7b582f8 ->899f434**, diversity7076, accepts the H264 path.
The same Frame then executes897572c/5740,895ec4c,895edf4,895ef2c,899aff8,
899b06c and8919440. It never calls a separately selected transport entry.
The new generic command is at **580690**, header **00030401**, word1=00010001,
word3=87654321. Its80-byte prefix is target-produced; the remaining16 bytes
retain the already recorded fresh-allocation history. Codec-specific frame
formatting and native bitstream/IOVA still require their real inputs.

## Explicit functional services

These are software function/state ABIs, recorded in checkpoint.input_abi:

1. New wrapper allocation storage at the exact declared size; the native
  85ecce0 flag stop7b5bd38 is retained separately.
2. A nonnull opaque IOLockAlloc return at5f0000. Its mutex body is absent and
   this direct DECODE method does not lock through that reference.
3. A writable0x4800 array allocation; original target bzero initializes it.
4. An existing-communication reference return for the nested factory expression
   at899f3c4. It preserves the new wrapper's actual caller stack and avoids
   reconstructing/resetting the existing communication object. Its nested
   native allocation entry is retained.
5. The fresh1a0 Z_ZERO inner allocation return described above, followed by
   the actual constructor and publication.
6. An explicit **modulus4 software parameter**, applied only after saving the
   caller's exact895ed20 Frame and inherited zero. The zero is not admitted as
   recovered configuration; the true constructor writer remains pending.
7. A finite diagnostic-observer return at895e828, executing the actual unwind.
   The native missing counterac86c50 Frame is retained.

The new full caller is paused inside its real kick/read operation; no error
return, successful MMIO result or hardware completion is supplied.

## Results and restore

`decode_wrapper.c` independently implements wrapper fields/validity, all256
queue records, the complete1a0 inner object and the pending generic DECODE
prefix. Existing request C is reused on this new input. All match target stores
and reads. The3000-instruction executor budget yielded once during wrapper
initialization; its exact saved Frame continued for94 instructions, without
reexecuting the prefix. Target checkpoints are saved before C checks.

`restore(kernel, Q/avd-decode-wrapper/checkpoint.json)` returns the same Bus,
full final Frame, bound code, service provenance and retained native Frames;
Frame/RAM/native-Frame equality passed with zero target instructions on restore.
Per-stage cache validates actual inputs and resumes saved results.

Evidence is in `Q/avd-decode-wrapper/{checks,checkpoint,target-bindings}.json`
and the individual stage files. `discovery.json` additionally preserves static
upstream callers, +250/index consumers, controller-index constructor and
IOLockAlloc code. No existing completed component or STATE/EXPERIMENTS file
was changed.

```text
python -B research/avd/decode_wrapper.py --kernel <21G93 KC> --results-root <Q>
 --output <Q/avd-decode-wrapper> --tag 3 --session-mode 0 --modulus 4
 --word3 0x87654321
```
