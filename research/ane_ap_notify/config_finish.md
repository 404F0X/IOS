# T8132 configuration suffix and secondary-mapper gate

`config_finish.py` continues the saved configuration caller after its 96-byte
allocation request. The explicit service-return branch executes 169 original
instructions: 24 produce the sensor table, then 145 write the remaining fields
and execute the actual `strlcpy`, `strlen`, and `memcpy` paths. Full GPR/SIMD,
SP/PC/NZCV, own RAM and ordered writes agree with Unicorn. Results are in
`Q/ane-config-finish/`.

## Target and input ownership

The input is the 21G93 kernelcache at
`P/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload`.
`source.json` and `map/source-receipt.json` bind 262 original words, including
the three existing string-function boundaries. Only their code is reused;
their earlier execution RAM is not imported.

`mapper_association.restore` restores the retained DMA/configuration/allocator
Bus and their three original Frames. The functional branch supplies:

- A fresh 96-byte zero-allocation return at `0x6b100000`, following the saved
  allocation request's `Z_ZERO` contract. The native typed allocator remains
  paused at `0xfffffe0008026c88`.
- An opaque matching-dictionary return handle `0x6b101000` for the actual
  `IOService::nameMatching(const char*, OSDictionary*)` call at
  `0xfffffe000861f9f4`, with C string `AppleT8132ANEHAL` and NULL table.
  The suffix stores this matching dictionary at `driver+0x388`. The handle
  body and factory lifecycle are supplied as a finite return ABI in this run.

These are service ABIs. The native configuration Frame remains preserved at
its allocation call, and its completion flag remains false.

## State actually produced

The original stores at `0xfffffe0008eb223c..2268` fill six 16-byte records with
`0x186c000`, `0x186c200`, `0x186c400`, `0x186d000`, `0x186d200`, `0x186d400`.
The other bytes retain their allocation-ABI zero state.

The original suffix writes the table pointer, configuration constants and
feature fields, including the secondary-mapper gate `driver+0x11c = 1` at
`0xfffffe0008eb22fc`. Actual string routines copy `AppleH16CamIn` into
`driver+0x3c80`. This is the produced device name; no class identity is inferred
from the name. `config_finish.c` independently reproduces the table and driver
state. `readable-C.json` coverage version 2 compares the whole 96-byte table
and the represented `0xe128`-byte driver window. Missing driver bytes use `CC`
only in the comparison buffer; target reads retain strict missing-byte stops.

Execution stops at `0xfffffe0008eb2ff0`, reading the absent 8-byte vptr at
`driver=0x290000`. Its following registry virtual call, the function return,
the real `start()` provider and mapper publication remain pending.

## Saved-state recovery

Each stage retains its initial/final RAM, CPU state, accesses and oracle result.
The first run completed both target stages and its changed-byte C comparison,
then spent time in the old quadratic RAM serializer. The task-owned process
was interrupted during final checkpoint serialization. Recovery restored both
stages and encoded the checkpoint without re-executing target instructions.
The expanded C coverage used the same saved initial/final RAM.

`target_task.pack_overlay` now accumulates bytes per extent before hex encoding.
`serialization-check.json` confirms identical encoding of 2,552,467 saved RAM
bytes and exact delta restoration; new full encoding took 0.815 seconds.
Cached Frame recovery also retains the host `error/detail` fields separately
from architectural registers. `checkpoint.json` contains the final Frame,
own RAM, PAuth profile, service origins and original pending Frames.

The corrected stage name is `matching dictionary return ABI -> config field
writers and actual strlcpy`. Its former saved label `OSString return ABI ->
config field writers and actual strlcpy` remains a recovery alias in the code.
Historical output files keep their original labels and field names.

`matching_service.py/.md` now completes a separate fresh factory component:
the real key is **IONameMatch**, yielding an OSDictionary containing the
produced OSSymbol value `AppleT8132ANEHAL`. Its complete Frame/RAM are in
`Q/ane-matching-service/completed-matching-dictionary.json`; integration
boundaries and the existing opaque-handle distinction are documented there.
The semantic rename does not execute the accepted 169 instructions again.
