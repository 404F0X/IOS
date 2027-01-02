# Real pmap outer-frame source and earliest compatible predecessor — 21G93

`pmap_bootstrap_frame.c/.h` implement the actual entry prologue
**8141ACC..8141B0C**, including active PACIBSP and the first real
`lck_grp_init` call. `Q/pmap-bootstrap-frame/C-v2/checks.json` is
**PASS_PMAP_OUTER_FRAME_REAL_ENTRY_PREDECESSOR**. The new software-active
input executes17 original words, creates its own88 bytes of outer-frame
stores and stops pending at **802B5D0**, LR8141B10. A separate missing-PAuth
input remains strict at8141ACC and retires0 words. No outer return is
reported.

## The earlier frame exists, at a different stack and CPU convention

The accepted ordinary caller chain is:

```
arm_vm_init image-offset calculation
8151294 BL 8141ACC             return8151298
8141ACC PACIBSP
8141AD0 SUB SP,SP,#70
8141AD4..8141AE4 STP           genuine outer saved registers
8141B0C BL 802B5D0             return8141B10, lck_grp_init
...
8141BE0 BL 814CA24             pmap_data_bootstrap
... strict7FC0C20              missing first physical-area backing
```

The original actor's saved actual pmap-entry CPU is in
`pmap-bootstrap-virtual/ancestor-asids-2048/pmap-initialize-target.json.gz`.
Its caller SP is **09B07E40**, outer base **09B07DD0**, saved FP/LR addresses
**09B07E30/09B07E38**. The accepted original prefix already wrote those
slots, then stopped inside data bootstrap. Its software profile7 treats
PAC as inactive/opaque, and its saved LR is the raw **FFFFFE0008151298**.
This is an existing component convention, not a native PAC observation.

The C actor has its own corresponding stores in
`pmap-bootstrap-virtual/C-v1/ancestor-asids-2048-own-raw-C.json.gz`.
`entry-origin.json` preserves the ten exact store receipts, their producer
PCs/addresses/values, and its own8151294 pending call. The own caller SP is
derived from its8141AE4 store address+10; its X0 comes from its own
`dynamic_memory_begin` call argument. X19..X26/X29/X30 come from that own
producer's register-spill receipts. This recovery uses no original target
register value, completed target frame or target memory.

The features component instead has independent mid-function SP
**0A907F00**. Its outer slots at SP+60 contain raw A5 bytes, and its parser
helpers use a separately declared active software PAuth profile8. Its stack
and software CPU convention differ from the actual caller's retained
frame. `midfunction-compatibility.json` records both actor SPs, the A5
bytes and the two conventions. Moving the original frame, changing SP at
the old blocked data-bootstrap endpoint, or applying parser keys to that
unproduced frame would not produce an actual pmap return.

## New, explicit producer input

The experiment therefore starts at the earliest actual pmap entry, using
the saved original entry on the original actor and the independently
recovered own entry on C. Both memories are reconstructed from their own
raw ancestor and own prior effects, ending **before** the original pmap
initializer's first store. No old guest or C scope executes again. The own
accepted spill receipts supply register origins; their completed bytes are
not installed as the new frame.

The missing-PAuth control stops before any entry instruction retires. The
software-active control explicitly declares the existing fixture PAuth
configuration in both raw input records. Each actor creates its own active
CPU and executes the original PACIBSP word `D503237F`, with its own
LR8151298 and SP09B07E40. Both obtain signed LR
**FF8CFE0008151298** and store it at09B07E38. No native key or hardware
profile is inferred.

Only actually sourced input registers are known: X0, X19..X26, X29/X30 and
SP. Other GPRs, NZCV and Q remain unknown on C; no instruction in this
prologue consumes them. Every consumed register is checked for knownness.
The original target retains its own full CPU; C compares its14 known GPRs
and SP at the pending call. The final known mask is `0x67F80107`; NZCV/Q
are carried as unknown, rather than fabricated from the original Frame.

The call has exact operands X0=`K+AB81948`, X1=`K+7059033`, X2=the actual
cold lock-group flags read at8141AF8. The pending call records PC8141B0C,
target802B5D0, return8141B10 and defined argument mask7. No callee result or
return is supplied. The earlier `pmap_initialize` implementation uses its
profile7 opaque helper frames, so it cannot complete this active frame
closure by being called as a successful service.

## Saved checks and version

`Q/pmap-bootstrap-frame` is a junction to
`G:/Hackergame/research/apple-research-results-20261212/pmap-bootstrap-frame`.
The two targets were saved before compiling C. C-v2 builds cleanly under
`gcc -std=c11 -O2 -Wall -Wextra -Werror -shared -fPIC`.

| Input | New original words | Ordered accesses | Applicable RAM | Boundary |
| --- | ---: | ---: | ---: | --- |
| entry PAuth unknown |0|0|512419B|8141ACC strict architecture |
| explicit software active entry |17|12|512507B|802B5D0 pending actual callee |

The12 accesses are11 stores/88 bytes and one4-byte flag read. Every new
store is compared, including all80 bytes of saved register pairs and the
8-byte zero slot, even though the accepted ancestors classified those
addresses as private stack. Old untouched private bytes retain their prior
exclusion. New accesses, applicable RAM, known CPU and active PAuth events
agree. The final C-v2 difference files are empty.

C-v1's initial comparison incorrectly required untouched old private frame
bytes in the missing-PAuth control to agree. Its failed result/difference
is preserved in C-v1. C-v2 includes every newly produced stack byte and
retains the established exclusion for untouched ancestor-private bytes.
Both saved target files are reused; no guest instruction is rerun for that
comparison correction.

```
/home/researcher/apple-research/.venv/bin/python \
  research/vm_bootstrap/pmap_bootstrap_frame_check.py --targets-only
/home/researcher/apple-research/.venv/bin/python \
  research/vm_bootstrap/pmap_bootstrap_frame_check.py --reference-name C-v2
```

## Next shortest dependency

The next executable closure is **lck_grp_init@802B5D0**, entered by the
actual8141B0C BL on this same active stack/CPU. Its active prologue, helper
saved registers/PAC and real returns must be preserved through8141B10.
The ordinary path then still requires the actual pmap_data_bootstrap
inventory/backing/CPU dependencies before it can reach8141BE4 and the
already implemented post-data algorithms on this same retained frame.
The hardware MMFR1 input at8141D70 remains strict. The outer
LDP/RETAB8141E58..8141E70 has not been admitted or jumped to.
