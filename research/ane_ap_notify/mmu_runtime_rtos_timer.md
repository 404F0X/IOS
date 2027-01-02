# RTOSTimer and optional GPTimer0 initialization

Scope: this same-Bus configuration caller `7CE8 → 7D5C`. The original
`7D5C` starts the following platform business and is outside this component.
The reconstructed code is the target H16 ANE firmware, not an AP timer model.

Pure Text windows are `[7CE8,7D5C)`, `[904C,906C)` and `[3AD80,3AE14)`.
`3AE14` is the stored future callback, not code executed by this initializer.
The already implemented `940B4` allocator, `323C4` named-object registry,
tree hooks, IRQ control and timer/accounting algorithms execute on the same
Bus. No callback success, allocator result or hardware register is supplied.

The original first call has seven defined arguments:
`[object,B4723,0,64,3B9ACA00,0,1]`. `B4723..B472D` is the original
`RTOSTimer\0` cstring. Base `3AD80` stores period/frequency at `+40/+44`,
zeroes `+48/+60`, stores vptr `D5248` and publishes the master at `5087B8`.
The derived `904C` then stores vptr `D42B0`.

If the actual current `config+128` is nonzero, the caller constructs a second
object with `B472D..B4736` (`GPTimer0\0`) and argument6 zero. That base path
executes real `94660/946C4`, stores `[3AE14,self]` at `+90/+98`, clears `+A0`
and sets `+4C=F4240`. The caller publishes it through the pointer read from
`config+120` and performs the original subsequent reload/check. These paths
retain the original instructions' memory access PCs and store widths.

Strings and vtables are data; there are no inline literals or switch tables
in the three new Text windows. The initializer does not execute the future
timer callback or program a timer Device as an inferred side effect.

`mmu_runtime_rtos_timer.c` privately reuses the existing hooks/IRQ/timer source
under distinct exports. Link it with `mmu_runtime_object_registry.c`; a
separate hooks or timer module is unnecessary for this checker composition.
`runtime_rtos_timer_initialize` models the nonstack function ABI and X0/DAIF.

The checker consumes only saved new stage input and source metadata key
`runtime_rtos_timer_stages` (or explicit `--target` names). Before invoking C
it saves its declared input; immediately after C it saves `C-target.json.gz`.
`--cached-reference` compares that retained output without executing again.
The comparison includes all ordered nonstack accesses, complete nonstack RAM,
architecture bank/events/inputs/domain and Device state.

The one new actual case passed on its first C execution:
`Q/ane-mmu-runtime-rtos-timer/C/checks.json` and `C-target.json.gz`.
The saved original target executed 2100 words. C matched 285 ordered reads,
171 writes, 6348464 bytes of complete nonstack RAM, 15 architecture actions
and all architecture/Device state. It computed six real allocations.
Actual configuration `D9638+128` was one: both timers were constructed.
`5087B8=2000679930` publishes RTOSTimer; `config+120` points at `D93A8`,
where the caller publishes GPTimer0 `2000679818`. Counter position advanced
130→136, retaining 919 samples. No additional RAM or register input was added.
