# Actual channel worker ISR registration

`runtime_channel_irq_reference` restores the target firmware's complete normal
`CISRManager` registration function at `27D88..27EA4`. Its input is the current
Bus and the original X0..X5, incoming LR and DAIF. It links alone: the existing
environment-hook timer/accounting algorithms are included under private export
names. Profile 1 is the existing serialized single-PE function-effects ABI.

The manager supplies a 32-bit line count at `+40` and a bank array at `+48`.
The signed source check precedes array access. Each bank has stride `2B08`, each
of its 32 entries stride `158`. An entry has free head `+120`, active head
`+128`, count `+130`, flags `+140`, and optional singleton callback/context at
`+148/+150`. X5 selects that singleton branch. Otherwise registration pops a
real free record, writes its context and callback selected by X4, increments
the count, and prepends it to the active list. An empty free list returns zero.

Both IRQ transitions execute the existing `94660/946C4` algorithms, including
actual conditional timer reads and accounting. Every Bus read, write and
architecture request remains strict. Invalid-source assertion and panic calls
stop at original `291A4/9F270` unless a real invocation implementation is
supplied; the private assertion vararg spill is not a C Bus output. No callback
is executed during this registration function.

## Actual same-reset continuation

The initial state is exclusively `ane-channel-worker/checkpoint.json.gz`,
already stopped at `27D88`. The six actual arguments are
`[2000684720,70,12458,2000679710,0,0]`, with incoming LR `11FA0`.
No additional RAM, architecture value, Device response or counter sample was
admitted. The target was saved before the independent comparisons.

The new original scope executes 179 instructions and returns to `11FA0`:

* Manager `2000684720`; source `70`; entry `2000683138`.
* Actual record `2000683228` moves from free to active; its identifier `31006`
  is the real X0 result. The next free record is `20006831F8`.
* Entry active count becomes 1; callback `12458` is stored at record `+10`,
  context `2000679710` at `+20`, and the alternate callback and next pointers
  become zero.
* DAIF returns to zero. The inherited finite counter ledger advances
  `191 -> 193`; no samples are appended.

Unicorn compares all 31 GPRs, 32 SIMD registers, SP, PC, NZCV, complete own RAM
and ordered writes against the new original target. Independent C's first run
passes all 45 ordered nonstack accesses, 6,342,320 nonstack RAM bytes, complete
architecture/bank/input/domain state, and unchanged Device state. Its API
compares function effects, X0 and return boundary; original private stack spills
and complete CPU return state are retained and checked by the raw oracle.
The empty/singleton/assertion branches are implemented from original words;
this new actual input covers free-record registration and both accounting
transitions.

Evidence root: `../../ane-channel-irq/`:

* `experiment.json`, `source.json`: hypothesis, inherited input and code window.
* `actual-IRQ-registration.json.gz`: complete initial/final snapshot and access
  stream; `original-checks.json`: 179-word full-CPU/RAM oracle PASS.
* `C.json.gz`, `C-checks.json`, `reference.so`, `build.log`: first C result and
  comparison PASS.
* `checkpoint.json.gz`: actual returned Frame/Bus at `11FA0`, for the next
  worker-ready component. Restore using
  `mmu_runtime_environment.restore_checkpoint(payload, artifact_root, directory)`.

Execution switches are `--targets-only`, `--oracle-only`, `--compare-only`.
Existing targets, original-check results and C execution results are cached;
the old worker prefix is never executed by this checker. The next worker-ready
business begins at `11FA0` in its separate component.
