# SPTM bzero Bus bridge

`vm_sptm_bzero_reference` implements the actual destination/count ABI and
the zero-writing paths of `6B9E0`, with the `6DCB4` and `6DCBC` entry veneers.
Nineteen fresh cases pass the original-word comparison: **9,593 new original
instructions**, exact public access order, complete declared RAM including
guards, strict state, DC ZVA events, pending dependency, and return value.

Addresses below use `S=0xfffffff027000000`. `bind(k)` reads the actual
`sptm.t8132.release.im4p.payload` through the existing firmware image reader;
`Q/sptm-bzero/source.json` retains byte proofs and the 91 bound words in
`6B9E0..6BB28` and `6DCB4..6DCD8`. The neighboring memset entry at `6BA50`
shares code bytes but is outside the supported entry ABI.

## Entry, memory, and CPU contract

- `6DCB4` is `BTI C`; **`6DCB8` tail-branches to `6B9E0`**, preserving LR.
  It does not call another wrapper first. Inputs are `x0=destination` and
  `x1=byte length`. The successful return value is the original destination.
- `6DCBC` additionally requires unsigned `x1<=x2`. A failed comparison
  preserves the real `B.HI 6DCC4 -> 6DCD8` dependency and incoming LR.
  The subsequent LR bit test/BRK is retained as a strict architecture
  boundary; the current checked-veneer cases use a declared valid raw LR.
- Lengths below 64 write 8-byte words at `6BB04`, then bytes at `6BB18`.
- Lengths `64..0x7fff` write the first 64 bytes at `6BAC0/6BAC4`, aligned
  64-byte middle groups at `6BAE0/6BAE4`, and the final 64 bytes at
  `6BAF8/6BAFC`. Header/tail overlap and unaligned destinations are preserved.
- Lengths at least `0x8000` write the first 64 bytes at `6BA04/6BA08`, execute
  DC ZVA for aligned middle groups at `6BA24`, and write the final 64 bytes
  at `6BA38/6BA3C`. STP/STNP vector writes expose ordered 8-byte Bus beats.

Profile 7 declares inactive pointer authentication. The original oracle
executes `PACIBSP` and `RETAB` as actual Unicorn MAX instructions with the
four SCTLR PA enable bits checked clear. There is no stack-memory dependency
inside this closure. Profile 7 does not supply DC ZVA permission.

Bus action **10** receives the actual DC ZVA operand, not its instruction
word. The Bus callback owns CPU permission and the 64-byte backing check:

```text
unknown CPU:           return 0, output=0
known CPU, missing64B: return 0, output=2
known CPU, backed64B:  perform the64B zero write and record the DC event;
                      return 1
```

Unknown CPU stops with status3 at `6BA24`, raw word `0xd50b7423`, width0.
Missing backing stops with status2 at `6BA24`, aligned operand, width64.
The original known-CPU fixture explicitly declares DCZID_EL0=4, EL1 ZVA
allowed, and `native_observation=false`; the oracle checks DCZID/EL and
executes the actual DC instruction. Neither bridge nor fixture silently
accepts an absent CPU declaration. Successful DC actions increment
`result.actions`; the callback supplies their actual memory writes.

For comparison, each successful DC action records:

```text
{kind: "dc_zva", pc:S+6BA24, word:0xd50b7423,
 operand:<actual>, aligned:<actual&~63>, bytes:64}
```

Its zero writes are logged once per byte in ascending order, matching the
existing boot-allocator original oracle's normalization of Unicorn DC writes.
Unknown CPU and missing backing record no successful DC event or write.

## Reusable Python/C entry points

`sptm_bzero.h` supplies the fixed public C ABI/result. The bridge has no
additional C link dependency. `sptm_bzero_check.py` exports:

- `Result`, `bind(k=None) -> (words, decoded, source)`.
- `declare_inputs(k,c)`: adds no global, memory, CPU, or finished output.
- `abi(c, dest=..., length=..., entry=..., bound=None, sp=None,
  return_pc=..., frame=None)`: declares registers and explicit `stop_pc`.
- `fixture(k=None, dest=..., length=40000, entry=..., bound=None, cpu=True)`:
  fresh A5 destination and 16-byte guards. `cpu=False` leaves CPU unknown.
- `original(c,w,d)`: reuses the existing 50k-step boot-allocator raw oracle
  and DC ZVA hook, adding explicit `stop_pc` and actual inactive-PA execution.
- `reference(lib,c)`: an independent recipient Bus with the same action10
  policy; it accepts no callee-success services or old target RAM.

The workspace caller can pass its existing Bus directly to the C bridge at
`S+6DCB4`, with actual `x0/x1`, unchanged SP, actual LR `S+738F4`, and profile7.
The caller's Bus must explicitly decide whether its CPU declaration permits
action10. Raw destination bytes remain caller inputs.

## New results

`Q/sptm-bzero/experiment.json` was written before execution, all targets were
saved before the C implementation, and no prior scope was rerun.

| Cases | Original result |
| --- | --- |
| Length0,1,7,8,9,63 | Exact small/zero length writes and returns |
| Length64,65 unaligned3,127 | Exact overlapping vector writes and returns |
| Length32767 | Vector path; no DC action |
| Length32768 | DC path; 510 actual DC actions |
| Length32769 unaligned3 | DC path; 511 actual DC actions |
| Workspace40000 | Return after 623 actual DC actions |
| Workspace40000, unknown CPU | Strict3 at6BA24 after actual header writes |
| Workspace40000, one missing DC byte | Strict2 at6BA24, full64B requirement |
| Small7, missing final byte | Strict2 at6BB18, width1, prior bytes preserved |
| Vector65, missing final byte | Strict2 at6BAFC, width8, prior beats preserved |
| Checked veneer63/bound64 | Real checked veneer and return |
| Checked veneer65/bound64 | Real external6DCD8 dependency before any zero |

Full results: `Q/sptm-bzero/checks.json` and `C/checks.json`. The first
comparison exposed the shared oracle's conditional-branch callsite metadata:
it used `LR-4` for B.HI. The saved trace identifies `6DCC4`, so comparison now
uses that real branch PC. The initial failure remains in
`C/unqualified-callsite-checks.json` and `C/unqualified-callsite-difference.json`.
This metadata correction reused every saved target and C result.

Commands, from R inside the existing WSL venv:

```text
python -u -B research/vm_bootstrap/sptm_bzero_check.py --targets-only
python -u -B research/vm_bootstrap/sptm_bzero_check.py
```

Remaining boundary: the checked-veneer error handler at `6DCD8` is a real
dependency; active PA and native CPU/DC permissions require their own inputs.
