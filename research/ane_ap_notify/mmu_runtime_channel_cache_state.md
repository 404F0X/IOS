# Live cache-state producer and maintenance

The live writer of `D9D70` is the target's runtime cache initializer. `94AC0`
reads **CLIDR_EL1**, `94AC4` reads the two signed SIMD shifts at `B4120`, and
`94AF8 STR D0,[X19]` publishes two uint32 values at `D9D70` and `D9D74`:
`(CLIDR >> 24) & 7` (LoC) and `(CLIDR >> 27) & 7` (LoUU). The four zero
cold-file bytes at `D9D70` are the preceding DATA template, not this live
producer's output.

The actual startup order is DATA copy `94AB8 -> 95A0 -> 94ABC`, followed by
`94AC0..94C24` cache initialization, then VM/context/inventory, heap and
configuration initialization. The established main lineage subsequently
constructs its pools before the channel handshake. Existing source evidence
is in `mmu_runtime_data.md`, `mmu_runtime_cache.md`,
`mmu_runtime_cache_tail.md` and `mmu_runtime_configuration.md`; their accepted
experiments are reused as source evidence and were not executed again.

`runtime_channel_cache_state_reference` implements the original initializer
through its natural `94C24` boundary, using the existing `runtime_memory_fill`
for both descriptor clears. Target `958D0` selects CSSELR, performs ISB, reads
the selected CCSIDR bank twice, and writes actual sets/ways/line fields. The
original jump-table read at `94B4C` remains a Bus read. `94BA8` requires CTR;
`94BD0` requires the loader override at `DA91B`. The original uint32 MULs
compute capacity when that override is zero. Neither input has a default in
the C API.

The same API implements `95974`, `959AC`, `A53B8` and `93060`. It follows the
threshold branch into a rounded cache-line loop or a CLIDR/CCSIDR set/way
loop, issuing the actual CVAC/CIVAC/IVAC or CSW/CISW/ISW register operands.
The final DSB and the whole-cache initial DMB are explicit requests. Every
missing read, write or architecture request retains earlier effects and
stops at its original instruction address. A zero-stride nonterminating
line loop is preserved as an unsupported back-edge at `959FC`.

`runtime_channel_cache_prepared_reference(bus,buffer,length,return_pc,result)`
runs two explicit function-ABI stages on one Bus: initializer to `94C24`,
then `95974(buffer,length)`. It computes the table before consuming it.
Link `mmu_runtime_channel_cache_state.c` with `mmu_runtime_memory.c`.

The required architecture interface uses existing MRS=8, MSR=9, ISB=4 and
DSB=3. This new header declares DC=11 and DMB=12. For DC, PC identifies the
exact operation and the operand is the target register value. For DMB/DSB/
ISB the operand is zero and PC identifies the instruction. A callback must
explicitly accept a request; absence stops with status3. These finite
software request receipts do not supply hardware cache effects.

## New original-word and C results

`Q/ane-channel-cache-state/experiment.json` was written before execution.
All five original-word targets were saved before the first C execution.
`checks.json` reports `PASS_LIVE_CACHE_WRITER_AND_MAINTENANCE`, **821 new
retired target words**:

| New ABI | Words | Actual result |
| --- | ---: | --- |
| Missing CLIDR | 0 | Strict `94AC0`, raw MRS `D539003A` |
| Missing selected CCSIDR | 114 | Real table prefix published; strict `95904`, `D539000A` |
| Producer then missing line request | 221 | Real producer returns; strict CVAC `959E8`, operand `10020800` |
| Producer then finite line requests | 229 | One CVAC plus DSB, actual return `900000` |
| Producer then finite whole-cache requests | 257 | DMB, selected-bank read, one CSW, selector reset and DSB; actual return `900000` |

The chosen software profile is CLIDR=`09000004`, CCSIDR bank0=`2`,
CTR=`80040004`, with explicit loader override0. It produces guard1,
one-set/one-way/64B geometry, threshold64 and minimum D/I lines64. These
values are input parameters of independent software ABIs, not ANE register
observations. Missing-register and missing-DC cases preserve the exact
strict boundary. The ordinary original instructions run in Unicorn; each
privileged original word is bound to the explicitly declared strict
architecture interface. The checker compares complete nonstack RAM,
ordered reads/writes, all architecture inputs/selected banks/actions,
Device plans/transactions, DAIF, stop metadata and completed consumer return
value. It uses function ABI comparison rather than full intermediate CPU
register equivalence. Original targets retain complete GPR/SIMD Frames.

The five C cases passed on their first execution. Two compiler-only failures
are retained in `build-initial-failure.log` and `build-second-failure.log`;
neither executed C. Original targets and first C results are immutable
checker caches. Reproduction uses the existing WSL Python environment with
`mmu_runtime_channel_cache_state_check.py --cached-reference` to compare
saved results without executing targets or C again.

## Conditions for an ordered channel ancestor

The producer must precede the actual alignment getter: `94B94` writes the
maximum line field at **D9D7C**, and `95960` consumes that same word before
`2B874` publishes alignment `508710`. This new software profile produces
**64**, whereas the retained channel ancestor's explicit cold DATA
alignment was **8**. Consequently, that ancestor's saved alignment/consumer
trace cannot be transported unchanged over this producer. A future ordered
cache -> alignment -> pools -> callbacks -> host chain must execute the
affected alignment/consumer path on its new inputs, or prove their exact
independence. No such combined chain is claimed here.

Inheritance also requires this Bus's own declared CLIDR, selected CCSIDR
banks, CTR, loader override, descriptor storage and accepted architecture
actions. The C API admits no file DATA or storage automatically. Native
CLIDR/CCSIDR/CTR observations remain unavailable for this independent channel
Bus. Main native `88F4`, the retained `95978/D9D70` missing-read target and
the accepted 49,898-word channel ancestry remain preserved. This batch adds
no payload backing and imports no other Bus's RAM, CPU/PAC state or completed
cache output.
