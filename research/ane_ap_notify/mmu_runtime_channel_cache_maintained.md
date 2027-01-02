# Finite cache-request domain and real object continuation

`runtime_channel_cache_maintained_reference` wraps the established ordered
cache -> alignment -> three pools -> callbacks -> host/objects API. Its
guarded Bus admits one exact ordered maintenance-request sequence and
forwards every accepted operation to the caller's same Bus. All reads use
that Bus's existing input values. It supplies no CPU register value, RAM,
allocation result or physical cache effect.

The inherited explicit software profile still has CLIDR=`09000004`, selected
CCSIDR bank0=`2`, CTR=`80040004`. Real producers yield LoC1, capacity64,
64-byte line fields and published alignment64. These read inputs are unchanged.
The new software domain accepts exactly the previously validated one-level,
one-set, one-way request contract:

| Order | PC | Request | Actual operand |
| --- | --- | --- | --- |
| 1 | `93068` | DMB SY | 0 |
| 2 | `9306C` | Read CLIDR_EL1 | Raw MRS `D5390027`; reads existing CLIDR input |
| 3 | `930A8` | Write CSSELR_EL1 | 0 |
| 4 | `930AC` | ISB | 0 |
| 5 | `930B0` | Read CCSIDR_EL1 | Raw MRS `D5390004`; reads existing bank0 input |
| 6 | `93110` | DC CSW | 0, actual L1/set0/way0 operand |
| 7 | `93154` | Reset CSSELR_EL1 | 0 |
| 8 | `93158` | DSB SY | 0 |

The C wrapper validates kind, PC, operand and sequence before forwarding.
Unexpected DC/DMB/DSB requests, a different in-sequence operation, or missing
underlying acceptance stop strictly. It forwards the pre-existing producer
and DAIF interfaces outside this finite maintenance interval. The Python
original-word interface independently obtains the contract from the accepted
`ane-channel-cache-state/produced-whole-finite-requests-target.json.gz`;
it does not use expected C writes or final RAM.

## New result

`Q/ane-channel-cache-maintained/experiment.json` was written before execution.
`prefix-input-independence.json` establishes byte-identical initial RAM,
Device plan, DAIF, CLIDR/CTR/CCSIDR inputs and all21 previous architecture
receipts. None of the new request receivers is consumed by the inherited
prefix. Its50,107 retired original words are reused without executing them.
The original missing-DMB target remains at
`Q/ane-channel-cache-initialized/target-ordered-frame.json.gz`.

From the literal saved `93068` before-Frame, **59 new target words** accept
the exact eight requests, complete the original cache-maintenance return
through `61D0`, and resume the object record loop. The original target is
saved in `actual-maintenance-objects.json.gz` before C execution. The first
independent complete C execution starts from the initial pre-producer Bus,
actually executes all its producers and consumers, and passes comparison:

- **50,166** cumulative retained target words;
- **7,646** ordered nonstack read/write beats;
- complete **21,536B** nonstack RAM;
- all **29** architecture actions and selected-bank/request-domain state;
- Device plan/transactions, DAIF and precise strict stop.

`checks.json` reports `PASS_FINITE_CACHE_REQUESTS_AND_OBJECT_CONTINUATION`;
`C.json.gz` retains the first C result. Function-ABI/nonstack effects are
compared; complete original CPU Frames remain in the raw targets. No old
raw prefix or previous C case is executed again. The aggregate target is
`target.json.gz`; the new initial input is `input.json.gz`.

## Actual next boundary

Maintenance of the first64-byte software-backed record returns. The record
loop advances from **10020800** to **10020840**. Its next original
`3C0EC STP XZR,XZR,[X22,#8]` stops at missing address
**10020848**, width8, status2. The unavailable second record has received
no write. The object constructor remains at this real storage boundary.

The inherited first64B software ABI is the entire payload extent; this batch
adds zero payload bytes. The earlier completely unbacked `3C0EC` target is
also retained. Main native `88F4` and unknown native register observations
remain independent. The accepted architecture receipts describe a finite
software request domain, not measured hardware cache completion.

Link the new unit with `mmu_runtime_channel_cache_initialized.c` and its
existing dependencies; the exact unit list is in the new checker. Saved-only
comparison uses `mmu_runtime_channel_cache_maintained_check.py
--cached-reference`.
