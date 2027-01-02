# Original masked range handlers on the existing Source CPU

`sptm_entry_sprr_source.py` now exposes the pinned m1n1
`1c6e5d8914628250709350418546f6bdc426f8cd` range-register handlers on an
existing `SourceSPRR.handle`. The implementation extracts the original
`VREG_MASKED_ALIAS`/`VREG_MASKED` macro definitions (`hv_sprr.c:1429..1437`)
and the complete contiguous original cases (`1673..1724`). The generated
switch uses those unmodified macro bodies. Python selects a register name
and passes the same CPU pointer to C; it stores no range bank and performs no
masking of implementation results.

The opt-in build contains 24 direct cases (12 EL1 and 12 separate EL12
slots), plus the 14 aliases actually defined by the source. Command numbers
1..7 and the default `SourceSPRR.state()` shape are unchanged.
`build(..., masked_ranges=False)` remains the default. Existing libraries
and historical source snapshots are retained.

## Same-handle API

```python
from sptm_entry_sprr_source import build

# New output/version only. The source adapter includes the original macros.
library = build(new_output, masked_ranges=True)

# Existing Source and host from the still-live entry/main continuation.
source = ctx['domain'].source
host = ctx['domain'].host
source.enable_masked(library)

written = source.call('guest_masked', host,
                      register='CTRR_C_LWR_EL1', value=operand)
readback = source.call('guest_masked', host,
                       register='CTRR_C_LWR_EL1', is_read=True)
ranges = source.range_state(host, include_aliases=True, include_el12=True)
```

`enable_masked(library=None)` may use a new library already loaded by the
Source, or attach the new extension to a handle allocated by a historical
adapter. It never calls `adapter_new`, `adapter_cold` or copies CPU state.
Both libraries use the same pinned struct/enum declarations. Before enabling,
the extension checks the existing MMU pointer's position and reads the old
MMU/shadow/exception getters through both libraries to validate the ABI.

`call('guest_masked', ...)` returns the normal source result plus explicit
`range_access` metadata: register, original enum ID, actual shadow enum ID,
handle and C slot address. Without `enable_masked`, this operation returns
`SOURCE_MASKED_CASES_NOT_ENABLED`. Existing native-context and terminal-source
guards apply first.

`range_state(runtime=None, *, include_aliases=False, include_el12=False)` is
an explicit read through the original handlers. It does not alter ordinary
`state()` output, even after enabling. The default reads the 12 EL1 slots;
the two flags select the 14 original aliases and 12 separate EL12 slots.
`masked_info(name)` exposes compiled enum/slot metadata, and
`CTRR_EL1_REGISTERS` lists the twelve target MSRs in target order.

The standard PAuth/translation CPU is `ctx['domain'].cpu`. These operations
mutate the distinct original source CPU's vendor-shadow array on
`ctx['domain'].source`, using the existing `.host` callback object when
supplied.

## New source-only executable evidence

`Q/sptm-ctrr-cold-source/checks.json` reports `PASS_CTRR_COLD_SOURCE`:

- One Source object is allocated by the historical original adapter and
  initialized through original `sprr_init_cpu`.
- Its same handle `1048317408` is retained before attach, throughout all
  writes/readbacks, and at the end; the extension creates zero Source objects.
- Twelve EL1 operands, including zero, all-ones/high-bit patterns and
  nonzero low bits, are written through the original cases.
- All twelve canonical readbacks, fourteen source aliases and twelve
  independent EL12 slots match independent expected fields. One additional
  alias write is observed through the same canonical C field.
- Actual C slot memory is recorded after each write. Aliases identify the
  same C addresses as their canonical slot. The shadow array starts at
  `1048318240`, offset 832 inside the same 2968-byte original CPU.
- The old default state is byte-for-byte equal before/after these new
  range-only operations. No host operation is requested. No old test or
  SPTM guest word is executed.

The actual original-source results were saved in `source-original.json`
before independent comparisons. `independent-expected.json` records numeric
page-floor expectations and the full compiled case/alias mapping. These
expectations are test assertions; the implementation executes the original
macros. `masked-v1` preserves the generated C, source-extraction receipt,
generator snapshot, pinned auxiliary source inputs, successful `-Werror`
compiler output and `source_adapter.so`.

The first metadata attempt requested extended-key getters from the oldest
historical library, which lacks that export. It stopped before enabling or
executing a masked handler. `adapter-metadata-failure.json` retains this
failure; the successful case uses the original default state surface.

The result directory is a Q-to-G junction:
`G:/Hackergame/research/apple-research-results-20261212/sptm-ctrr-cold-source`.
Reproduction from IOS in the existing WSL environment:

```text
python -u -B research/vm_bootstrap/sptm_ctrr_cold_source_check.py
```

Saved source results/checks are reused. `--offline` only compares the saved
source result. A changed adapter generator requires a new output version.

## Exact target case mapping

| Target PC | Original name | Original enum ID |
| --- | --- | ---: |
| 766C0 | CTRR_C_LWR_EL1 | 129 |
| 766C8 | CTRR_C_UPR_EL1 | 132 |
| 766D0 | CTRR_D_LWR_EL1 | 138 |
| 766D8 | CTRR_D_UPR_EL1 | 142 |
| 766E0 | CTXR_A_LWR_EL1 | 150 |
| 766E8 | CTXR_A_UPR_EL1 | 153 |
| 766F0 | CTXR_B_LWR_EL1 | 159 |
| 766F8 | CTXR_B_UPR_EL1 | 162 |
| 76700 | CTXR_C_LWR_EL1 | 168 |
| 76708 | CTXR_C_UPR_EL1 | 171 |
| 76710 | CTXR_D_LWR_EL1 | 177 |
| 76718 | CTXR_D_UPR_EL1 | 180 |

The EL2 D aliases are IDs `140->138` and `144->142`. The twelve ACC aliases
are `131->129`, `134->132`, `141->138`, `145->142`, `152->150`, `155->153`,
`161->159`, `164->162`, `170->168`, `173->171`, `179->177`, `182->180`.
EL12 slots retain their own original enum/array entries. The complete mapping
also records the original `apple_regs.json` encoding for every exposed case.

Default native protection semantics remain unknown and strict. These
original m1n1 handlers implement masked shadow storage/readback and the
source's documented approximate aliases. Apple locking, write-once behavior,
memory/fetch protection, cluster broadcast and DMA enforcement remain unknown.
