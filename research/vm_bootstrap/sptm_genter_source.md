# Optional pinned-source GENTER

`GenterSource(source: SourceSPRR, out: Path)` attaches a side library to the
supplied live software SourceSPRR handle. It creates no CPU or RuntimeArchInputs
bank and assigns no completed source fields. Original structs and helpers come
from the pinned `sptm_entry_sprr_source.emit_c(gxf_stored=True)` output. The sole
existing stub replacement is exact and local to the generated side library.
The added original bodies are `hv_sprr_switch_tables`, `hv_sprr_switch_world`
and `hv_gxf_genter`; `sprr_switch_mmu` retains an explicit dependency stop.

```python
from sptm_genter_source import GenterSource, genter_abi

abi = genter_abi(actual_GENTER_PC, actual_word)
extension = GenterSource(existing_source, output / "genter-source")
result = extension.call(existing_runtime, spsr=actual_spsr, elr=abi["elr"],
                        sp_el1=actual_SP_EL1, immediate=abi["immediate"])
```

The raw target word `0x00201420` has immediate zero. Pinned
`proxyclient_m1n1_hv_sprr.py:312,326..327,348..349` replaces it with
`HVC #0x1420` (`0xD4028402`). `src_hv_hv_exc.c:630..633` explicitly preserves
the HVC exception ELR past the instruction. Original dispatch at
`src_hv_hv_sprr.c:1998..2001` extracts the low four immediate bits, and
`:1364..1371` saves the supplied exception-frame ELR unchanged. Therefore the
`call(elr=...)` argument is **original opcode PC + 4**; the method adds nothing.

`call` returns `completed`, `pending`, `events`, `frame={spsr,elr,sp_el1}` and
`state`. Completion is the original source body returning after every required
callback succeeds. `state()` contains no actor/path/handle keys and retains
`native_context="unknown"`. `active_mmu` identifies the selected software MMU;
`current_shadows_present=[bool(cur[0]),bool(cur[1])]` exposes only occupancy,
and `gxf_stored` exposes the actual ENTER/ABORT fields. Source fields and partial exception-frame changes
survive a missing dependency; the existing owner becomes terminal, consistently
with SourceSPRR's other unresumable C calls. No retry restarts a partial call.

The same-`mmu_el20`, empty-`cur[]`, SPRR-enabled path executes the original four
table-switch sysops, then `sprr_update_pac`'s actual `SYS_SCTLR_EL12` read/write
and ISB. MMU-off does not skip these events. Empty shadows avoid TTBR writes;
the different-MMU branch stops at `sprr_switch_mmu:different-source-MMU`.
Existing MMU-on shadow construction and allocator dependencies remain explicit.
The generated bridge provides only a constant-mask `FIELD_PREP` operator and a
temporary `exc_info`; all extracted source bodies remain unchanged.

Run only the new direct software-cold scope:

```text
python -B research/vm_bootstrap/sptm_genter_source_check.py
```

Artifacts default to `Q/sptm-genter-source`: generated source/build/extraction
receipts under `extension`, original results in `source-original.json`, and
assertions in `checks.json`. The checker prepares independent explicit cold
fixtures through original SPRR/GXF producers, checks the frame/link/SP/context,
requires real callbacks, and preserves native unknown. It executes no guest
instructions. The root continuation owns accepting sysops on its retained CPU
and projecting the resulting frame; source-host roots remain in their own bank.

The new direct scope passed all 34 assertions. The side library compiled with
`-Wall -Wextra -Werror`; successful calls produced all seven original callbacks,
and omitted ordering/PAC inputs stopped with their actual partial frames.
