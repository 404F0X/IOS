# Restricted retype: real dispatcher continuation

`sptm_restrict_tlb_cpu.c` joins the real `87B68 -> 8789C -> 86C4C`
calls on one recipient Bus. The public entry is
`vm_sptm_restrict_tlb_cpu_state_at_reference(bus, base, entry, input,
return_pc, profile, invoke, opaque, result, state)`; profile 8 uses actual
PACIBSP/RETAB actions and preserves the caller's unknown-register mask.
`result.stage` identifies retype (1), dispatcher (2), restrict epilogue (3),
outer retype continuation (4), and complete outer return (5).

## Observed boundary

`Q/sptm-retype-restrict-tlb-cpu/checks.json` records
`PASS_SPTM_RESTRICT_TLB_CPU`: **38 new original instructions**, with the
old 286-instruction checkpoint restored by complete fetch/read/VA-PA/RAM
proof. The independent C recomputes the prefix from its own raw input.
The comparison includes 123 ordered accesses, 85,768 mutable physical
bytes, all PAuth key values, 11 PAuth events, and every known GPR/SP/NZCV.
X4 remains unknown (`known_mask=0x7fffffef`). SIMD is preserved.

The original `8792C DSB ISHST` retires in the explicitly declared
single-PE, synchronous Normal-RAM software domain. The actual call at
`87944` enters `86C4C`, executes the real `8C08C` metadata lookup, then
stops at **`86C78 LDRB W8,[X0,#2]`**. The missing byte is physical
`0x3008667FB2`: the root page-table frame's metadata kind. The raw fixture
contains metadata for the target page and its leaf table, but does not
produce this root-frame metadata. The lookup uses the real root from
`5BB30`, physical bounds from `5BB40/5BB48`, and metadata base `594E0`.
The metadata-kind writer already represented at `87544` in
`sptm_boot_allocate.c` is an upstream producer to connect; its output must
come from that allocation path rather than a checkpoint patch.

The nested dispatcher, restrict, and outer retype frames remain present
and match in full RAM. `TLBI_issued=0`, `restrict_returned=0`, and
`outer_returned=0`. The implemented later epilogues have not been reached
by this input. The helper return at `879B0 -> 87C34` and outer return at
`87D74 -> caller` are separate transitions.

## Architecture contract

The new `restrict_tlb_post_domain` admits only the actual `8792C`,
`87994`, and `87998` barrier words and executes them on the same live CPU.
The existing independently probed TLBI provider accepts only
`D50883E9` at `86EE0` with its explicit UC_TLB_CPU context. Other TLBI
encodings remain strict. Native hardware completion remains unknown.

## Reproduction and evidence

Use WSL `Codex-AppleResearch`, user `researcher`, repository working
directory and `/home/researcher/apple-research/.venv/bin/python`:

```text
python -u -B research/vm_bootstrap/sptm_restrict_tlb_cpu_check.py --targets-only
python -u -B research/vm_bootstrap/sptm_restrict_tlb_cpu_check.py
```

New results are in the G-backed `Q/sptm-retype-restrict-tlb-cpu`:
`input.json.gz`, `prefix-read-proof.json`, `target.json.gz`, `source.json`,
`C-v1/C.json.gz`, `C-v1/difference.json`, `C-v1/build.json`, and
`checks.json`. The original target was saved before the independent C
run. Existing 286/612/316-instruction guest scopes were not rerun.
