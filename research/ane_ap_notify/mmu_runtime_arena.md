# Original runtime arena clear

This resumes the completed ZVA machine at its exact pending `0x93560` STNP.
The original caller defines the requested range: `9604 ADR X19,0xf8000`,
`9608 ADRP X8,0x4b8000`, `9614 ADD X8,#0`, and `961c SUB X20,X8,X19`.
The target Mach-O independently declares precisely this range as writable
`__DATA,_rtk_page_tables`, address `0xf8000`, size `0x3c0000`.

All 240 actual 16 KiB translations are writable in the retained original
tables. The first leaf is `0x00600000000f8403`, the final leaf is
`0x00600000004b4403`; AP bit 7 is clear. Current CodeBase=DataDelta=0 gives
physical backing `[0xf8000,0x4b8000)`. This is disjoint from executable text
`[0,0xd4000)`, the retained stack `[0xdaa70,0xeaa70)`, bootstrap page tables
`[0xf0000,0xf8000)`, and BSS `[0x4b8180,0x50c0d0)`. It ends at the start of
`_fwinfo`, before `_rtk_boot_l1` and BSS. `range-provenance.json` records each
three-level table chain, physical address, section, original caller and ranges.

The component admits exactly these missing bytes as CC-poisoned raw storage.
This is an explicit software backing ABI, with no initial zero bytes and no
firmware file-template import. Original memset instructions produce the
content. The parent's explicit non-native DCZID_EL0=4 / DZP=0 / permitted EL1
profile, MIDR/MPIDR provenance, unpatched patchbay, tables and stack are retained.
DC writes use the established per-byte physical walk and permission checks;
only contiguous trace records are compacted to control trace memory use.

Actual result (`Q/ane-mmu-runtime-arena/checks.json`):

- **245773 new original instructions**, including **61438 actual DC ZVA**;
  one additional fetch belongs to the unretired final faulting instruction.
- All **3932160 arena bytes** become zero through the original memset.
  The original `9628..9630` caller then invokes `95974` cache maintenance.
- Unicorn executes the original DC instructions with observed DCZID=4,
  EL1 and model MAX=3. It compares all GPR/SIMD/SP/PC/NZCV, full physical RAM
  and ordered committed write bytes. Only its instruction budget increases
  to 1M for this larger loop.
- Independent C compares the entire arena, all physical RAM and complete
  GPR/SP/PC/NZCV state. The already established C walker checks 480 new
  writable arena-page endpoints against the original target tables.
- Parent guest instructions replayed: **0**. Original stack, 32 KiB bootstrap
  tables and completed BSS remain byte-identical; CPU state and MMIO inputs
  gain no default values.

The next strict Frame is **PC `0x95978`, word `c81f2218`, error 1,
address `0xd9d70`** (`LDR W8` in the original cache-maintenance guard).
That address belongs to writable `__DATA,__data`; its image template contains
four zero bytes, recorded separately as a template. Its runtime value is not
available in this retained machine. No template is supplied as live cache
configuration. The subsequent context-field producers and runtime heap entry
remain beyond this boundary.

Reproduce from IOS with the existing WSL venv:

```text
wsl -d Codex-AppleResearch -u researcher -- /home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/mmu_runtime_arena.py
wsl -d Codex-AppleResearch -u researcher -- /home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/mmu_runtime_arena_check.py
```

The Native target is stored first as `actual-arena-clear-target.json.gz`.
`raw-arena-backing-admitted.json.gz` preserves the input Frame and poison;
`original-oracle.json` caches the completed new original-word comparison.
The checker consumes saved targets/cache. C builds with
`gcc -std=c11 -O2 -Wall -Wextra -Werror -shared -fPIC` and links the existing
`mmu_runtime_boot.c` walker. Detailed output is in `independent-checks.json`.

`restore_checkpoint(payload, artifact_root, directory, stage=None)` returns
`(saved,bus,architecture,frame,native)` without executing guest instructions.
The default restores the exact `0x95978` missing-input Frame; stage names
`raw-arena-backing-admitted` and `actual-arena-clear-target` recover either
saved boundary, preserving the same physical RAM layout and architecture.
