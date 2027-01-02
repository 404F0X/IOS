# Same-machine DC ZVA and BSS completion

The saved `mmu_runtime_bss` machine resumes at original PC `0x93588`, word
`23740bd5` (`DC ZVA,X3`). The new input is explicitly **non-native**:
`--dczid-el0 0x4 --zva-el1 allow`, meaning BS=4, 64-byte blocks, DZP=0,
and an EL1 function profile permitting this operation. Neither argument has a
default. The native, unknown-profile Frame remains in
`Q/ane-mmu-runtime-bss/checkpoint.json.gz`.

The original `93588..935b0` loop finishes the first clear. Its actual caller
`95e8..9600` performs the second BSS clear; the following `9604..9624` call
requests the runtime arena. The complete 343888-byte BSS at
`[0x4b8180,0x50c0d0)` becomes zero through target stores and DC instructions.
The first 64 bytes were already produced by the parent; this continuation
produces the remaining 343824 bytes. It supplies no additional RAM backing.

Native computes block size as `4 << (DCZID_EL0 & 15)`, aligns the operand,
and independently translates every byte through this machine's original
tables, checking writable PTEs and existing physical backing. The resulting
bytes are architectural writes attributed to the actual DC PC. Missing,
forbidden, or unsupported profile inputs stop before producing bytes.

The independent Unicorn oracle executes the original DC ZVA instruction;
its architecture callback records the instruction without clearing memory.
Unicorn's real memory callbacks supply the zero writes, with repeated helper
probes of the same byte normalized within one DC instruction. Unicorn 2.1.4
reports DCZID_EL0=4 and EL1: the initial profile probe uses model 2, and the
existing original-word oracle uses `UC_CPU_ARM64_MAX` (model 3). Both report
the explicitly requested block geometry. A different requested geometry is
rejected rather than imposed on Unicorn.

Results in `Q/ane-mmu-runtime-zva/`:

- 43042 new original instructions, including 10744 real DC ZVA instructions;
  the final unretired instruction adds one fetch (43043 fetches).
- Unicorn compares every GPR, SIMD register, SP, PC, NZCV, the full physical
  RAM image and the ordered committed write bytes.
- The independent C implementation models both clears, their tail stores,
  the subsequent caller registers, and saved LR. It compares all 343888 BSS
  bytes, all physical RAM and every GPR/NZCV.
- The original 32 KiB tables stay intact. The original stack changes through
  the caller's saved LR. CPU values, MMIO input and unpatched patchbay retain
  their parent provenance. Parent/classifier guest replay counts are zero.

The next strict Frame is **PC `0x93560`, error 1, address `0xf8000`**: the
first STNP in the third memset lacks physical backing for the requested
`[0xf8000,0x4b8000)` runtime arena (0x3c0000 bytes). Its Mach-O declaration
and any file template must be handled separately; this batch admits neither.
The future bootstrap-context storage was cleared as part of BSS, but its
field producers and the runtime heap entry have not executed.

Run from the IOS repository with the existing WSL venv:

```text
wsl -d Codex-AppleResearch -u researcher -- /home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/mmu_runtime_zva.py --dczid-el0 0x4 --zva-el1 allow
wsl -d Codex-AppleResearch -u researcher -- /home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/mmu_runtime_zva_check.py
```

The target is saved before checks in `actual-ZVA-BSS-target.json.gz`.
`original-oracle.json` caches the completed new original-word comparison;
checker corrections read this target/cache and do not repeat the Native
execution. `checks.json`, `independent-checks.json`, `source.json`, original
PCs and the generated map retain the concrete output and source words.

`restore_checkpoint(payload, artifact_root, directory, stage=None)` returns
`(saved, bus, architecture, frame, native)` with the original physical layout,
all RAM, original stack, tables and explicit input provenance, without guest
execution. The default restores the new `0x93560` missing-backing boundary;
`stage='actual-ZVA-BSS-target'` restores the same saved target directly.
