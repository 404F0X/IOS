# Actual CPU-local VAALE1IS capability probe

Result: `Q/sptm-tlbi-cpu-probe/result.json` is
**PASS_OBSERVABLE_LOCAL_TLBI**, using installed Unicorn2.1.4, ARM64 MAX,
`UC_TLB_CPU`. The complete raw code, initial physical pages, register inputs,
API source introspection, ordered physical accesses and fault are retained.
No existing guest, C suite or device was replayed. There is no software flush,
`ctl_flush_tlb`, high-VA alias, or host memory update during guest execution.

## Actual observations

One uninterrupted `emu_start` executes the new raw16-word program. Three-level
16KiB tables use39-bit low VA, Normal WBWA memory and explicit EL1h/SCR.RW/
HCR.RW inputs. VA0x40000000 initially maps PA0x300000; PA0x304000 is the new page.
The table's leaf changes through real guest STR instructions.

| Point | Physical read/write | Value |
| --- | --- | --- |
| Initial LDR X0 | Read PA0x300000 |0x123456789ABCDEF0|
| Guest changes leaf to PA0x304000; DSB ISHST; LDR X4 before TLBI | Read old PA0x300000 |0x123456789ABCDEF0|
| Real D50883E9 (`TLBI VAALE1IS,X9`), DSB ISH, ISB; LDR X6 | Read new PA0x304000 |0xFEDCBA9876543210|
| Guest changes same leaf to EL1 read-only; DSB ISHST; control STR before TLBI | Write PA0x304000 |0x1111222233334444|
| Same real TLBI, DSB ISH, ISB; forbidden STR | Interrupt4 at PC0x10003C; no write |PA2 retains control value|

Both TLBI instructions retire: subsequent actual instructions are observed.
X9=VA>>12=0x40000, including for the16KiB translation granule. The stale address
and stale RW permission controls distinguish invalidation from a backend that
simply walks the newest leaf on every access. Six ordered memory accesses were
observed; the forbidden store emits none. Fifteen instructions retire and the
sixteenth reaches the CPU exception. The backend leaves ESR_EL1/FAR_EL1/ELR_EL1
zero in this intercepted exception; the probe does not manufacture syndrome or
claim complete architectural exception-entry behavior.

## Integration decision

It is worth adding an **actual CPU-local action20 provider** for this opcode
within the explicit same-PE synchronous software memory domain. It should issue
the original word on the existing live CPU/TLB after its own pending guest
writes; a replacement fresh CPU or software flush would lose this causality.
The result covers this instruction's observed local address/permission cache
invalidation. Other PEs, DMA observers, and native Apple hardware completion
remain outside the experiment; the native/default domain remains unknown.

The first preparatory input used36-bit VA with three table levels, an incorrect
fixture geometry, and reached no valid guest trace before an empty-trace logger
error. That input is retained as `input-36bit-three-level-mismatch.json`.
The logger now handles empty trace, and the valid39-bit run is saved once in
`input.json`/`result.json`; no passed original scope was rerun.

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_tlbi_cpu_probe.py
```

A saved result is read without executing the CPU again.
