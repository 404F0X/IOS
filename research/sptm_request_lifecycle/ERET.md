# ERET mode routing and the retained cL4 boundary

The target word at `SPTM_BASE+60bf0` is `d69f03e0` (`ERET`).
`eret.py` consumes the actual `SPSR_GL1/ELR_GL1` bank produced by the accepted
`60be0..60bec` return tail. The shared executor now follows the explicit
absolute destination returned by the architecture service.

The retained input has `SPSR_GL1=13c5`, `ELR_GL1=B+6093c`. Its original source
is the **explicit LAB register snapshot** in `check.py:56`; the subsequent
target save/restore functions preserve that input. It is not a captured
exception from a device or a value produced by the newer GENTER path.

The fixed [m1n1 ERET implementation](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.c#L1806-L1858)
routes SPTM's saved virtual EL1t/EL1h modes to cL4. `13c5 & 31 = 5` selects
that branch. The current checkpoint has no cL4 MMU, key, SP_EL1 or fetch
context. It therefore stops at the original ERET PC with
`NEED_CL4_MMU_KEYS_SP_AND_FETCH_CONTEXT`, preserving all state. The current
SPTM map is not installed as a cL4 map, and the saved mode is not rewritten
to manufacture a return to another world.

Two separate explicit architecture examples exercise virtual EL2t/EL2h:
`13c8` and `a00013c9`. They retain SPTM and `mmu_el20`, convert the physical
return mode to EL1t/EL1h, select the retained SP_EL0/SP_EL1, restore NZCV and
DAIF, and publish a new fetch epoch. Keys, translations, RAM and exception
registers are retained. These examples describe the supported architecture
service, not the retained request's missing source context.

Missing architecture input, unsupported modes, user translation changes,
unserialized cL4 entry, and incomplete maintenance stop before committing
the return. `host_locked` means m1n1's host serialization, not an SPRR lock.

New checks at `C:/Users/Color_Fox/apple-research-generated/20261210/sptm-eret/checks.json`
passed. They compare the complete ordinary Frame and RAM, SP-bank selection,
PSTATE, epochs and retained finite translation inventory. Independent C
matches both successful virtual-EL2 examples and the unchanged cL4 rejection.
The raw reference reads the unchanged ERET word and uses a separately written
pinned-m1n1 architecture hook. Unicorn does not implement GXF; that hook is
the reference for guarded routing, not a hardware GXF execution result.
The previous request and return-tail checks are reused without rerunning.

```sh
/home/researcher/apple-research/.venv/bin/python -B \
  -m research.sptm_request_lifecycle.eret_check --artifact-root "$P" \
  --output /mnt/c/Users/Color_Fox/apple-research-generated/20261210/sptm-eret
```

Next is the actual exception's saved-mode producer and its destination world
context. The existing request remains at ERET; no cL4 transition has executed.

A diff review found that the old generic SP validator rejected an unaligned
inactive SP_EL0 even when EL1h selects SP_EL1. ERET now validates the live
source binding and both stored uint64 values, and applies alignment only to
the selected destination SP. The new `--case inactive-sp` regression uses
SP_EL0=`B+c6003` and an aligned SP_EL1; raw-hook/full-Frame/RAM/C agree. Its
result is `inactive-sp-check.json`; the earlier passing cases were not rerun.
