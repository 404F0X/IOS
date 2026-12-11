# Independent finite-domain VAALE1IS reference

`mmu_tlbi.c` independently implements the bounded software-domain contract in
`mmu_tlbi.py`. `mmu_tlbi_check.py` first saves explicit component inputs and
complete Python target states, then builds and calls the C implementation.
The C translation matching, immediate eviction, pending requests, retirement,
DSB completion and ISB accounting are algorithms; they do not read the saved
Python outputs.

The operation follows the [Arm VAALE1IS description](https://www.df.lth.se/~getz/ARM/SysReg/AArch64-tlbi-vaale1is.html):
with 16 KiB granules operand bits 1:0 are ignored. A matching final translation
can be an L2 block or an L3 page. Invalidation covers every ASID and global
entry in the declared Inner Shareable PE membership, EL1&0, Non-secure regime.
Intermediate L1/L2 walk-cache entries remain. `global` in one fixture is an
explicit software annotation, retained through state/restore; this operation
does not filter it or decode a hardware nG bit.

Issue removes matching finite entries immediately and snapshots matching
already-started accesses. Requests remain pending. DSB ISH/SY preflight every
pending request and complete none while any such access remains active. After
retirement they complete the pending requests. ISHST records the outstanding
requests without completing them. ISB records completed and outstanding
sequence numbers. New translations/accesses begun after issue are distinct
from the saved old access identities.

Profiles are explicit software inputs: finite fixtures have PE0/PE1 members;
the isolated uncached case has no cached entries or accesses. Stable nonempty
string IDs are encoded as C integer tokens. C has capacities of 8 PEs,
64 entries, 64 accesses, 16 requests and 32 DSB/ISB records; these limits are
reference-component storage bounds. Host restore copies the complete profile,
entries, in-flight access snapshots, requests and barriers. Runtime objects,
page tables and RAM are not inputs to these fixtures.

## Result

`Q/ane-mmu-tlbi-component/checks.json` reports
`PASS_INDEPENDENT_FINITE_TLBI_DOMAIN`: 27 cases, 110 complete per-action
state/result/error comparisons, 45 expected rejected inputs or blocked
barriers, and four pending/completed host restores. Coverage includes multiple
PEs and ASIDs, a global annotation, outside-domain/regime/security retention,
all four low operand combinations, an L2 block boundary, L1/L2 intermediate
entries, multiple pending requests, atomic blocked barriers, post-issue
accesses, invalid profiles/geometries/IDs/operands and dirty uncached restore.

Inputs and `python-targets.json` were saved before the C build. The earlier
numeric-PE fixture mistake is preserved in `invalid-numeric-PE-*.json`; the
current API requires stable string PE identities. No runtime guest prefix was
executed. Unicorn does not expose the modeled TLB entries, so no Unicorn TLB
comparison is claimed. The root runtime's explicit closed single-PE uncached
profile and actual TLBI caller are checked separately.

Reproduce from the repository under the existing WSL environment:

```text
wsl -d Codex-AppleResearch -u researcher -- /home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/mmu_tlbi_check.py
```

The checker reuses saved Python targets. C compilation uses
`gcc -std=c11 -O2 -Wall -Wextra -Werror -shared -fPIC`; the exact command is in
`checks.json`, with compiler output in `build-reference.log`.

## Additional VMALLE1IS cases

`--only-vmall` selects four new inputs and stores their inputs, Python targets,
C results and check report under `Q/ane-mmu-tlbi-component/vmall/`. It does not
load or execute the original 27 VAALE cases. The independent `tlbi_vmall`
algorithm matches all VAs and ASIDs in the declared IS/EL1&0/NS domain,
including intermediate L1/L2 walk entries. It uses the same pending-request,
old-access retirement, DSB and ISB state machine. VMALL requests have
`all_VA=True`, `last_level=False`, and null operand/VA/extent.

The four cases compare 48 complete per-action states/results/errors against C,
including two expected blocked DSBs and four host restores. They cover widely
separated VAs (including the first and last low40 pages), all-ASID/global
entries, L2/L3 leaves and intermediate entries, outside-PE/EL2/S entries and
accesses, multiple old accesses blocking both ISH and SY, ISHST pending state,
VAALE followed by VMALL with distinct removal scopes, and the isolated uncached
profile. `vmall/checks.json` reports `PASS_INDEPENDENT_VMALL_DOMAIN`.

```text
wsl -d Codex-AppleResearch -u researcher -- /home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/mmu_tlbi_check.py --only-vmall
```

## Pending access identity reuse

An isolated counterexample exposed host ID reuse: retiring a pre-TLBI access
and beginning a new access with the same ID made the pending request mistake
the new access for the old one. `identity/before-fix.json` retains that result.
The bounded component now rejects reuse while a pending request references
the old identity; reuse is allowed after that request completes. Python and C
enforce the same rule. The runtime's uncached synchronous domain has no such
in-flight inputs.

`--only-identity` runs two new VAALE/VMALL cases, 28 complete state comparisons,
four expected rejections/blocked barriers and two host restores. The previous
31 component inputs and runtime prefixes are not rerun. The report is
`identity/checks.json`, status `PASS_PENDING_TLBI_ACCESS_IDENTITIES`.

Arm's [VMALLE1IS description](https://www.df.lth.se/~getz/ARM/SysReg/AArch64-tlbi-vmalle1is.html)
defines the all-VA operation. Both original Arm register descriptions are
retained under `Q/ane-mmu-runtime-tlbi/sources/`.
