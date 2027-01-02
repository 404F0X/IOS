# Current-reset IPIManager constructor

`runtime_ipi_manager_reference` supports the actual7CC8..7CE8 caller,
89D8 wrapper and28340 base constructor. The caller passes the configuration
pointer as an ABI input, executes real940B4(size50), reads its own byte1B8
and supplies the original `IPIManager` string atB4718. The common323C4/
registry/heap code and the now-published1E190/1E1C8 hooks execute on this
same Bus. Unknown original invokes remain strict.

28340 writes its base vptrD4AB0 and publishes5085E0. 89D8 writes derived
vptrD41F8 and object+40=501880000. The W3 comparison selects+48/+4C as
4000/10000 for nonzero, C000/8000 for zero. These are object property
stores, with no Device access. 7CE4 publishes configuration+110;7CE8 is
the natural next business boundary. The caller argument is not a fixed
configuration address. The function ABI covers X0 and all nonstack effects.

Pure Text windows are7CC8..7CE8,89D8..8A30,28340..28368, plus the already
implemented shared dependencies. B4718 is the name; D4AB0 andD41F8 are
vtable data. No constructor or successful allocation is supplied externally.

The unique checker consumes root-saved `runtime_ipi_manager_stages`, seeds
only the first initial RAM/Frame/bank and preserves subsequent original
targets as comparison evidence. It saves input and C output before checking
ordered nonstack accesses, full nonstack RAM, publication, architecture and
Device. Unknown external invocations are strict.

The root's actual979-word target reaches7CE8. The single new C execution
passed:132 ordered reads/82 canonical writes and6348464 nonstack RAM bytes,
complete architecture/input ledger/events/domain and unchanged Device.
The actual flag0 path allocates3 real objects, produces IPIManager2000679A48,
writes vptrD41F8,+40=501880000,+48=C000,+4C=8000, and publishes5085E0 and
configurationD9638+110=D9748. No new RAM/register value or late file admission
was required. The nonzero-flag alternative is implemented from the original
CSEL instructions, without a separate executed input in this result.

The original8A28 STP W9,W8 is one8-byte Native transaction and two ordered
4-byte C transactions. The comparison joins exactly those adjacent halves,
retaining their PC/data/order. This comparator correction consumed the
saved first C result using `--cached-reference`; C was not executed again.

Evidence: `Q/ane-mmu-runtime-ipi-manager/C/checks.json` and complete
`C-target.json.gz`. Command (existing WSL venv, repository cwd):

```text
python research/ane_ap_notify/mmu_runtime_ipi_manager_check.py
```

Further comparisons use `--cached-reference`. New guest/Unicorn/parent
replay and allocation-return/callee-write services are0.
