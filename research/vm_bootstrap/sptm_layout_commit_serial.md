# Live descriptor commit in the serial RAM domain

`sptm_layout_commit_serial_check.py` continues the source-workspace layout
recipient from its original strict88208 snapshot to89094. The existing
`sptm_boot_layout_commit.c` and table/leaf C run unchanged. All three
descriptors commit, requesting18 pages, before the active outer layout
reaches its region-building call.

The architecture input is the existing `sptm_boot_barriers.PROFILE`: one
processing element, synchronous Normal RAM, no device/DMA/asynchronous
observer and an unchanged bound-code fetch context. Only relocated88208
DMB ISH and8820C ISB SY are admitted. Their event counters derive from
each execution's own prior ordered accesses and writes. This model is
selected by `leaf_commit_barrier_domain`; the ancestor's separate
`barrier_domain` remains its original input. Native hardware completion
is outside this explicit software domain.

`Q/sptm-layout-commit-serial-isolated/audit-v2/checks.json` is
`PASS_LAYOUT_COMMIT_SERIAL_DOMAIN`:2805 additional original words,
295098 total,645147 ordered accesses,902312 bytes of mutable physical
overlays and4973 real PAuth instructions match. All three DMB/ISB pairs,
their committed-access/write counters and order/fetch epochs match.
All VA/PA paths, complete private RAM, PAuth keys and defined CPU match.
The final known mask is7FF80101; the outer88770 frame remains active.

## Preserved adapter failures

The first output directory, `Q/sptm-layout-commit-serial`, preserves the
successful original suffix and the C pre-main rejection caused by a
configuration-key collision. The isolated directory retains the original
ancestor profile and uses the independent leaf-profile key. The original
suffix has identical parent memory/CPU, bound words and leaf-domain inputs,
so it is reused with `original-reuse.json`; those2805 words execute once.

The first comparison in the isolated directory matched every RAM, access,
key and known-CPU field. Its original logger reused the generic PAuth
`event` local for a barrier: the common post-step appended the same event
again and added an unrelated X17 `value`. The raw `target.json.gz` and
failed `C-v1/checks.json` remain intact. `event-normalization.json` records
the six identical duplicate pairs and confirms each corrected site count
against the original instruction trace. `target-architecture.json.gz`
changes only those log entries. The corrected logger uses `barrier_event`.

`audit-v2` compares that derived original with the unchanged, already saved
independent C result. `reuse.json` records the C source artifact. Event
normalization and the final comparison execute zero guest instructions
and perform zero C reexecutions. No target state enters C.

Reproduce the suffix and comparison in a fresh G-backed output with:

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_layout_commit_serial_check.py --output FRESH_OUTPUT
```

The next actual instruction is89094 BL88618. The relocated region helper
is separately reconstructed through its real6D014 qsort tail dependency;
connecting it to this exact recipient is the next composition step.
