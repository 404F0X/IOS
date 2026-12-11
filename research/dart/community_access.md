# T8110 DMA read/write access checks

`community_access.py:AccessSession` adds ordered access checking to the existing
unchanged m1n1 translator. The new checks pass: 12 new access/resume calls,
16 actual original `DART8110.iotranslate` calls, 48 original `get_pt` calls.
Results: `Q/dart-community-access/checks.json` and `cases.json`.

## Executed implementation

```python
from research.dart.community import OriginalSource, TranslationSession
from research.dart.community_access import AccessSession

source = OriginalSource(source_root)
translation = TranslationSession(source, binding, input_kind='native_missing')
access = AccessSession(translation)       # retains this exact input/cache object
result = access.access(iova, length, 'w', origin=descriptor_source)
saved = access.snapshot()
access = AccessSession.restore(source, saved)
# supply a requested actual register/table input, with its provenance, then:
result = access.resume()
```

`kind` is `r` or `w`. This API validates a DMA range; it does not issue DMA or
write backing. Native inputs stay absent until supplied by their real producer.
The DT identity/aperture remains the established M4/T8132 `dart,t8110`, 16 KiB
binding from `community.py`.

For each touched page the adapter actually calls the original walker, observes
its original `get_pt` return, and decodes the **same leaf** using its original
`PTE` class. It checks `RDPROT` for reads and `WRPROT` for writes. A protected
leaf returns `status=denied` with the first denied IOVA and approved prefix.
Later pages are not walked after this denial. Missing physical bytes or
register inputs return `status=pending`, preserving the approved prefix and
original page cache for JSON resumption.

Every inspected leaf records its physical PTE slot, raw word/bytes, original
cache-hit status and physical input provenance. If a later explicit physical
input replacement differs from the retained original cache, both values are
reported. The permission decision follows the leaf actually used by the
original walker; the adapter does not silently refresh that cache.

## Exact source basis and subpage boundary

Original m1n1 commit:
[`1c6e5d8914628250709350418546f6bdc426f8cd`](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/proxyclient/m1n1/hw/dart8110.py).
Its `PTE` at lines 112–119 defines `SP_START[63:52]`, `SP_END[51:40]`,
`OFFSET[37:10]`, `RDPROT[3]`, `WRPROT[2]`, `UNCACHABLE[1]`, `VALID[0]`;
`iomap` at lines 345–347 emits the full-page pair `SP_START=0,SP_END=0xfff`.
The complete unchanged loader/walker is reused through `community.py`.

Primary Linux v6.12 commit
[`adc218676eef25575469234709c2d87185ca223a`](https://github.com/torvalds/linux/tree/adc218676eef25575469234709c2d87185ca223a)
was fetched as two small source files into `Q/dart-community-access`, with its
tag/commit receipts and file hashes in `source.json`:

- [`apple-dart.c:1274`](https://github.com/torvalds/linux/blob/adc218676eef25575469234709c2d87185ca223a/drivers/iommu/apple-dart.c#L1274):
  the T8110 hardware configuration selects `APPLE_DART2`.
- [`io-pgtable-dart.c:58`](https://github.com/torvalds/linux/blob/adc218676eef25575469234709c2d87185ca223a/drivers/iommu/io-pgtable-dart.c#L58)
  and [`:208`](https://github.com/torvalds/linux/blob/adc218676eef25575469234709c2d87185ca223a/drivers/iommu/io-pgtable-dart.c#L208):
  DART2 bits 3/2 prohibit reads/writes, matching the original m1n1 fields.
- [`io-pgtable-dart.c:134`](https://github.com/torvalds/linux/blob/adc218676eef25575469234709c2d87185ca223a/drivers/iommu/io-pgtable-dart.c#L134)
  expressly identifies the pair `0/0xfff` as allowing the entire page.

Those sources do not implement partial-subpage enforcement or establish its
address units and endpoint inclusivity for T8110. Other pairs therefore return
`unknown_t8110_partial_subpage_semantics`, including their exact raw bounds and
the first unchecked IOVA. Bit 1 remains T8110 `UNCACHABLE`; it is never used as
the T8020 `SP_DIS` bypass. A known read/write prohibition still denies access
even when the partial window is unknown.

## New results and restore artifacts

The checker reuses the accepted physical table fixture from
`Q/dart-community-code/software-translation-checkpoint.json` as explicitly
declared software inputs. Each new case saves its invocation and initial
session before execution, then saves its result and raw leaf provenance.

- Read-prohibited/write-allowed and write-prohibited/read-allowed on the same
  retained original leaf cache.
- Cross-page write denial at the second page after an approved 4096-byte
  prefix; the third page is untouched.
- First-page denial wins even when the later page-table input is absent.
- A partial subpage pair stays pending even with `UNCACHABLE=1`; a known
  prohibited access is denied independently of that unknown bound.
- Full-window checks cover three pages and retain the accepted contiguous /
  discontiguous physical ranges.
- A physical PTE replacement does not silently supersede a cached valid leaf;
  the differing backing and used raw word are both recorded.
- A missing table byte pauses after the approved first page; JSON restoration
  and that explicit one-byte input resume at the second page and reach its
  write prohibition without replaying the approved first page.

An independently compiled raw-mask C reference, `access_reference.c/.so` in Q,
checks the new permission/full-window classifications against the Linux bit
definitions. The old 11 cases and main guest execution run zero times.
`native_Bus_writes=0`, `upstream_source_changes=0`.

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -B research/dart/community_access_check.py --source-root /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/recovered-artifacts/sources/m1n1-1c6e5d8914628250709350418546f6bdc426f8cd --fixture /mnt/c/Users/Color_Fox/apple-research-generated/20261210/dart-community-code/software-translation-checkpoint.json --output /mnt/c/Users/Color_Fox/apple-research-generated/20261210/dart-community-access
```

Remaining inputs are the actual M4 runtime register/table/descriptor provenance
and a primary T8110 definition or target implementation of partial-subpage
boundary semantics. Bypass/REMAP modes retain the existing strict boundary.

## Retained-snapshot aliasing fix

The new retention regression reproduced shared nested state: resuming a live
session changed the earlier pending report/checkpoint, and restoring that
checkpoint produced 45056 range bytes for a 24576-byte request. Its original
input, before/after retained objects and both branch results are saved under
`Q/dart-community-access/snapshot-retention/before-fix/`.

`_report` and `snapshot` now deep-copy their complete mutable state; `restore`
also owns a deep copy of its caller's checkpoint. The corrected regression
retains the actual pending/checkpoint Python objects, resumes the original
session, then independently restores that retained checkpoint and supplies
the same missing byte. Both paths produce identical ordered leaves and
24576-byte output, and both retained objects stay byte-identical throughout.
`snapshot-retention/after-fix/checks.json` is PASS. This single new regression
uses one access call and two resumes; the prior 12 calls and old 11 cases were
not replayed. Run it with the existing command plus `--snapshot-retention-only`.

## Permission-gated OutputHost64 -> ANE segment bridge

```python
state = access.access_segment64(descriptor16, 'r', origin=descriptor_source)
# After a strict pending input, snapshot/restore and resume() retain the full
# descriptor and resume at the first unchecked page.
segment = access.to_ane_segment(handle=handle, tile=tile)
address, length = segment.decode()   # existing community_ane.TargetSegment
```

The request stores the exact 16-byte `<QQ>` OutputHost64 descriptor, IOVA,
length, access kind and original provenance before walking. These fields are
deep-copied with the checkpoint. `to_ane_segment` requires complete allowed
access to the whole descriptor and invokes the existing `TargetSegment.decode`.
It passes the unchanged descriptor/origin with `bits=64`. Denied, pending and
unknown-subpage paths raise `ane_segment_access_not_allowed` with their full
access state and approved prefix before invoking that consumer. Translated
physical ranges remain separate from the descriptor's IOVA.

`Q/dart-ane-segment-access/checks.json` is PASS: 4 new segment-access calls,
one restored resume, 3 allowed handoffs and 3 blocked handoffs. The source
OutputHost64 formatter ran once on a new explicit software IOVA/length ABI:
7 original target instructions, saved before/result in `formatter-input.json`
and `formatter-target.json`. Other inputs/results and pending/complete
checkpoints are saved alongside them.

The high IOVA `0x10001fff000`, length `0x6000`, complete raw segment and original
origin survive delivery and restoration. The missing-byte case resumes without
replaying the approved first page and reads only the missing second leaf table.
The existing eiln/ane `CommunityANE.prepare` receives that exact checked segment
and stops at its original `community_32bit_IOVA_window` guard. Its u32 request
format remains the downstream boundary. All native Bus writes/DMA transactions
and old permission/retention/translation case executions are zero.

The new checker entry uses `--segment-bridge-only --ane-segments
Q/ane-community-code/target-segments.json`, the existing `--source-root` and
`--fixture`, and `--output Q/dart-ane-segment-access`. It reuses the cached
original community library and source bindings without running their old cases.
