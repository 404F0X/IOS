# Target935B4 memory fill and optional channel region

`runtime_memory_fill` implements the target memset at935B4 and its93544
zero tail. The supplied mapper Bus owns every store and architecture action.
The input byte is masked to8 bits. Small loops,64-byte paired stores,
alignment, overlapping tail writes and the distinct long nonzero path retain
their original PCs and order. Private frame spills remain C local.

For long zero fills the original93588 DC ZVA is dispatched as Bus action10.
The caller must supply its architecture interface; no CPU capability, block
size or successful action is inferred. Missing writes/actions preserve all
earlier effects. The test's explicit software architecture is Unicorn MAX,
EL1, observed DCZID_EL0=4, with64-byte ZVA. It supplies no physical observation.

Fourteen new function ABIs and714 retired original words passed against C:
zero length, byte masking, unaligned1/7/8/63/64/65/129-byte paths,
1023/1024-byte nonzero fills,1024/1093-byte zero fills, a missing8-byte
store and an unavailable ZVA action. The actual original ZVA instructions
execute in Unicorn30 times. C ran once per case; comparison-only corrections
used the retained C outputs. Complete nonstack RAM, ordered memory accesses,
architecture actions and strict PC/address/width match.

Q/ane-runtime-memory contains each explicit input, immutable raw target,
C result and checks.json. QEMU's ZVA byte hooks contain repeated writes to
the first byte followed by the complete64-byte zero sequence. The comparator
accepts only this exact shape inside each declared ZVA block and records a
separate receipt; all original hooks remain saved. Ordinary writes retain
their full order and values. The initial stack hook required correcting its
handling of Unicorn's two8-byte STP callbacks before any C execution.

The channel consumer's optional +38/+40 region now calls the real fill after
the cached-range mapper. Two new independent software ABIs in
Q/ane-channel-optional-memory passed729 original words and their first C
executions: clear65 bytes through the real map/fill path and continue to
resource34A70, or stop at936A8 on missing8-byte backing. A Unicorn-only scratch
mapping lets the latter reach its strict byte-validity hook; no Bus backing
or successful target access is supplied by that mapping.

Existing prefix/host result layouts and zero-optional paths are retained;
their accepted cases were not executed again. The primary same-reset Bus
remains at88F4, with no AP response or descriptor input added.

New commands, from the repository in the established WSL environment:

```sh
python -B research/ane_ap_notify/mmu_runtime_memory_check.py
python -B research/ane_ap_notify/mmu_runtime_channel_optional_check.py
```

Saved comparison-only results use --cached-reference. Optional-region
continuation after an interrupted new batch uses --finish-saved-new; existing
targets and C outputs are consumed without replay.
