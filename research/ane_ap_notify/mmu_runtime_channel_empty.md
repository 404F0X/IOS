# Empty host→IPC function ABI

Experiment before execution: derive one new7478 invocation from the saved
all-pools/consumer-input-after-producer.json.gz. Change only the already-backed
incoming caller-private SP+48 channel-count field from8 to0. Retain every other
RAM byte, register, DAIF and finite Device plan. The ordered real producer and
all old host/IPC/release inputs are not replayed.

Original6D50 CBZ should skip channel initialization/grouping for0, then execute
the actual71EC/71F4 frees and final GPIO caller. The existing connected C must
compute allocation/free effects using its current Bus and actual shared heap
algorithms. No free/constructor/map return service is allowed. The new shared
coalescing fix sequences9A1C8/9A1F0 reads before9A318; this new composed scope
covers it without replaying old accepted inputs.

Code binding merges existing initialized/source.json, release/source.json and
connected/source.json, rejecting differing original words. Input and raw target
are saved before executing C; C output is saved before comparison. The checker
compares complete nonstack RAM, ordered accesses, Device, DAIF, architecture and
actual return. A strict dependency is retained at its real PC/address.

The saved incoming caller return slot is900000 in this function ABI. Its raw
7A50 RET must consume that original slot; no native80CC return frame is created.
This is the explicitly empty component branch, not eight-group initialization
or continuation of the independently pending native88F4 startup.

## Result

`../../ane-channel-empty/checks.json` records
`PASS_EMPTY_CHANNEL_HOST_IPC_RELEASE_GPIO`. One new raw execution retired3186
words and one independent composed C execution matched701 ordered nonstack
beats (391 reads/310 writes), all21260 nonstack RAM bytes, three architecture
actions, DAIF200 and the13 finite Device transactions. The original71EC and71F4
calls execute the actual shared release/coalescing algorithm for visited664260
and scratch664280. The channel table6642A0 remains allocated. Final GPIO
operations return through the saved900000 caller slot with X0=600000.

The only input RAM change is the count byte at700C48 (SP+48),8→0. There are no
new hardware observations, RAM admissions or successful external callee
services. Original target and C output are respectively
`actual-host-empty-channels-target.json.gz` and
`actual-host-empty-channels-C.json.gz` in that output directory. The original
target retains its complete architectural Frame; C comparison uses the stated
function ABI and complete nonstack state.

Commands from the repository, using the existing WSL venv:

```text
python -B research/ane_ap_notify/mmu_runtime_channel_empty_check.py --targets-only
python -B research/ane_ap_notify/mmu_runtime_channel_empty_check.py
python -B research/ane_ap_notify/mmu_runtime_channel_empty_check.py --cached-reference
```

The final command only rechecked cached outputs after correcting the checker
to read saved trace rows as `[pc, word]`. Neither raw nor C was repeated.
Eight-group object/registry construction and native88F4 continuation remain
separate dependencies.
