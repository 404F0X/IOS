# Target SPTM local SYS interface

21G101/T8132 executable reconstruction: explicit SYS encoding/operand obligations,
plus the complete local `94a84` diagnostic wrapper. `86eb0` is an instruction
inside `86c4c`, not another function. Hardware effects remain external.

Importing `adapter.py` does not load research artifacts. Set `APPLE_RESEARCH_ROOT`
to the external artifact directory P, or supply `artifact_root=P` explicitly:

```python
from research.sptm import adapter
implementation = adapter.load_artifacts(artifact_root=P)
route = implementation.Route(memory, arch, state, target_calls)
```

The architecture provider receives `system_instruction(pc, operation, state)`;
the operation contains `word, op1, crn, crm, op2, rt, operand`. The state and
memory are the caller's existing objects. Missing operations stop before effect.
The subsequent diagnostic service `947d4`, real PAC/CPU/PA, barriers and ERET
remain required. Mac m1n1 remains background reference.

External inputs (not copied into this repository):

- `P/reconstruction/monitors/sptm-owner-aux-r183/adapter.py` and its existing
  R178/R180/R175r1/R172 dependencies, including `owner.py`/diagnostic modules.
- For the finite check only: R178 `checks.py` definitions, R26
  `normal-before.bin`, and `P/firmware/sptm.t8132.release.im4p.payload`.
- The frozen R178 adapter performs its existing R180 source identity check.

Run the check explicitly on Linux/WSL, with the existing ordinary user:

```sh
APPLE_RESEARCH_ROOT=/mnt/f/QQ下载/zz/research_artifacts/apple-m4-ipados-17.6.1-20261202 \
  python3 -S -B research/sptm/checks.py
```

`--artifact-root P` overrides the environment. Output defaults to a fresh local
`runs/sptm/<UTC timestamp>/`, or use `--output-dir PATH` outside P.

The original three-case PASS evidence was moved unchanged to
[`runs/sptm/original-20261209/checks-result.json`](../../runs/sptm/original-20261209/checks-result.json).
It covers one finite same-state software differential, missing SYS authority,
and the diagnostic wrapper's stop at `947d4`. The preparation filename failure
is retained beside it as `checks-first-failure.txt`. Migration does not rerun
those cases or convert them into hardware results. These run artifacts are local.

## Nonempty owner callback

`callbacks.py` reconstructs the complete 28-word local body `8b818..8b887`,
including its invalid-flags diagnostic branch. The target image's kind **19
(0x13)** row has the callback at `5bb50 + 19*0x38 + 0x28 = 5bfa0`:
authenticated file fixup `8010e83300087818`, image base `fffffff027004000`,
target `fffffff02708b818`, key0/diversity `e833`/addrDiv0. The existing external
fixture already has that decoded target; the new check installs no callback
address. The file fixup establishes target provenance, not a runtime PAC.

Actual owner instructions `8f9a4..8f9c0` load the new-kind row's `+0x28` pointer
and issue `BLRAA`: x0=frame metadata, w1=new kind, x2=caller flags, x3=stack
output pointer. The callback tests `x2 & 0xfc`; zero stores its low byte at
`frame+4` then returns through the real LR. A nonzero test packs the original
diagnostic arguments and calls `94a64`, which remains an explicit local service
boundary. The runtime flags, frame and PAC authority must come from the caller.

```sh
python3 -S -B research/sptm/callback_checks.py --artifact-root "$APPLE_RESEARCH_ROOT"
```

The two new finite checks passed as uid1001 in Codex-AppleResearch:
[`runs/sptm-callback/20261209T194426.496565Z/checks.json`](../../runs/sptm-callback/20261209T194426.496565Z/checks.json).
The normal callback executes from the actual owner's table load/call, writes
`frame+4=3`, returns to `8f9c4`, and the owner continues into metadata until
`869fc NEED_ACQUIRE_READ_AUTHORITY`. The second check withholds the callback's
PAC operation and stops at `8b818` before its stack or flag write, preserving
the same callback-entry state and preceding effects. Both use explicit synthetic
live frame/flags/PAC inputs and start at the owner, rather than rerunning the
save/event/exception-return chain or the old three cases. Source binding reads
only Mach-O load commands, the callback slot, body and caller bytes. The earlier
fixture-definition import failure is retained in the preceding timestamped run.
