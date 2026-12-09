# Target SPTM local SYS interface

21G101/T8132 executable reconstruction: explicit SYS encoding/operand obligations,
plus the complete local `94a84`/`94a64` diagnostic wrappers and owner callback.
`86eb0` is an instruction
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
diagnostic arguments and calls the local `94a64` wrapper described below.
The runtime flags, frame and PAC authority must come from the caller.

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

## Metadata acquire source and invalid-flags diagnostic

`869fc NEED_ACQUIRE_READ_AUTHORITY` corresponds to target word `f8bfc108`,
`LDAPR X8,[X8]`: an eight-byte RCpc-acquire memory read at `fffffff0270a53f8`,
whose address comes from `869f4 ADR X8`. It is an ordering obligation on the
existing Bus's `acquire_read(pc,address,width)`, rather than an access-permission
check, system-register read or missing callee. The actual call path is
`8f7a8` owner → `8f9e4 BL 86990` metadata → `869fc`. The R178 adapter stops
there when the Bus lacks that method (`sptm-metadata-fullstate-r178/adapter.py:24`).

The matching static bit8 publisher is `8902c ADR X21,a53f8` → `89098 MOV
W8,#100` → `8909c LDSETL X8,X8,[X21]`, a release atomic OR of `0x100`.
That target producer is already lifted in external
`sptm-init-r41-a2/lifted.inc:5021,5048,5049`; adding its local body would repeat
existing code. Static target bytes do not supply the current shared word or
the runtime read/order authority. `authority.py` records the exact operation,
address and publisher; the existing missing-acquire stop remains required.
Target disassembly evidence is `sptm-complete.asm:39550,41996,42023` under
`P/reconstruction/monitors/`.

The bounded fallback reconstructs all eight words `94a64..94a80` in
`authority.py`, connected by `adapter.py` to the same Frame/Bus. Invalid callback
flags reach `8b884 BL 94a64`; the wrapper requires PACIBSP, saves FP/LR,
preserves x0=1/x1=diagnostic format, and produces x2 pointing to the callback's
packed stack arguments. Its `94a80 BL 94948` reaches the next explicit missing
local service. The adjacent `94a84` is a separate wrapper, not its epilogue.

```sh
python3 -S -B research/sptm/authority_checks.py --artifact-root "$APPLE_RESEARCH_ROOT"
```

The one new invalid-flags case passed as uid1001 in Codex-AppleResearch:
[`runs/sptm-authority/20261209T195450.292528Z/checks.json`](../../runs/sptm-authority/20261209T195450.292528Z/checks.json).
It uses the existing table's kind19 callback and synthetic live flags=4,
frame/CAS/PAC inputs, checks the seven packed diagnostic arguments and va_list
cursor, and stops at `94948 NEED_FULL_STATE_SERVICE from ...94a80`.
Thirteen selected target words (acquire/address/publisher/wrapper) were bound
directly to payload bytes. The previous five cases are reused without rerunning;
no acquire provider was introduced. Outputs default to fresh local
`runs/sptm-authority/<UTC timestamp>/`, separate from external artifact inputs.
