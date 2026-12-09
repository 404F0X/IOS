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
