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
That check used no acquire provider. Outputs default to fresh local
`runs/sptm-authority/<UTC timestamp>/`, separate from external artifact inputs.

## Explicit serial order domain

`ordered_memory.py` adds an explicit serial execution subset: ordered memory
reads plus RCpc events. A caller supplies one domain for one existing backing
memory object and selects the actor/interleaving. Its shared reentrant lock
serializes all accesses through that domain. The underlying object owns the
bytes and existing atomic effects; the wrapper caches no read value. All
accesses during this execution must use the supplied domain.

The existing Bus protocol is `read(pc,address,width)->bytes`,
`write(pc,address,bytes)` and
`atomic(pc,op,address,width,expected,desired,order)->old_integer`.
The wrapper forwards those operations and records their completed order.
`acquire_read(pc,address,width)` reads the backing's current exact-width bytes
under that same lock, then records `completed-acquire` with order `RCpc-acquire`.
A missing domain or absent/short backing value stops clearly; failed reads
produce a fault without a value or completed-acquire. The route uses the same
Frame and converts this missing-input condition to its normal stop interface.

```python
api = adapter.load_artifacts(P)
domain = api.ordered_memory.SerialOrderDomain(backing_memory, name="caller-schedule")
memory = api.ordered_memory.OrderedMemory(backing_memory, domain, actor="owner")
route = api.Route(memory, arch, state)
assert route.m.backing is backing_memory and route.s is state
```

The event model records this explicit serial schedule. It assigns no reads-from
relationship from equal values and creates no propagation edges across domains.
Hardware PAC, architectural barriers and full Arm consistency remain separate
interfaces; this is a complete implementation of neither RCpc nor hardware.

```sh
python3 -S -B research/sptm/order_checks.py --artifact-root "$APPLE_RESEARCH_ROOT"
```

Two new cases passed as uid1001/gid1002 in Codex-AppleResearch:
[`runs/sptm-order/20261209T200335.877385Z/checks.json`](../../runs/sptm-order/20261209T200335.877385Z/checks.json).
The first runs the existing R41a2 `map.so` from `89098 MOV W8,#100` through
`8909c LDSETL`, with explicit entry x21 equal to the address produced by
`8902c ADR`. Native read/write callbacks share the owner's backing/domain;
the whole bounded native fragment holds the domain lock. The existing input
already contains `a53f8=0x100`, so the actual release RMW retains that value and
the actual duplicate-publication branch stops at the next required Bus input
`89d18` (publisher x29/stack context absent). Its complete resulting Frame and
preceding memory effects are saved. This executes the publication fragment,
not the initializer prefix or a first publication of bit8.

The owner then calls the real kind19 callback, returns to metadata, reads the
current `0x100` at `869fc`, writes its PTE at `86b08`, and stops at
`86b38 NEED_ARCH_AUTHORITY barrier`. The second case supplies a short backing
read at `869fc` and stops there with a value-free fault, no completed-acquire
and no PTE write. Frame/flags/CAS/PAC inputs remain explicit software fixtures.
These cases reuse old source-binding/PASS evidence. The new native-fragment
check additionally requires the existing external
`sptm-init-r41-a2/map.so` and selected cases in `lifted.inc`; it does not build
the library. Outputs default to local `runs/sptm-order/<UTC timestamp>/`.

## DSB ISHST in the serial execution subset

Target `86b38` is word `d5033a9f`, `DSB ISHST`: stores, inner-shareable scope
(`P/reconstruction/monitors/sptm-complete.asm:39631`). The existing architecture
ABI is `barrier(pc, "DSB_ISHST", same_complete_state)`.
The primary [Arm ACLE memory-barrier description](https://raw.githubusercontent.com/ARM-software/acle/main/main/acle.md)
defines `__dsb` completion by the selected access type and lists option10 as ISHST.
`ordered_arch.py` implements exactly this operation at this PC for the explicit
serial domain. It takes the same domain lock, requires completed synchronous
backing calls, then records one `completed-barrier` position before subsequent
domain accesses. It preserves every field of the supplied Frame.

`CompletionMemory` tracks pending read/write/atomic/acquire calls through the
existing ordered Bus, retaining its backing object. The caller explicitly opts
into the `synchronous-return` backing contract. Missing domain/contract, pending
stores/RMW, unresolved write failures or an unsupported scope stop the barrier.
The gate concerns stores/RMW: failed ordinary/acquire reads record faults and
do not permanently block a store-only barrier. Failed writes retain an unresolved
partial-write record, without assuming whether their effects were cleanly rejected.
The completion contract covers calls through this proxy/domain; asynchronous device work needs
its own completion provider. Other architecture methods use the existing
provider, and exact other `(pc, operation)` barrier pairs can be explicitly
selected for forwarding with `forward_barriers`.

```python
ordered = api.ordered_memory.OrderedMemory(backing_memory, domain, actor="owner")
memory = api.ordered_arch.CompletionMemory(ordered, completion_contract="synchronous-return")
arch = api.ordered_arch.OrderedArch(existing_arch, memory, state)
route = api.Route(memory, arch, state)
```

```sh
python3 -S -B research/sptm/barrier_checks.py --artifact-root "$APPLE_RESEARCH_ROOT"
```

Two new cases passed as uid1001/gid1002:
[`runs/sptm-barrier/20261209T201908.990567Z/checks.json`](../../runs/sptm-barrier/20261209T201908.990567Z/checks.json).
The normal owner/callback path reads the current shared word at `869fc`, writes
the PTE at `86b08` (domain event119), completes `86b38` (event120), and performs
the following `86b3c` load (event121). The Frame is identical across the barrier
call. Execution then reaches `86eb0` and stops for the missing SYS provider:
word `d50893a9`, `SYS #0,C9,C3,#5,X9`, current X9=`00000fffff0270a8`.
`adapter.py` records that exact tuple/operand at the required-operation boundary.
The fault case requests `DSB_SY` at `86b38` and receives a scope fault with
the Frame preserved and no completed-barrier event for that request. It then
confirms that an ordinary read fault permits the store barrier, while an
unresolved failed write blocks it. These cases retain the
explicit owner/CAS/PAC fixture inputs and reuse all earlier check results.
Outputs default to local `runs/sptm-barrier/<UTC timestamp>/`.
