# Real queue states and singleton factory

`Q/ane-runtime-queue/checkpoint.json` continues the retained
`Q/ane-runtime-heap-function/checkpoint.json` Bus. It contains **428 new
original instructions PASS**, with complete target snapshots saved before
each oracle comparison. The 3898-instruction parent is restored.

The missing `manager+0x180..0x187` is an eight-byte invalid-ID array. The
actual base constructor `0x57d94` reaches `0x58258` (`MOVI V0.2D, all FF`),
then `0x58268` stores D0 into that array. `0x58270` also initializes
`manager+0x1b70` to zero. A named constructor-tail function ABI starts at
`0x58254`, with retained manager in X19 and a separate caller stack. Eight
new instructions produce all eight `ff` bytes; the following strict load
at `0x58274` requires configuration-service global `0x5085b8`.

This ABI reconstructs the real constructor tail on the existing function
branch. The constructor's preceding resource creation and complete native
startup order remain pending; queue state bytes are target outputs, not ABI
inputs. `runtime_queue.c` independently produces the expected invalid-ID
array. The original consumer resumes at `0x76f54`, reads the produced state
255, then pauses at `0x76f58` on singleton pointer `0x508878`.

The constructor-tail Frame covers this finite prefix. Its native prologue
and callee-save stack storage remain pending before its epilogue can run;
the current strict stop precedes the configuration getter call.

The singleton's real writer is `0x50e1c` in complete factory entry
`0x50e08`; the nested constructor also publishes self at `0x510d8`.
The actual caller `0x3d2a0..0x3d2b0` supplies immediate arguments
`X0=0x5072676d`, `X1=0x14`, `X2=0x64`. A separate producer Frame invokes
that entry with those exact constants. Target `0x62acc` allocates the
`0xc8a8`-byte object through the existing method allocator and its genuine
runtime fallback. The target creates a 51376-byte block at user pointer
`0x780684b0`, then enters `0x50e24 ->0x85650`. The independent C high-end
split model matches its pointer, free header and allocation header.

419 new factory instructions stop at `0x85698`, requiring byte
`0x5096d8`, a class first-use flag. The target reads bit0 and conditionally
stores 1 at `0x856a8`. That live lifecycle byte remains missing; the factory
Frame and allocated object are preserved. No singleton pointer has yet been
published. All stages compare full GPR/SIMD/SP/PC/NZCV, own RAM and ordered
writes with original words in Unicorn, using the established PAC, serial
CAS and 64-byte DC ZVA architectural contracts.

| Preserved Frame | Stop | Missing input |
| --- | --- | --- |
| Current singleton factory | `0x85698` | `0x5096d8`, 1B class first-use flag |
| Constructor tail | `0x58274` | `0x5085b8`, 8B configuration-service pointer |
| Original NID consumer | `0x76f58` | `0x508878`, 8B singleton pointer |

The factory is current `frame` (`SP=0x7a00be00`, `DAIF=0x80`); the other
Frames are `pending_constructor_tail_frame` and
`pending_queue_consumer_frame`. The parent slot/boot-tail Frames, actual
command backing `0x78074d60` and command `0x78075000` are retained. The
existing 7096-byte method heap is unchanged. The region and entropy retain
their explicit software/synthetic origins.

`source.json` also records the adjacent constructor field writers
`+188..+1a4`, with their actual argument expressions. The configuration
service has a concrete upstream: constructor `0x1cb34` writes global
`0x5085b8` at `0x1cc00`, writes caller X3 to object `+1b0`, and publishes
its allocated table at `+1a8` through `0x1cc4c`. Getter `0x1e83c`, called
from `0x58280`, reads index 48. These inputs are separate native producer
dependencies; the consumer's missing singleton is not replaced by a null
pointer or a ready-made object.
