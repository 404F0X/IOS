# Target H16 ANE

`ane_inspect.py` obtains only the manifest-selected ZIP member and parses its IM4P and ARM64 Mach-O structures. It requires the existing Apple research directory containing the target ZIP inventory. Its output directory holds the container, payload and JSON inspection.

```powershell
python research/ane/ane_inspect.py --project <artifacts> --output runs/ane --download
```

Target observations: H16 `anef` payload, 4,980,736 bytes; UUID `ccdf9835-1b7b-3e14-b2f9-a57ed24f0167`; ARM64 MH_PRELOAD; no symbol entries; UNIXTHREAD PC/SP both zero. The file-backed code at VA 0 begins with a branch to `0x204`. RTKit string: `2419.140.12.release`.

`ipc_buffer_validation.py` reconstructs the six actual instructions at VA `0x19224..0x1923c`, bound to their words and target assertion text. The first index, command+0x10, is identified as `endPointId` by the surrounding target assertions. Unsigned values >=4 hand off to an assertion. It then loads `bufNbr` from command+0x18 and hands off to its assertion for unsigned values >=9. Accepted buffer counts are 0..8. This count belongs to this IPC message fragment; it is distinct from a host runtime's 127 outstanding-request limit.

The caller supplies all registers and memory. The model preserves read order, W-register zero extension, NZCV, branch destinations and a partial state when the second read fails. Full IPC dispatch, assertion routines and later command-state logic are outside this fragment.

```powershell
python research/ane/check_ipc.py --payload <runs/ane/payload.bin> --output runs/ane-ipc/checks.json
```

The check binds six source words and the buffer-count assertion in the actual target. Its inputs are synthetic; five range/ordering cases and one missing-memory case exercise the software fragment.

## SendBufMsg endpoint state

`send_buffer_state.py` adds a readable projection of the endpoint protocol. `build_handler.py` lifts the contiguous handler window `0x1917c..0x19c0c` (676 target instructions, zero unsupported), using the existing R77 translator and Frame ABI. `handler_adapter.py` runs that window on the caller's shared memory and CPU state. The projection describes endpoint fields and service boundaries; the lifted window also executes the actual prologue, register operations, stack writes and diagnostic argument setup.

Target strings identify `./ffw64_rtxc/ffw/CDMediaBusManager.cpp` at `0xb6160`, the non-IDLE endpoint assertion at `0xb6fa0`, and the endpoint-state maximum assertion at `0xb6ff2`.

| Field / operation | Target evidence |
|---|---|
| Command endpoint ID / buffer count | `+0x10` / `+0x18`, `0x19224` / `0x19230` |
| Endpoint state address | `manager + endpoint*0x1130 + 0x2c0`, read at `0x19244` |
| State constraints | IDLE=0 asserts; signed >=3 asserts; other unsigned >2 traps at `0x19c04` |
| Per-state counter | `manager + endpoint*0x1130 + state*0x2c + 0x1384`; u32 load/increment/store at `0x19264..0x1926c` |
| Endpoint and state reloads | `0x19270`, `0x19284`, after the counter store |
| Input / output ring pointer slots | `manager + endpoint*8 + 0x280` / `+0x2a0`; assertion text names `pIpcRingBufferIn/Out` |
| State 1 | Both ring pointers must be nonzero; W24=0 |
| State 2 | Both ring pointers must be zero; W24=1 |
| Next normal call | `0x194e0 -> 0x935b4`, arguments `(SP+0x20, 0, 0x400)` |

State reloads are retained, including the observed path where the state becomes IDLE after the counter store. The readable projection stops at its diagnostic, return-epilogue or initialization boundary. The full lifted window stops at each unimplemented callee or absent memory input. `0x935b4` has a memset-shaped call ABI; its body remains the next service boundary.

Run in the existing WSL research venv (Capstone and cc required):

```sh
python research/ane/build_handler.py --payload <payload.bin> --artifact-root <artifacts> --output runs/ane-send-buffer
python research/ane/check_handler.py --payload <payload.bin> --artifact-root <artifacts> --directory runs/ane-send-buffer
```

Four new cases passed: state 1 with both rings, state 2 with null rings and counter wrap, IDLE assertion, and missing output-ring memory after the counter write. Every projected memory access is compared in order, with its original instruction PC, against execution of the target words. Manager, command, stack and canary are explicit synthetic inputs. The six earlier fragment cases were reused. These finite cases cover the new prefix; later buffer construction, queue submission and firmware runtime initialization remain open. Frame NZCV uses the established runtime's low nibble; the earlier dictionary fragment uses architectural bits 31..28.
