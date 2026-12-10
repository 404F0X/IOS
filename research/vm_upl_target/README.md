# Target UPL last-release completion dispatch

This increment implements the previously unsupported **non-null `upl_iodone`
dispatch** at the ordinary UPL's last release. The old resident acquisition /
commit-abort / no-callback release results are inputs to this work, not new
results. In particular the prior R26 README explicitly excludes callbacks at
`P/vm-vfs-upl/evidence/target/r26-upl-complete/README.md:20`.

`adapter.run(bus, arch, frame, return_pc, artifact_root=..., run_root=...)`
accepts the existing 800-byte Frame and existing Bus/Arch. It executes the full
99 target words of `upl_deallocate`, `fffffe00080f96a8..fffffe00080f9834`,
without installing an entry, callback, allocator or lock-service stub. An
unknown callee keeps the same frame and memory at that callee's PC. The original
bytes, lifted cases and function-only SHA-256 are emitted to
`runs/vm-upl-target/{target.asm,source-receipt.json,lifted.inc}`; the function hash
is `5db4af12738adf599cc83f55f06ef98a9b67f8325fe6ee7c27f5d8133c99341b`.

`completion.c` is a separately written readable implementation of the serial,
ordinary, uncontended path. It compares persistent memory operations and the
callback ABI; it does not model scratch registers or saved-stack operations.
The instruction implementation retains all vector and slow-path branches, and
stops at their unavailable callees. Concurrent operation uses the target's Bus
atomic protocol; the readable comparison is serial.

## Public source and target layout

The public baseline is
[XNU 10063.141.1 vm_pageout.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/vm/vm_pageout.c#L5613),
commit `d8b80295118ef25ac3a784134bcf95cd8e88109f`, with `upl_deallocate`
at lines 5613–5630 and
[`upl_callout_iodone`](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/vm/vm_pageout.c#L10999)
at lines 10999–11010. The existing local source is
`P/vm-vfs-upl/source/d8b80295118ef25ac3a784134bcf95cd8e88109f-vm_pageout.c`.
[`struct upl` and `struct upl_io_completion`](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/vm/vm_pageout.h#L394)
give the public field names; the official header used here is retained in
`runs/vm-upl-target/public-vm_pageout.h`.

The target identifies as 10063.142.1. Its actual instructions establish the
following offsets and order; no source-level semantic difference is observed
in this exercised path. The binary inlines `upl_callout_iodone` into
`upl_deallocate`; lock widths, PAC and tail-call details come from the target.

| Actual address / offset | Operation / public field |
|---|---|
| `80f96c8`, thread `+4a0` | Read TPIDR_EL1, then the current thread's u32 mutex owner token |
| `80f96d4`, UPL `+8` | Acquire via **64-bit CASA**, expected zero, desired owner token |
| `80f96e0..96e8`, UPL `+10` | u32 `ref_count -= 1` |
| `80f971c`, UPL `+19` bit 6 | Vector UPL branch; ordinary path has bit clear |
| `80f978c`, UPL `+8` | Unlock via **32-bit CASL**, expected current thread owner, desired zero |
| `80f9798`, UPL `+50` | Load `upl_iodone`, after unlocking |
| `80f97a0`, context `+0/+8` | Load `io_context` into X0, `io_done` into X9 |
| `80f97a4`, context `+10` | Load u32 `io_error` into W1 (`int` callback argument) |
| `80f97ac` | Real `BLRAA X9,X17`, modifier `0xd507`; authenticate before publishing LR/PC |
| `80f97b0..97c8` | After callback return, restore frame and tail-call `upl_destroy` at `80f9834` |

The callback is `void (*io_done)(void *io_context, int io_error)`. A failed
architecture/PAC lookup stops at `80f97ac` in the instruction runtime.
`completion.c` reports a separate missing-architecture boundary. No readable
callback body is substituted. The public debug assertion on `io_done` is not a
separate conditional in this target path.

## New cases and reproduction

Both new cases have explicit caller-owned 0x90-byte ordinary UPL header,
completion context and current-thread fixtures. UPL `0x50000`, context
`0x55000`, io_context `0x58000`, TPIDR_EL1/thread `0x60000`, owner token
`0x12345678`, stack top `0x34000`, caller return `0x70000`, callback `0x90000`
and error `-35` are test inputs. The callback PC and software PAC keys are
experiment inputs, not device values. Unused header/thread bytes are explicit
zero bytes. The stack's entry bytes are `0xa5`; all GPR and SIMD inputs are
specified in `check.py`. The context is supplied by the caller; this increment
does not claim a target `upl_set_iodone` producer.

1. Last reference **1 → 0**: lock returns to zero before reading context;
   execution authenticates and stops at the missing callback `PC=0x90000`,
   `X0=0x58000`, `W1=0xffffffdd` (signed int `-35`),
   `LR=fffffe00080f97b0`, `SP=0x33fc0`. UPL memory remains live for the callback.
2. Retained reference **2 → 1**: lock returns to zero, context is never read,
   the actual RETAB returns to `PC=0x70000`, `SP=0x34000`.

Both cases passed target lift versus Unicorn executing the original words:
all GPR/SIMD registers, PC/SP/NZCV, declared memory including saved stack, and
ordered memory beats agree. Readable C agrees on persistent memory access
order, resulting header/thread/context bytes and the callback dispatch ABI.
The native unknown-PC stop and Unicorn's explicit boundary marker are kept as
different stop transports; their architectural state is equal. Results and
full memory/beat/frame records are in `runs/vm-upl-target/result.json` and its
case files. No previous test case was rerun.

From repository root under WSL (external 90 s timeout; each process 60 CPU s /
2 GiB address space; Unicorn TCG buffer capped at 16 MiB):

```sh
P=/mnt/f/QQ下载/zz/research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
timeout 90s "$PY" -B research/vm_upl_target/build.py --artifact-root "$P" --run-root runs/vm-upl-target
timeout 90s "$PY" -B research/vm_upl_target/check.py --artifact-root "$P" --run-root runs/vm-upl-target
```

The next input is the actual producer and authenticated `io_done` callback for
a live I/O operation. After that callback returns, the next local callee is
`upl_destroy` at `fffffe00080f9834`. Other retained boundaries are lock acquire
`802bd98`, unlock `802ca00`, vector deallocation `80271b4`, and panic
`872d078`. This increment supplies no external pager, filesystem completion,
device scheduler or concurrent callback implementation.

The next [lifetime increment](../vm_upl_lifetime/README.md) supplies the actual
swapout context writer, inlined `upl_set_iodone` publication and
`vm_swapout_iodone@80b9964` body. Its two new explicit boundary-entry cases use
the target-produced PAC token and published pointer, execute this deallocator
into that callback, and stop after real completion-state writes at wakeup or
spin-unlock services. The original two cases above remain their prior result.
