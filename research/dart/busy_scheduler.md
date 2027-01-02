# DART poll return, scheduler release and enclosing retry

The input is the saved `Q/dart-busy-wait-ns/checkpoint.json.gz`: original
SPTM PC `7acbc`, poll result `X0=1`, queued bitmap `1`, inflight bitmap `0`,
owner `7`, scheduler lock `1`. The software clock has consumed all three
samples and both supplied local events. This continuation adds no input.

`busy_scheduler.py` restores that complete machine with `BusyMethods.restore`
and executes the original caller on its existing RAM:

1. **10 original instructions:** `7acbc` takes the failure branch at `7ade0`.
   The original `7af98 STLRB` releases `context+a4a`; the real epilogue returns
   `X0=0` to `7ab34`. Owner `7` and both bitmaps stay intact.
2. **80 original instructions:** the enclosing `CBZ` retries `7ac2c`, whose
   actual `SWPALB` reacquires the scheduler lock. It polls the same explicitly
   supplied pre-command BUSY value, executes its barrier, and stops at
   **`7b1b8 MRS CNTVCTSS_EL0`**, because the finite sample queue is exhausted.

The final state is lock `1`, owner `7`, queued `1`, inflight `0`, with the
two real call-return addresses still on the component call stack. There is
no new TLB command write. The separate post-command missing-readback branch
remains at its existing checkpoint.

The independent `busy_scheduler.c` models the scheduler failure return and
the enclosing retry. Both stages compare all 31 GPRs, SP/PC/NZCV, the complete
83,871-byte sparse RAM, and **16 ordered stores** including saved stack frames
and lock transitions. These paths use the declared software PAC call ABI.
The ordinary instructions, including the lock atomics, execute in Unicorn.
No SIMD instruction occurs in these windows; this check compares GPR state.

Targets are saved before compiling/checking C. A checker-only correction for
Unicorn's signed presentation of 64-bit store values consumed the saved
targets; it executed no additional guest instructions. Clock inputs, event
flag, architecture inputs and unknown post-write inventory remain unchanged.
Host restoration of both stages reproduces RAM, Frame, call stack, pending
fault and all three services with zero guest execution.

Results: `Q/dart-busy-scheduler/checks.json`,
`PASS_SCHEDULER_RELEASE_AND_OUTER_RETRY`, **90 new retired original words**,
parent guest replay **0**. `restore_checkpoint(kernel, directory, stage=...)`
returns the saved target and restored machine. With no fresh counter or
hardware event, this branch is now waiting for external input.

```sh
Q=/mnt/c/Users/Color_Fox/apple-research-generated/20261210
/home/researcher/apple-research/.venv/bin/python -B research/dart/busy_scheduler.py \
  --kernel "$Q/source-recovery/recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload" \
  --parent "$Q/dart-busy-wait-ns/checkpoint.json.gz" \
  --output "$Q/dart-busy-scheduler"
```

An existing output reuses its targets and reruns the checker only. Repeating
this command is unnecessary while the implementation and inputs are unchanged.
