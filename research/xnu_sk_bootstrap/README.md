# exclaves_check_sk and the SPTMArgs producer

The nine target instructions at `872d318..872d33c` implement
[`exclaves_check_sk`](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/exclaves_boot.c#L135-L150),
registered in TUNABLES at MIDDLE rank. The input is `SPTMArgs->sk_bootstrapped`.
When true, the target stores u32=1 to `aba5da0`, corresponding to
[`exclaves_boot_status = EXCLAVES_BS_NOT_STARTED`](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/exclaves_boot.c#L55-L65).

## Actual pointer and object source

`7ad54b0` is **SPTMArgs**, whose public type is
[`const sptm_bootstrap_args_xnu_t *`](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/arm64/sptm/sptm.h#L35-L42).
It is separate from the iBoot `boot_args` used by PE and the command-line parser.
The target's byte offset for `sk_bootstrapped` is **0xc0**; its complete object
copy size is **0x188**. These layout values come from target instructions.

The matching public producer is the SPTM-specific
[`arm_init(boot_args *, sptm_bootstrap_args_xnu_t *)`](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/arm64/sptm/arm_init_sptm.c#L598-L604).
It declares the separate
[`const_sptm_args` and `SPTMArgs`](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/arm64/sptm/arm_init_sptm.c#L138-L147),
then [copies the caller's SPTM arguments and publishes the constant copy](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/arm64/sptm/arm_init_sptm.c#L620-L625).
The precise target chain is:

1. `814f6a8`: X21 receives the actual arm_init entry X1.
2. `814f6f8..814f704`: X20/X0 become static destination `79d8e68`; X1 receives X21.
3. `814f708..814f70c`: copy 0x188 bytes through the real `7fc0a50` callee.
4. `814f710..814f714`: publish X20 into `7ad54b0`.
5. `872d320..872d324`: load that pointer and its `sk_bootstrapped` byte.

These publisher instructions and the copy routine already exist in the loaded
native maps. `resume_sptm_publication` exposes the exact `814f6f8` prestate to
`814f718` checkpoint: the caller supplies its genuine X21 and complete readable
object in the Bus. The API changes no registers and declares no input memory.
It does not execute the preceding SPTM exception-return registration or signing
services and does not claim to execute arm_init from its entry.

The previously used thread/PE preparation fragments never executed this SPTMArgs
copy/publication. No actual SPTM bootstrap argument object has been supplied.
The producer source is now identified; its runtime contents remain the boundary.

## Single continuation case and stop

```sh
PY=/home/researcher/apple-research/.venv/bin/python
P=/mnt/f/QQ下载/zz/research_artifacts/apple-m4-ipados-17.6.1-20261202
"$PY" -B research/xnu_sk_bootstrap/build.py --artifact-root "$P" --run-root runs/xnu-sk-bootstrap
timeout 90s "$PY" -B research/xnu_sk_bootstrap/check.py --artifact-root "$P" --run-root runs/xnu-sk-bootstrap
```

The prior generated maps through `runs/xnu-tunable-tail` are inputs, with
explicit root overrides. Limits remain at most 60 CPU seconds, 2GiB memory,
64MiB per output and 45 seconds for compilation. Old checks are preparation
prefixes only and are not re-executed as checks.

The same Frame/Bus naturally reaches the new callback after 205 completed
initializers. It reads `SPTMArgs=0` and stops on the actual byte load at
`872d324`, fault address **0xc0**, with LR=`8730cf4`, SP=`37fc0`,
cursor=`ac70590`, phase=0. No status store occurs. All nine original words are
independently aligned. The case supplies no new object or field fixture.

`runs/xnu-sk-bootstrap/checks.json` records the successful global read and the
faulting field read. `publisher.asm` records the parameter normalization and
nearest copy/publication instructions. `source-receipt.json`, `discovery.asm`
and `build-result.json` describe only the new nine-instruction implementation.
