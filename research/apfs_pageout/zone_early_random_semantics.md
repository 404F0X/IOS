# Early random: real digest initialization and missing Args input

This continues `runs/apfs-map-entry-zone/map-entry-zone-random-request-state.json`
at the actual `early_random@81383c4` entry, LR=`808571c`. Scope remains
`component-ABI-experiment`, `caller=explicit884c8ABI`, flags17b, with unmet
TXM-rx loader property / 76300 bit14 publication. The prior zone and VM
checks are retained as checkpoints.

## Actual early_random path

The target reads its real lazy-init flag at `kernel+abea7e0`, which is0.
It then executes full `ccdigest_init@7fc0224`, actual `cc_memcpy@7fc0a50`
and the target's two-word digest DIT leaf `7fc021c` (BTI C; RET).

The immutable SHA256 descriptor is at `kernel+79d83f0`. Its `+28` initial
state field still held a raw chained encoding in an inherited anonymous
image page. The new loader input resolves the firmware's own unauthenticated
rebase at **79d8418** through the existing StrictImage decoder. Its actual
target is **kernel+7ad6640**. No digest, seed or random output is supplied.

The actual functions produce the complete live112B digest-context storage
at **0x28fa80**:

* bit count0 at context+0;
* actual32B SHA256 IV at context+8:
  `67e6096a85ae67bb72f36e3c3af54fa57f520e518c68059babd9831f19cde05b`;
* block size64, state size32, buffered-byte count0 at context+104;
* the target also clears its separate64B seed buffer at **0x28faf0**.

These are digest initialization and scratch-buffer clearing. Compression,
finalization, seed consumption and HMAC-DRBG generation are pending.

The actual call `8138434→PE_get_random_seed@8701d38` then reads
`SPTMArgs@kernel+7ad54b0`. The retained experiment has a null pointer there.
The next original word, **8701d58 `LDR X22,[X21,#b8]`**, attempts address
**0xb8** and stops strictly. Public XNU10063.141.1
`pexpert/gen/pe_gen.c:145` identifies this CONFIG_SPTM field as
`SPTMArgs->random_seed_length`; the seed bytes start at Args+6c and must
begin with the eight-byte `randseed` prefix. The separate command-line
BootArgs fixture at300000 is not this object.

## Actual SPTMArgs publisher and explicit missing-source diagnostic

The real publisher is in **arm_init@814f68c**. Its first copy consumes
boot_args from entry X0, then it consumes SPTMArgs from entry X1:

```text
814f6a8 MOV X21,X1
814f6f8..814f704 form destination kernel+79d8e68; source X21
814f708 MOV W2,#188
814f70c BL cc_memcpy
814f714 STR X20,[kernel+7ad54b0]
```

`zone_early_random.args_copy_abi(source=...)` exposes the actual
**814f6f8..814f718 copy-and-publish slice**. The enclosing arm_init entry
and its preflight are outside this function-level component. It uses a
separate64KiB LAB stack at360000, preserving the live random/expander stack.
The diagnostic explicitly passes a null, absent loader source (`X21=0`).
The target reaches **7fc0a7c**, the first LDP's8B source beat at address0,
and stops before publishing SPTMArgs. This is a separate explicit ABI
diagnostic, not a recovered real arm_init caller.

The accepted SPTM shared-export checkpoint contains the metadata export
suffix of the Args object; the full loader-dependent constructor and its
entropy fields remain inputs to the actual arm_init copy. The diagnostic
does not reinterpret untouched prefix bytes as a produced random seed.
Its API can consume a supplied full initialized0x188B Args source through
the real target copy/publisher; successful source/seed/DRBG cases have not
been executed in this increment.

No LAB entropy or counter ABI is supplied in this case. The next resource
is the actual loader/constructor Args input and real arm_init binding.
After that, the target must consume the seed, hash it, create its HMAC-DRBG
and consume the timebase. Matching public `osfmk/prng/prng_random.c:186`
documents this lazy initialization sequence.

## Saved state and new checks

Both new original-word/lifted comparisons pass, including complete GPR,
SIMD, SP/PC/NZCV, RAM, overlay and ordered data beats through the last
completed instruction. Native retains the failed read; the original-word
runner stops before that same faulting word and matches all completed
effects. Independent readable C matches persistent RAM, the complete112B
live digest context, cleared64B seed buffer and the same missing reads.
Only machine save areas are excluded from its comparison.

The zone's live24B expander context at28fc60, VMPRIV, released ticket lock,
preemption3, held PA8001b4000 and original fault/wakeup/page-wait Frames
remain preserved. Early-random init remains0 and no random has returned.

* `runs/apfs-zone-early-random/checks.json` — PASS for both new paths.
* `.../zone-early-random-missing-args-state.json` — primary real continuation.
* `.../zone-early-random-args-copy-missing-source-state.json` — explicit
  missing-source publisher diagnostic; links its paused real random Frame.
* `source-receipt.json` / `target.asm` bind354 target words (240 newly added): complete
  early_random/digest-init/memcpy/DIT-leaf bodies, bounded PE seed prefix,
  and the bounded arm_init copy/publish slice.

The already completed digest case is reused from its post-assert checkpoint
when checking only the independent publisher branch. Neither mode invokes
the old zone/VM/retype checks.

```sh
"$PY" research/apfs_pageout/zone_early_random_build.py --artifact-root "$P" --run-root runs/apfs-zone-early-random
"$PY" research/apfs_pageout/zone_early_random_check.py --artifact-root "$P" --run-root runs/apfs-zone-early-random
```
