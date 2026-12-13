# Same active pmap stack: lock-group initialization and real return — 21G93

`pmap_bootstrap_lock_group.c/.h` execute **802B5D0 → 8141B10** on the
accepted `pmap_bootstrap_frame` stack and software active-PAuth domain.
`Q/pmap-bootstrap-lock-group/C-v2/checks.json` is
**PASS_PMAP_ACTIVE_LOCK_GROUP_RETURN**: **192 new original words**,
93 ordered accesses,512635 applicable RAM bytes,10 matching PAuth actions,
and five actual helper RETABs. Old guest/C reexecution is0.

## Entry and public-source binding

Public `xnu-10063.141.1/osfmk/arm64/sptm/pmap/pmap.c:1591` calls
`lck_grp_init(&pmap_lck_grp,"pmap",LCK_GRP_ATTR_NULL)`.
`osfmk/kern/lock_group.c:182` resolves the default attribute and calls
`lck_grp_init_flags` at191. The actual optimized21G93 caller already loads
the default flags at8141AF8, so **802B5D0 consumes flags in X2**, rather
than an attribute pointer. Its actual ABI is `(group,name,flags)`.

The saved entry is the real8141B0C BL from the preceding component:
X0=`K+AB81948`, X1=`K+7059033`, X2=own cold default flags,
LR=`K+8141B10`, SP=`09B07DD0`. The original begins from its own saved
target CPU; C begins from its own C-v2 state and read-proven own frame
effects. `parent-replay.json` identifies both input/result pairs. Their
PAuth configuration is unchanged; no parent instruction writes a key or
changes the architectural PAuth controls. Each actor reconstructs the same
own declared bank for further original PAC instructions. No state from the
features component or another ABI is imported.

`source.json` binds original21G93 KC words and LC_FUNCTION_STARTS for:

| Original entry | Meaning | Actual return |
| --- | --- | --- |
|802B5D0|optimized `lck_grp_init_flags`|8141B10|
|8125FCC|`strlcpy`|802B61C|
|7FC68C0|SIMD `strlen`|8125FF4|
|7FC0A50|short forward `memcpy`|8126010|
|7FFD9F0|`compact_id_get_locked` (`compact_id.c:140`)|802B660|

## Actual algorithm and produced state

The group initializer clears its88-byte record, initializes reference
count1, and invokes the actual `strlcpy`. Its nested SIMD strlen loads the
raw original string/byte-mask/lane constants, computes length4 and defines
Q0/Q1/Q2. The real copy helper writes `pmap\0`. Every nested prologue saves
the actual source registers and its freshly signed LR on the same stack;
every epilogue restores them and executes active RETAB.

The cold startup phase takes the original early lock-free path. The real
compact-ID function reads its actual descriptor and static bitmap/array
already published by the accepted own ancestors. It selects ID0 and writes:

* descriptor count=`1`, first-free=`1`;
* first bitmap word=`FFFFFFFFFFFFFFFE`;
* array[0]=`K+AB81948`;
* group attribute/ID word=`0` for this actual default-flags input.

These are guest/C outputs, rather than installed completed descriptors or
an allocator response. No successful compact-ID or lock-group service is
used. Normal code restores the group caller frame and RETAB at802B69C
authenticates to **8141B10**, returning X0=`K+AB81948` with
SP=`09B07DD0`. The outer pmap frame remains live.

All new stores have sourced values. The helper prologues save only the
already known X19..X26/X29/X30 registers; no unknown register is written as
known data. Newly defined scratch registers become known through their
original operations. The final GPR-known mask is **67F8FF4F**, Q-known mask
**7** (Q0..Q2), and known NZCV=`8`. All these values and SP match the
original CPU. Unconsumed unknown GPRs/Q registers remain unknown.

## Saved results and memory coverage

`Q/pmap-bootstrap-lock-group` is a junction to
`G:/Hackergame/research/apple-research-results-20261212/pmap-bootstrap-lock-group`.
The192-word target was saved before compiling C. C-v2 builds cleanly under
`gcc -std=c11 -O2 -Wall -Wextra -Werror -shared -fPIC`; its difference JSON
is empty. C-v1 preserves the initial compiler-indentation diagnostic and
failed source. The target was executed once and reused after that fix.

Comparison covers every ordered access, every new group/helper-frame byte,
all applicable inherited RAM and the **88 bytes of the retained outer pmap
frame**. The newly generated nested stack bytes are compared even where
the ancestors classified those addresses as private. Only untouched old
private bytes retain their accepted exclusion. Source snapshots/version
are saved under `source-freeze/`.

```
/home/researcher/apple-research/.venv/bin/python \
  research/vm_bootstrap/pmap_bootstrap_lock_group_check.py --targets-only
/home/researcher/apple-research/.venv/bin/python \
  research/vm_bootstrap/pmap_bootstrap_lock_group_check.py --reference-name C-v2
```

## Next original producer

Execution now resumes at **8141B10**, the actual group-call return, on the
same retained pmap stack. The next interval initializes kernel_pmap roots,
attributes/locks and num_asids, then calls `pmap_data_bootstrap@814CA24`
from8141BE0. That active same-stack callee chain still needs its native
inventory/backing/CPU producers before8141BE4 and the existing post-data
algorithms can be reached. The whole pmap outer return remains pending.

Runtime lock/MRS branches, compact-ID slab growth, bitmap exhaustion,
overflow, long/truncated names and large/reverse copies retain strict
boundaries in this finite component. The unchanged earlier missing-PAuth
scope remains strict at8141ACC and is not rerun.
