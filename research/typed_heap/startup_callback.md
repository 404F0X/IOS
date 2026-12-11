# Complete-table startup: natural first callbacks

Input: `typed-startup-log-runtime/explicit-software-timer-log-return.json.gz`,
actual AFTER_LOG `K+8730ce8`, `upto=3`, on the complete 2782-record sorted-table
Bus. Its first early-trace timestamp is explicit software ABI `0x100000`;
`software_timer_ancestry` and `parent_checkpoint` retain that origin.

The first real record invokes `kernel_startup_tunable_init` at `K+8730e98` with
the actual `smr_call_size_cap` compiler spec `K+ab24e30`. The existing BootArgs
empty command line makes the original parser return false. The callback
returns naturally, then target `K+8730cf8` advances the real cursor from
`K+ac6f258` to `K+ac6f270`: **48 new original instructions PASS**.

The same dispatcher then completes two more ordinary tunable callbacks and
enters the fourth record's `kernel_startup_tunable_dt_init` at `K+8730d20`.
Its actual `SecureDTLookupEntry` call stops at `K+8700a94` reading the absent
4-byte `DTInitialized` at `K+7ad53f0`: **226 further original instructions PASS**.
Current cursor is `K+ac6f2a0`; actual phase remains 0; `upto` remains 3.

Both new phases compare complete Frame, RAM and ordered byte accesses against
Unicorn executing the target words. Independent readable C compares persistent
RAM, ordered non-stack accesses and the exact missing-memory stop. The original
public XNU `kernel_startup_tunable_init` plus unedited `bootargs.c` also confirms
the first empty-command-line callback leaves its output unchanged.

`source.json` records actual compiler specs with unauthenticated format8
rebases. `State` exposes those as immutable declarations on demand; tunable
runtime variables are not initialized from the cold image. The map includes
the complete ordinary and DT callback bodies, complete bootarg parser and
complete `SecureDTLookupEntry`, plus reused dispatcher/logger code.

Continuation API:

```python
saved, state, frame, abi = startup_callback.restore_checkpoint(q)
```

This restores `typed-startup-callback/checkpoint.json.gz` including the complete
pending DT lookup Frame and stack, compiler-only constant provider, recipient
software IA/IB/DA keys, CPU registers, publications, output extents and the
original paused policy allocator Frame. Reset only Frame error/detail when
resuming after its dependency is genuinely supplied. Root owns the independent
`startup_dt_producer` implementation for the next dependency.

Artifacts: `checks.json`, both phase checkpoints, final `checkpoint.json.gz`,
`source.json`, `map/`, `readable.so`, `public-reference.c/.so`. The intermediate
`*-target.json.gz` files retain executed state before oracle validation. The
274-instruction new result reuses saved ancestor sort/log results. During oracle
development, an unmapped compiler-spec page was corrected in the oracle's page
mapping; the target continuation was restored from its saved executed state.
