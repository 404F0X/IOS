# vm_object_collapse: actual abort continuation and lock-held components

Experiment hypothesis (before execution): the retained pageability abort Frame
enters target `80E8418`; its first missing input is a real diagnostic counter,
not a successful collapse dependency. Preserve that strict run. Separate
explicit counter-storage and NULL-shadow ABIs can execute a no-shadow return.
Lock-held internal ABIs can independently exercise the target's eligibility,
retry, resident dependency and empty-object collapse/bypass field writers.
Expected result: exact original/C ordered nonprivate reads/writes, full retained
RAM, strict helper arguments and boundary. No successful lock, page lookup,
pager, object-free or zone service is supplied.

The parent is `upl-abort-finish/pageability/`'s saved actual Frame at `80E8418`
and all its RAM. Its object/page/lock fields retain the parent's finite internal
ABI provenance. The original abort prefix is not rerun. Source is official
XNU10063.141.1 `osfmk/vm/vm_object.c:4359,4644,4764..5190`; exact target function
extent is `[80E8418,80E8E20)` from LC_FUNCTION_STARTS. Existing
`vm_vfs_upl/cow.py:52..87` supplies the pagerless collapse/bypass interpretation;
its Python dictionary objects cannot implement target packed fields or locks.

`upl_object_collapse_reference` accepts the full entry or explicit `80E85C4`
(post shared/exclusive lock) / `80E86B4` (exclusive resident collapse body).
Interior assignments and private locals are listed in the header. They are new
function ABI inputs, not a native lock-ownership claim. Counter bytes, kernel
object comparison input, compressor tunable, object flags and resident inventory
are individually declared in `inputs.json.gz`; none is imported from another Bus.
Default invoke retains the genuine external call and all preceding writes.

Coverage stops before the tail-unlock epilogue, further resident scans or after
a successful external invoke at an explicitly marked internal boundary when the
remaining block is outside this implementation. `returned` and
`reached_boundary` are separate. In particular page migration, lock retry,
compressor transfer, actual free/zone lifecycle are never given success results.
Original PACIBSP/RETAB use the existing opaque caller-return execution ABI.

First target observation corrected the initial no-shadow expectation: the
retained parent's `object+48` is `CCCCCCCCCCCCCCCC`, left unspecified by the
earlier abort ABI. Supplying counter storage alone reaches missing
`kernel_object@AB5D048`; it does not establish a valid shadow. The explicit
NULL-shadow alternative is separately named; the retained parent bytes stay CC.

## Executed result

`Q/upl-object-collapse/checks.json`: **PASS_UPL_OBJECT_COLLAPSE**, 31 new
function/interior inputs, 1,052 original words / 1,046 retired words. Original
targets preceded C outputs. Every case matches the ordered nonprivate reads and
writes, 7,056..7,296 bytes of complete nonprivate Bus RAM, strict missing input
or helper and all defined call arguments. Zero old abort words replayed, zero
successful callee services, zero new native CPU values. Full raw Frame/private
stack/SIMD snapshots are retained in each `*-target.json.gz`; C is a function
ABI and does not fabricate GPR/private stack equivalence.

- Exact retained callee Frame from the explicit abort ABI executes 12 words then faults at `80E8448`,
  reading `vm_object_collapse_calls@ABE9DB0` (8B). Its original RAM stays intact
  outside the genuine new private prologue writes.
- Explicit counter-only input performs two counter stores and stops `80E8554`
  at `kernel_object@AB5D048`. An explicitly provided valid shadow and comparison
  global reaches real `802DCBC` shared locking. Neither call has a success ABI.
- The separate NULL-shadow input returns through the original RETAB to actual
  abort caller `81004F4`, 32 original words, two real counter stores.
- Lock-held eligibility inputs cover paging/activity/internal/purgeable/copy
  checks, shared-to-exclusive retry, pager-created rejection and resident/
  compressor queries. Unknown helpers remain pending with original arguments.
- Exclusive bypass produces real `cow_hint=0`, parent `shadow=0/offset=0`,
  backing `copy=0`, and `ref_count=3→2` before real unlock `802E72C`. The named
  two-reference case instead produces the stabilizing activity increment before
  unlocking the parent. No object-free result is supplied.
- Empty exclusive collapse rewires the shadow and accumulates its offset,
  detaches the backing chain, increments the real collapse counter and clears
  backing persistence. The pager-transfer case additionally moves pager,
  paging offset, control and exact flag bits: 15 original nonprivate stores,
  then real unlock. Actual compressor transfer `80E9E60`, resident lookup
  `810B0B0`, out-of-window page free `810A520` and page-array global `79D68F8`
  remain strict.

One new negative input inherited `X22=0` and correctly faults at low `8F8`.
Its first C model incorrectly substituted the usual prologue globals base;
`*-C-register-base-corrected.json.gz` retains the corrected input-register
behavior alongside the original failed C output. A separate declared
`X22=B+79D6000` case faults at the genuine missing page-array global. The other
passed C outputs and all original targets were consumed from cache.

Command (WSL venv, repository cwd):
`python -B research/vm_upl_lifetime/object_collapse_check.py`.
The checker resumes only the saved `80E8418` callee; its inputs/targets/C outputs
are cached individually. A genuine successful external call ends at the next
explicit internal boundary when its follow-on block is outside the implemented
range. Full resident scans, grandparent refcount acquisition, actual unlock,
page/zone freeing and retry-chain completion are remaining dependencies.
