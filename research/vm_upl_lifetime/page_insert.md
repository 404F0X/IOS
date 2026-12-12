# vm_page_insert_internal → same-Bus lookup

The 21G93 / XNU10063.142.1~1 function is
`fffffe0008107F68..fffffe0008108548`. It is pure executable Text. Binding
evidence is the original nine-argument prologue, `insert_in_hash == 1` test,
internal-object bounds check, hash publication and list/accounting body, plus
the diagnostic referencing `vm_page_insert_internal` at `8108520..8108548`.
Public baseline: `xnu-xnu-10063.141.1/osfmk/vm/vm_resident.c:1773..2035`.

`vm_page_insert_reference` accepts the original register arguments, incoming
SP, return PC, strict invocation bridge and explicit serialized atomic
profile. Its implemented normal path executes:

1. The ninth-argument stack read, internal-object size check, actual packed
   object store at page `+20`, and offset store at page `+18`.
2. Hash multiplication/mask, bucket and lock selection, real TPIDR request,
   thread preemption increment, LDXR/CASA lock acquisition.
3. Prior bucket read → page `+28` link store → bucket publication with the
   actual direct or indexed packed page pointer → hashed bit set.
4. Real spin-unlock/preemption restoration, default cache-policy branch.
5. Packed object memq tail traversal, tail next and page previous/next stores,
   object tail and hint publication, tabled bit and resident count increment.
6. Unwired-page path, real external/internal count LDADD and ordinary
   nonpurgable/no-ledger return.

Nondefault cache policy, wired-page updates, reusable/purgable/ledger branches
retain exact original instruction boundaries for further implementation.
Hash contention retains `81084F0 WFE`, with the real slow-acquisition bridge
available on the CASA-failure path. Missing globals/thread state remain
strict reads/actions. No allocator, cache-policy or ledger success is supplied.
Profile1 is a serialized single-PE LSE transaction ABI, using the explicit
Unicorn ARM64 MAX oracle; it supplies no device CPU observations.

## Executed new component inputs

`Q/vm-page-insert/experiment.json`, `inputs.json.gz` and `source.json` record
five new explicit object-lock-held function ABIs. Initial state contains a
virgin page, empty memq with its self-sentinel, resident0, hint0, empty hash
buckets, unlocked bucket lock, hash parameters and declared software thread.
The future page ownership, offset, bucket/page hash link, memq links, hint and
resident count are all written by the target insertion algorithm. The page
backing is a function input; physical-page allocation has not been produced.

Two full insertion scopes then call existing `vm_page_lookup@810B0B0` on
the **same Bus**, once with direct page packing and once with indexed page
packing. The second function stage changes only its explicit argument/LR
registers; its complete RAM comes from the actual insertion target. The C
composition likewise calls insert then the existing lookup C on one live Bus.
No final hash, hint or page is imported as lookup input.

All five new inputs, including the two lookup continuations, pass on their
first independent C execution: **539 newly retired original instructions**,
complete nonprivate RAM, ordered reads/writes, architecture requests and
strict boundaries. The two complete compositions have46/47 ordered
nonprivate accesses and return this Bus page `fffffe0016100000`.

The original insertion actually produces page owner/offset, direct or indexed
bucket head, zero prior hash link, object first/tail and page list links,
object hint=PAGE, resident0→1, hashed/tabled flags, external count0→1, and
balanced preemption5→6→5. Original snapshots retain complete CPU/SIMD and
private-stack effects; C models the function's applicable Bus effects.

Strict cases preserve:

* `8108008`: missing multiplier, after real page owner/offset stores.
* `810804C`: missing TPIDR, after real page identity stores.
* `81084F0`: actual nonzero bucket-lock dependency, with thread preemption
  increment already committed.

Evidence: `C/checks.json`, per-case `*-insert-target.json.gz`,
`*-lookup-input.json.gz`, `*-lookup-target.json.gz`, and `C/*-C.json.gz`.
Original targets are saved before C. Cached scopes are reused; the prior
23 lookup ABIs and UPL cases are not executed by this checker.

The next native dependency is the upstream physical page/object/hash-table
and lock inventory. This component replaces prefilled lookup outputs with
actual insertion outputs within its explicit ABI; native page allocation
and the remaining insert policies are still separate work.
