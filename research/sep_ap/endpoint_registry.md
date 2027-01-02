# SEP discovery catalog and AP endpoint-object registration

This component binds the actual 21G93 AppleSEPManager fileset member and its
Mach-O segments/UUID. It executes 457 original words in nine bounded functions
through the recovered generic Frame/Bus map, plus independent readable C for the
new discovery lifecycle and initialization prefix. No device connection is used.

The experiment distinguishes two target objects: the SEP-advertised service
catalog and the AP-side endpoint-object table. The hypothesis is that an FD
TYPE=0 advertisement produces catalog bytes without registering a new AP object;
TYPE=1 activates that catalog row and reaches actual nub allocation. A write to
the AP global table during those messages would contradict this hypothesis.

## Actual producers and dispatch binding

- The 32-pointer AP object table is `K+ad79b00`. Its located publisher is
  `K+9501b28`, inside the complete `AppleSEPEndpoint::initWithOptions` function
  `95018dc..9501b70`. Its index is a UInt32 loaded from endpoint `+60`.
  The target checks the existing entry, builds endpoint resources, takes the
  manager `+a50` simple lock, drains/requeues prior messages, publishes the
  pointer, unlocks/restores interrupts, and clears endpoint `+a4/+a8`.
  The map contains the complete function; this experiment does not supply
  successful allocation, superclass initialization or lock service results.
- Manager `+e0` is published at `95172e4` from `BL 94f67a0`.
  The constructor and metaclass strings identify **AppleSEPDiscovery**, instance
  size `a98`, metaclass `ad79970`, superclass AppleSEPEndpoint `ad79ad8`.
  Its vtable is `7cf7c28`; the original authenticated `+118` fixup points to
  `950238c`, which queues the received message using `9501c5c`, then signals its
  workloop through `+f0`. This ingress/locking machinery is a separate boundary.
- Discovery `_init` is `94f6820`. It signs callback `94f6884` with APIA modifier
  `1810`, calls actual superclass endpoint initialization with endpoint `fd`,
  then initializes discovery count `+a90` at `94f6870` after success.
- The complete callback is `94f6884..94f6b30`. It executes the real vtable
  `getWorkLoop` getter and `IOWorkLoop::inGate` body. The latter reads the actual
  declared gate owner and compares it with `MRS TPIDR_EL1` at `8647614`.
  With no explicit architecture sample, execution stops at that MRS.
- FD TYPE=0 inserts a packed 10-byte row at `object+a9+count*10`:
  byte0 inactive flag; bytes1..4 name UInt32; byte5 endpoint number;
  bytes6..9 version bytes written later. The advertised count is at `+a90`.
  Actual stores are `94f6ae0/ae4/ae8/af0`.
- FD TYPE=1 locates the row by endpoint, writes active=1 at `94f6a84` and four
  version bytes at `94f6a90/a98/aa0/aa8`, then tail-calls `_exposeNub` at
  `94f6b90`. Its actual factory `94f6050` calls typed allocation `8581240`
  from `94f6078`, with view `K+7d00758` and size `98`.

Here `K=fffffe0000000000`; offsets are hexadecimal. `source.json` retains
the original bytes, complete ranges, selected chained fixups and class binding.

## Explicit component entry contracts

The true `_init` experiment starts with independent LAB object storage, caller
Frame, stack and software QARMA5 IA/IB/DA keys. It follows the real virtual
registration call and stops at superclass function `K+a144420`. The stopped
Frame still contains the signed callback and original owner/action arguments;
neither the AP table nor the `_init` count initialization has been produced.

The separate callback lifecycle starts at the actual callback function entry.
Its LAB preconditions are an already available discovery object/workloop/gate,
explicit callback-entry catalog count=0, a gate-owner thread identity, and a
matching ordered TPIDR sample selected by the caller. The count=0 is an explicit
component input derived from the observed `_init` postcondition; the experiment
does not report that `_init` completed. Subsequent rows/count are produced only
by target instructions and carried forward on this lifecycle's own Bus.
Object/stack addresses and software keys are LAB inputs. No physical RAM,
native SEP response, native keys or native registration success is supplied.

## Community comparison

Pinned m1n1 `1c6e5d8914628250709350418546f6bdc426f8cd`
`proxyclient/m1n1/hw/sep.py`, `SEP._handle_ep_discovery`, consumes FD TYPE=0,
uses PARAM for the endpoint, interprets DATA as a big-endian FourCC, and assigns
two Python dictionaries. The target uses those same packet fields, stores the
raw UInt32 name in its little-endian packed row, checks endpoint/name identity
collisions, bounds the catalog to 253 rows, and handles TYPE=1 activation and
version bytes. A duplicate advertisement reaches a diagnostic; conflicting
name/endpoint rows reach an assertion. These are distinct from publishing an
AP endpoint object in the 32-slot table. The community's 8-bit advertised
endpoint namespace therefore does not establish Apple's AP registration policy.

## New result

`Q/sep-endpoint-registry/checks.json`: eight new paths PASS, 494 original
instructions including the attempted missing architecture read. Original A64
and map match complete GPR/SP/NZCV/Q, complete own RAM, and ordered RAM bytes.
Unicorn splits some stack LDP callbacks into two 8-byte reads while the map
reports one 16-byte callback; the report preserves that shape difference.
Readable C matches persistent RAM and ordered persistent accesses, excluding
prologue/epilogue stack storage represented by the original-word execution.

The new lifecycle produces LAB `LAB0`/endpoint7 and `LAB1`/endpoint31 catalog
rows (count2), then activation/version bytes `01 02 03 04` for endpoint7 and
stops at the real typed allocation entry `8581240`. A saved FD TYPE=3 input is
also consumed by this new callback and reaches its actual diagnostic. The
default missing-thread, duplicate and collision paths preserve their stops.
The global AP pointer table remains absent throughout, rather than being
prefilled as a registration result. The final checkpoint is
`activate-7-typed-allocation-boundary/checkpoint.json.gz`.

```sh
/home/researcher/apple-research/.venv/bin/python -B \
  research/sep_ap/endpoint_registry_check.py \
  --q "$Q" --artifacts "$P" \
  --kernel "$P/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload"
```

Completed per-case results in `progress.json` are reused when finishing this
experiment; accepted old send/receive/codec target checks are not rerun.
`endpoint_registry.restore(path, source, artifacts)` restores only this
component's saved Frame, sparse RAM, software PAC profile and ordered sample
cursor. `restore-checks.json` records its zero-instruction restoration check.
Next execution requires the actual typed allocator lifecycle for the nub, or
the superclass/heap/locking dependencies of AP object registration.
