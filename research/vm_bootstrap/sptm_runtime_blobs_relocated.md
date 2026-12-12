# Runtime blob ranges at the actual SPTM base

The two producers now accept an explicit image base. Six optional consumers
run at `74664..74A6C`; the required BootArgs and two optional consumers run
at `74A6C..74D38`. They call `vm_sptm_debug_header_at_reference` for the real
property/required-query bodies, including active PACIBSP, signed-LR stack
stores/restores and actual RETAB in profile8. Linked wrappers and profile7
remain available. Original result layouts are unchanged.

## New target-first results

`Q/sptm-runtime-blobs-relocated/checks.json` records three PASS cases:

| Software function ABI | New words | Ordered accesses | Real PAuth events | Boundary |
| --- | ---: | ---: | ---: | --- |
| Six absent, required BootArgs absent | 692 | 266 | 29 | `FFFFFE0018718A44`, call72904 |
| Six present, BootArgs and two present | 4,080 | 950 | 128 | `FFFFFE00186F8D38` |
| Count39, first two optional ranges present | 500 | 149 | 14 | `FFFFFE0018718A84`, call7516C |

**5,272 new original words** were executed. The common 32,234 original
MMU/full438 ancestor words were reused through CPU, bound-word and complete
ordered-read proof; no passed guest scope was run again. C independently
recomputed its own ancestor tables, keys and live physical backing.

All ordered VA/PA accesses, translation paths, PAuth events, standard keys,
strict boundaries, defined pending arguments and all mutable physical RAM
including private helper stacks agree. RAM sizes are 87,336 / 87,804 / 87,440
bytes. The positive case appends six optional descriptors followed by three
runtime descriptors, producing count9 at `74D38`. The partial case retains
its first actual row39 publication and count40 before the real count-full
diagnostic. The missing BootArgs case retains the actual required-query
stack stores and pending diagnostic. Successful callee services are zero.

The original target is saved before C execution under each case directory.
The C path calls the optional state producer and then passes its own produced
callee-saved state directly into the runtime producer on the same Bus. It
installs no original Frame, output global, descriptor or RAM between them.
The CPU uses physical mappings only, with its real MMU and PAuth enabled.

## Explicit source inputs

The checker declares a raw memory-map node, bounded-query wrapper, raw phase
and count, A5 descriptor storage and CC caller/helper stack. Every block is
separately installed into each recipient after that side independently
produces its ancestor. This is an internal software function ABI; it is not
an admission of native finalDT or a claim that main already reached74664.
A continuous main caller retains its own published node/wrapper, inventory,
stack and phase; neither C entry installs this fixture's globals.

The positive BootArgs range pair is `(c.bootargs_address,4000)` as explicit
metadata for the declared software slot. The six optional and two ExclaveOS
pairs are explicitly labelled software PA/length inputs, with no blob content
backing supplied. Their PAs lie outside the declared RAM window; the targets
consume their descriptor metadata without reading those blob contents.
BootArgs contents are likewise not constructed or copied by these slices.
The established source21 missing-BootArgs boundary remains upstream; the new
missing-case ABI supplies no BootArgs property.

## APIs and state

The existing declared entry points are implemented with their fixed signature:

```
vm_sptm_optional_blobs_at_reference(bus,base,entry,x31,sp,ret,profile,
                                   invoke,opaque,result)
vm_sptm_boot_runtime_blobs_at_reference(bus,base,entry,x31,sp,ret,profile,
                                       invoke,opaque,result)
```

Each also has `*_state_at_reference` with one additional final `state*`
parameter after `result*`. This adds no Bus access. State layout:

```
uint64_t x[31], known_mask, sp, nzcv;
unsigned sp_known, nzcv_known;
```

A normal internal boundary exports mask `3FF80001`: X19..X29 retain the real
callee-saved values, with X19 independently set to the final property name;
X0 contains the actual helper return value. Final X19 is `base+6705` for the
six-optionals producer and `base+6A33` for runtime. The original-tested normal
SP/NZCV are known. Incidental volatile and SIMD outputs remain unknown.
An unsupported/strict exit exports no invented helper Frame. The existing
`result.count` is the last count observed by that producer; a path which
never reads count does not observe its global value.

Python exports `OptionalResult`, `RuntimeResult`, `OptionalState`,
`RuntimeState` (the latter two alias the identical `State` layout), `bindlib`,
`build`, `fixture`, `declare_inputs`, `abi`, `rawcall` and
`reference(...,continuation=...)`. `rawcall(runtime=True)` selects runtime;
its normal default selects the six-optionals slice. A continuous caller can
call those APIs using its existing context. `output_known_mask` intersects
inherited callee-saved knowledge while retaining the independently written
X19. `reference` calls its continuation with both produced states on that
same reader/domain/Bus.

Run in the existing WSL venv:

```
python -u -B research/vm_bootstrap/sptm_runtime_blobs_relocated_check.py
```

Default result path is the root-provided `Q/sptm-runtime-blobs-relocated`
G-backed junction. Inputs, targets and bound words are per case; C source
snapshots, results and differences are in `C-v1`.
The initial JSON tuple/list input comparison was corrected before any guest
execution. `Q=C:/Users/Color_Fox/apple-research-generated/20261210`.
