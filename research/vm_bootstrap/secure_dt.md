# SecureDT initialization and query helpers

`secure_dt.c` is structured independent C for the current 21G93 kernel's
SecureDT initialization, lockdown, lookup, property traversal, property
skipping, recursive child skipping, and signed-byte string comparison.
The algorithm source is `xnu-xnu-10063.141.1/pexpert/gen/device_tree.c`;
the target identifies itself as the 142.1~1 variant. Target instructions,
function bounds and all operation PCs are bound from the current payload,
rather than assumed from the public baseline.

## Entry points and ABI

All offsets below are relative to `K=0xfffffe0000000000`.

| Entry | Behavior and arguments |
| --- | --- |
| `87007FC` | `SecureDTIsLockedDown`: the actual SPTM body returns 1 |
| `8700A50` | `SecureDTLookupEntry(X0 searchPoint, X1 path, X2 foundEntry)` |
| `8700D6C` | `SecureDTGetPropertyInternal/Region(X0 entry, X1 name, X2 valueOut, X3 sizeOut, X4 regionStart, X5 regionSize)` |
| `8700C70` | `skipProperties(X0 entry)` |
| `8700F14` | recursive `skipTree(X0 entry)` |
| `8125B88` | `strcmp(X0 string, X1 string)`, signed-byte difference in W0 |
| `8702F1C` | inlined initializer: reads `PE_state.deviceTreeHead@7AD5560` and size at `7AD5570` |
| `8702F2C` | checked inlined initializer with original X8=tree and X9=size |

Both initializer snippets stop at the real `8702F60` boundary before its BL,
set `returned=1` for this declared fragment ABI, and retain incoming X0 as
`value`. They publish DTRootNode/DTSize/DTEnd/DTInitialized through actual
writes at `8702F38/40/4C/5C`. Other supported entries return to the supplied
opaque `return_pc`. Successful query return is 1, error is W0=`ffffffff`.
`SecureDTGetProperty` is inlined into this target's callers as the six
argument region helper; there is no invented four argument entry.

The shared `secure_dt.h` defines the API and result. Use profile7 for the
same software component's inactive-PAuth and opaque returns. Missing
opaque-return support remains strict at each original PACIBSP. No helper
installs architectural state, native BootArgs, native DT ownership, or a
successful external service result. Panic and stack-check failure stop at
their actual external callee boundary with original call PC and arguments.

The caller supplies its actual callee-entry SP. Lookup has a 0xE0-byte
frame; property has a 0x80-byte frame; skipProperties has 0x30; skipTree has
0x40 per recursive level. Therefore lookup plus property needs 0x160, and
lookup plus recursive skip needs `0xE0 + depth*0x40 + 0x30`. There are no
public incoming stack arguments. Lookup's canary is read from `K+AB4D000`.
The caller's output pointers remain public; panic varargs export the
innermost SP through SP+0x20 and are included in comparison. All actual
stack loads/stores still use the Bus and preserve strict missing-memory
PC/address/width even where private spill bytes are excluded from equality.

## Fixture and composition helpers

`secure_dt_check.py` exports:

- `bind(k) -> (words, decoded, receipt)`, using complete member
  LC_FUNCTION_STARTS bounds for the six ordinary helpers and explicit
  ranges for the initializer and its overflow path.
- `Result`, matching the shared header's ctypes layout.
- `encode_node(properties, children=())`, a raw ADT encoder. Properties
  accept a dictionary or `(name, bytes)` pairs; child values are encoded
  raw node bytes. It does not parse or answer a query.
- `fixture(k, tree=None, tree_address=DT, sp=SP)`, caller-owned tree bytes,
  raw 0xCC global/output backing, actual immutable `name` literal, private
  stack, and explicit software guard `0x7431534741524454`.
- `init_abi(c, via_pe=False, base=None, size=None)` and
  `abi(c, entry, args=(), sp=None, return_pc=RETURN)` for explicit entry ABIs.

The default small tree includes `/chosen/memory-map`, BootKC-ro/rx raw
16-byte ranges, and an earlier sibling containing a grandchild, so lookup
must execute actual sibling/subtree skipping. Root can encode its own
complete software or firmware-template input and use the same API. A raw
fixture is uninitialized: execute the original or independent C initializer
to produce globals before querying. Query C inputs use C's own independent
initializer checkpoint plus explicit raw caller input edits. Per-query
`*-producer-read-proof.json` records complete byte equivalence with saved
query inputs and reuses existing passed results without executing prefixes.

## Saved experiment and result

`Q/secure-dt-helpers/experiment.json` predates target runs. Every target was
saved before C compilation. `source.json` retains the target words, and
`inputs.json.gz` plus per-case `*-target.json.gz` retain CPU/RAM boundaries.

`checks.json` and `C3/checks.json`: **PASS_SECURE_DT**, 34 new ABIs,
**5,458 retired original instructions**. All returned values, strict
status/PC/address/width, ordered public accesses, applicable RAM,
architecture events, and escaped panic arguments agree. Cases include
nested and relative lookup; root/empty/trailing/double-slash paths;
63-byte component boundary; present/missing/next property; null input;
recursive subtree skipping; SPTM lockdown; signed-byte strcmp; raw and PE
field initialization; null initialization and the resulting query error;
missing initialized/guard/path/name/output storage; region-boundary panic;
and initialization overflow's real first missing stack store at `870321C`.
No native BootArgs or existing startup scope is executed. Successful
callee services and host-published DT globals are both zero.

`C` and `C2` retain the failed `-Werror=clobbered` builds and exact source
snapshots. `C3` retains the corrected source, clean build log, independent C
outputs and differences. Moving return-boundary selection before setjmp
resolved the compiler diagnostic. Build flags are
`gcc -std=c11 -O2 -Wall -Wextra -Werror -shared -fPIC`.

Reproduce with the project WSL interpreter; existing original and C results
are cached and read-proved:

```
/home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/secure_dt_check.py --reference-name C3
```

Native handoff BootArgs, DT placement and hardware lockdown provenance are
upstream inputs. This module provides the genuine target helpers and
explicit raw software tree ABI needed to connect those producers.
