# VM page object-free preparation

`free_prepare_object.c` implements target **810A8EC..810A9F8**,
`vm_page_free_prepare_object(page, remove_from_hash)`. This is object cleanup
and page-record preparation. The subsequent physical free-list operation is
`vm_page_release@810736C`; queue preparation is `810A688`.

The target is the saved 21G93 T8132 KC, XNU `10063.142.1~1`, with executable
identity to the project's 21G101 target already established. Public source
context is XNU `10063.141.1`, `osfmk/vm/vm_resident.c`.

## Implemented behavior

- A tabled page calls the actual `page_remove.c` implementation at 810A964.
  Its ordinary hash/list/counter/owner/offset changes occur on the same Bus.
- A wanted page clears its wanted bit and reaches real wakeup `8047C54`.
  That callee remains pending when no implementation is provided; prior
  removal and flag writes remain visible.
- A private page clears private, sets fictitious, and writes PPN `-1` only
  for a record outside the target `vm_pages` array.
- An existing fictitious record returns without page initialization.
- Ordinary initialization clears the two leading 64-bit links, loads the
  **original KC constant vectors** at `700E780` and `700EAE0`, writes the
  target initialization template, and preserves bit27 (`lopage`).
- Outside `vm_pages`, the original 32-bit physical-page number at +30 is
  read before reset and restored. Inside the array, no +30 read/write occurs.

Constants are 32 file-backed bytes from the kernel's `__TEXT,__const` section.
`source.json` records both exact vectors and their owner. They are immutable
image inputs, separate from supplied runtime physical-page/VM metadata.

## New evidence

`Q/vm-free-object/C/checks.json`: **9 new inputs, 1,244 retired original
instructions**, independent C first-run PASS. Ordered applicable accesses,
all nonprivate RAM bytes, architectural requests and strict boundaries agree.

| New input | Original instructions | Result |
|---|---:|---|
| Real single insert -> prepare -> lookup | 245 | Real removal/init; lookup NULL |
| Real two inserts -> prepare both -> lookup | 450 | Resident/list/hash drained; lookup NULL |
| Real remove, init constant absent | 213 | 810A948 read fault, prior changes retained |
| Real remove, wanted flag | 204 | 8047C54 pending after real wanted-bit clear |
| Unowned external lopage record | 34 | Template restored, lopage/PPN preserved |
| Unowned vm_pages-array record | 30 | Template restored, +30 untouched |
| Private external record | 28 | Becomes fictitious, PPN=-1 |
| Private array record | 25 | Becomes fictitious, +30 untouched |
| Existing fictitious record | 15 | Preserved and returned |

The first four inherit the exact retained Bus after lifecycle insert stage
02 or03; object lock remains held. The wanted flag is a declared new caller
input. The last five declare separate unowned-page function ABIs from the
lifecycle's virgin **input**, with explicit flags/PPN/array range. No old
insert or lookup scope was reexecuted. New call frames use the existing
PAuth-inactive, opaque-return, serialized single-PE ABI.

Every original target and C result is saved before its comparison. Only the
callee-private stack `[INSERT_SP-180, INSERT_SP)` is excluded from semantic
RAM/ordered-access comparison; caller-visible RAM is retained.

## Remaining inputs

Native physical-page production, queue inventory and BootArgs are unchanged
dependencies. Object preparation does not publish a physical free page.
Wired, contention, ledger and other unsupported `page_remove` paths retain
their existing target boundaries. Wanted-page wakeup remains a real callee
dependency. No successful allocation, wakeup or free-list service is supplied.

```sh
/home/researcher/apple-research/.venv/bin/python -B \
  research/vm_upl_lifetime/free_prepare_object_check.py
```

The checker reuses immutable saved target/C outputs; run changed inputs only.
