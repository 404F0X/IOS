# Kernel collection publication and Mach-O adjustment

`kernel_collection.c` implements readable PC-aware Bus C for the real 21G93
`PE_set_kc_header` (`B+A8C8C04..A8C8CC4`),
`kernel_collection_adjust_mh_addrs` (`B+A8C8880..A8C8C04`), and its fileset
member helper (`B+A8C8620..A8C8880`). `B=0xfffffe0000000000`.

The explicit software ABI uses the same immutable firmware KC as source,
outer MH_FILESET at `B+7004000`, kernel member at `B+700C000`, and slide zero.
Every header/load-command and nlist input has a file-offset receipt. The checker
admits complete actual header command areas and actual nonempty LC_SYMTAB
arrays, not arbitrary zero-filled segment tails. The file-origin receipt stays
immutable while the caller's Bus copies are writable by the real relocator.
Existing recipient overlap must match immutable source bytes; raw output
storage preserves recipient ownership. Default stack is `9D00000..9D08000`,
SP=`9D07F00`; SP and SP+8 contain the two explicit public stack arguments.
All other stack bytes are private to this component.

No completed collection globals, prior runtime image, native admission flag,
physical-memory inventory, allocator success, or successful callee service is
an input. Public output cells start as raw CC storage. The separate native
`arm_slide_rebase_and_sign_image` also performs chained fixups and PAC before
its inlined publication; that whole native function is outside this producer.

## Integration

`kernel_collection_check.py` exports:

* `SET`, `ADJUST`, `CHILD`, `HEADER`, and ctypes `Result` matching the header.
* `bind(k)` -> `(words, decoded, actual_function_source_receipt)`.
* `inputs(k)` -> fresh setter and independent adjust INPUT dictionaries. Neither
  dictionary contains the other's completed outputs. `prepare(k)` returns the
  first dictionary, including all raw member/symbol input blocks.
* `declare_inputs(k, c, members=True, stack=0x9d00000)` -> geometry; appends only
  missing original input bytes/raw carriers to an earlier recipient. Geometry
  contains `header`, `slide`, `stack`, `sp`, and `private_ranges`. Source bytes
  overlapping recipient input are checked for exact equality; raw storage does
  not replace recipient bytes. `members=False` is enough for the setter.
* `abi(c, entry)` -> complete entry/registers/SP/Q/NZCV software stage ABI.
  Call after `declare_inputs`, which records `c['geometry']`. Stages use x30
  return sentinel `110000`. The profile argument to C is **7**, with Unicorn
  MAX CPU3/PAuth inactive and opaque function returns. There are no LSE or
  architectural service operations in these three functions.
* C entry `vm_kernel_collection_reference` uses the unchanged public header;
  link `kernel_collection.c`. On a new recipient Bus call SET then ADJUST;
  retain resulting Bus writes rather than transplanting saved target RAM.

Setter ABI is `w0=1, x1=header, x2=slide`; it scans all top-level load commands
and publishes `7AD5400=header`, `7AD5420=slide`, and `7AD5440=min(vmaddr)+slide`.
Adjust ABI is `x0=header,x1=slide,w2=0,x3..x6=B+79D8960/968/970/978,x7=0`,
with incoming `[SP]=[SP+8]=0`. It really visits every member, writes member
segment/section addresses and eligible symbol values, adjusts outer
LC_FILESET_ENTRY addresses, and computes collection bounds. The symbol helper
retains the original short-circuit name comparison, n_type byte read and each
eligible n_value read/write, even when slide is zero.

The C model retains target-PC ordered Bus beats, exact first missing read or
write, and pending unknown callees. Invalid kind reaches the real panic call
at `A8C8CC0 -> 872D078`; it does not return allocator/service success.

## Executed evidence

Results are in `../../kernel-collection-producer/` relative to the repository:

* `experiment.json` precedes all new original runs; `source.json` contains
  actual firmware words and LC_FUNCTION_STARTS ranges.
* `inputs.json.gz[0]` and `[1]` are setter/adjust raw inputs;
  `setter-target.json.gz` and `adjust-target.json.gz` were saved before C.
* Setter returns after **2200** original words, with **624** ordered public
  accesses. Adjust returns after **115778** original words, visits **292**
  members and has **33312** ordered public accesses. Both compare **484716**
  applicable nonprivate RAM bytes and match strict status/return value and
  applicable architectural observations. Q, SP and callee-saved registers are
  preserved by the actual return paths; no architectural callbacks occur.
* Produced bounds: lowest/lowestRO=`B+7004000`, highest=`B+AEA0000`,
  highestRO=`B+A8CC000`. `A8C8BAC` performs the highest output store.
* Three additional strict inputs preserve missing command-word read at
  `A8C8C6C` (`header+38`, 4 bytes), missing member ncmds at `A8C8628`
  (`B+700C010`, 4 bytes), and the unknown panic dependency at `872D078`.
  The first strict case's retained filename describes its originally intended
  field; the actual raw header places an LC_SEGMENT command word at that byte.
  Original targets and diagnostic metadata are retained under their first
  names. Their runs execute 29, 734 and 14 additional words respectively.
* `checks.json`, `C/checks.json` and per-case differences contain exact ordered
  public-access, applicable RAM, strict-stop, pending-call and return checks.
  Private stack contents are excluded; the two public stack args are included.
  Already saved successful original scopes are not rerun.

Run from the repository in the WSL environment:

```
/home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/kernel_collection_check.py
```

Public source correspondence is `pexpert/gen/kcformat.c:79..104`,
`osfmk/arm64/sptm/arm_init_sptm.c:217..265`, and
`osfmk/mach/dyld_kernel_fixups.h:331..519` in xnu-10063.141.1.
