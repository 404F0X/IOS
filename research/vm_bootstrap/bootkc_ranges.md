# BootKC ranges from the real DT queries and pointer writer

`bootkc_ranges.c` implements the actual 21G93 inline block for
`arm_get_bootkc_ranges_from_DT` and the minimum real firmware pointer-chain
producer needed by its constant-name table. All addresses below are offsets
from `B=0xfffffe0000000000` unless explicitly low software ABI addresses.

## Boundaries and API

There is no independent target function/RET for the public source's static
`arm_get_bootkc_ranges_from_DT`: it is inlined in `arm_vm_init`
(`814FEDC..8151668`). The exact block is **8150E04 -> 8150F60**.
Lookup is `8150E34 -> 8700A50`; property lookup is `8150E90 -> 8700D6C`.
Both are direct calls to `vm_secure_dt_reference` on the same Bus, including
real lookup/property/skip/string helper execution. No successful service
stands in for a DT query.

The cold static ranges are `ABEB8A8` (5*16 bytes), count `ABEB8F8` (4 bytes),
and total pages `ABEB8FC` (4 bytes). Their exact original declaration comes
from the KC's `__DATA.__bss`; only this proven 88-byte zero declaration is
admitted. Outputs are count `7A65470`, ranges pointer `7A65478`, and page count
`AB81D98`. The implementation preserves sparse property index slots, requires
property size16, floors lengths to14-bit pages, and caches only when count is
nonzero. Failed /chosen/memory-map lookup publishes count0/NULL/pages0.

The unchanged `bootkc_ranges.h` API dispatches on entry:

* `ENTRY=8150E04`, `BOUNDARY=8150F60`: ranges block.
* `FIXUP=A8C8394`, `FIXUP_END=A8C84F4`: actual one-page fixup chain.

Both stop at actual internal boundaries with `returned=0`. `Result.value`
matches the target's X0 at that boundary; `range_count` and `total_pages`
report range semantics. In particular a cache-hit block can preserve input
X0=0 while publishing page count11.

The page loop also reaches this same internal boundary with W8/W16 error
flags when the format or base-pointer index cannot be processed. These live
flags are not exported by the current result structure; resuming the full
native parent requires their implementation. `status=0` here identifies the
scoped internal boundary rather than completion of the whole loader.

Python exports `bind(k)`, ctypes `Result`, `declare_inputs(k,c,stack=0x9e00000)`,
`abi(c,ENTRY/FIXUP)`, `fixture(k,properties=None,chosen=True)`, and `inputs(k)`.
`declare_inputs` records `c['bootkc_geometry']`; the default private stack is
`9E00000..9E04000`, SP=`9E03E00`. `abi` supplies complete GPR/SP/Q/NZCV and
actual stop boundary. An integrating caller supplies and really initializes
its own DT through the SecureDT producer. `fixture`/`stage_abi` demonstrate
that sequence using `secure_dt_check`'s raw ADT encoder and initializer.
Link `bootkc_ranges.c` and `secure_dt.c`; C profile is7.

## Actual prerequisite for the name table

The original `7A64000` five-name table contains unresolved chained pointers,
starting with `00100000000578BE`. Installing resolved pointers on the host
would skip a real producer. Instead the actual one-page loop runs from
`A8C8394` to `A8C84F4` and performs the real store at `A8C8498`.

The current firmware's LC_DYLD_CHAINED_FIXUPS starts at file `3E98000`;
matched `dyld_chained_starts_in_segment` is file `3E98048`, page size4000,
format8, segment offset9C0000, page index40, page_start0. This page begins
exactly at the name table and contains **804** chain nodes, **411** carrying
authentication bits. Input metadata and every pointer word are original
file bytes. The explicit public `basePointers` argument is
`[B+7004000,0,0,0]` at low software address `1940000`; it is a function input,
not a query result or installed collection global.

The target's real PAC instructions execute under the declared Unicorn MAX
CPU3/PAuth-inactive software profile; the C path retains all applicable
metadata/base/table reads and pointer writes under that same profile. This
executes a real chain writer and produces the five property-name pointers.
Full native loader traversal, active PAC signing and native admission remain
outside this component.

Current `declare_inputs` admits only the804 actual chain fields, merging
adjacent fields. It omits nonchain page holes that contain independently
owned early-VM output carriers such as `7A64CA0`. File bytes and strings have
exact file-offset provenance; immutable overlap is checked byte for byte.
Raw output backing preserves recipient bytes. No host parser installs range
query results, resolved name pointers, or a populated range cache.

## Executed evidence

Artifacts are `../../bootkc-dt-ranges/` relative to the repository.
`experiment.json` precedes new original execution; `source.json` binds exact
words and parent LC_FUNCTION_STARTS ranges. All target files were saved before
C execution. Original DT-helper independent cases were not rerun.

`checks.json` and `C2/checks.json` pass four new component inputs:

* Five properties: real init -> fixup -> range scan -> cache hit; 5 ranges,
  11 pages. Fixup is31978 original words; scan2872, cache hit15. The complete
  case has4130 ordered public accesses and19097 applicable RAM bytes.
* Sparse properties: only slots1 and4 populate, yielding2 ranges/5 pages;
  an8-byte BootKC-rw property is skipped. Cache hit is again15 words.
* Missing chosen node: publishes NULL/0 and reaches8150F60.
* Original unresolved table: keeps the real strict read fault at8125B94,
  address `00100000000578BE`, width1. Its diagnostic target is retained.

There are **38349 newly executed original words** across these inputs. The
shared fixup and identical initializer prefixes use matching ABI and complete
ordered-read proofs rather than rerunning original instructions. Public
ordered read/write beats, all applicable nonprivate RAM, strict PC/address/
width, boundary X0, boundary/return status and architecture event streams
match. Private helper/inline scratch stack is excluded; published outputs
and the complete original supplied image state remain compared.

The first saved input fixtures supplied a complete file-backed16KB page.
The current narrower source admission removes only unaccessed nonchain
holes; `narrow-input.json.gz` is its unexecuted raw input, and
`narrow-source-admission-read-proof.json` proves equality of every original
ordered read for init/fixup/ranges/cache with zero new original execution.
A raw CC carrier at7A64CA0 was also checked to retain recipient ownership.
`C/` retains the earlier checker assertion diagnostic; final results are C2.

Run from the repository under the established WSL environment:

```
/home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/bootkc_ranges_check.py --reference-name C2
```

Public source correspondence: xnu-10063.141.1
`osfmk/arm64/sptm/arm_init_sptm.c:1166..1210,1714` and
`osfmk/mach/dyld_kernel_fixups.h:75..209`.
