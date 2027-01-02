# SPTM IO-row sorting: reused Apple Libc algorithm

`vm_sptm_io_sort_rows` now compiles and executes a derivative of Apple's
published Bentley–McIlroy qsort. Five new raw-array cases match every output
byte and the comparison count of the original T8132 SPTM instructions.

## Source and target binding

Upstream: [apple-oss-distributions/Libc, stdlib/FreeBSD/qsort.c](https://github.com/apple-oss-distributions/Libc/blob/a61a5933206342413af76579500f313a045c1c33/stdlib/FreeBSD/qsort.c),
commit `a61a5933206342413af76579500f313a045c1c33` (`Libc-1534.100.14`).
The 1992/1993 UC Regents three-clause BSD notice remains in the C file.
The unmodified 8,215-byte source is saved at
`Q/sptm-io-sort/upstream-qsort.c`; its SHA-256 is
`0f4692a3a9177e1dcd35f5a73552359e644ff13489896fe2309840048b7f575e`.

`source.json` binds all 793 saved words from `sort_words.py` to the actual
`P/firmware/sptm.t8132.release.im4p.payload` Mach-O segments, UUID
`d7b130b0-aa5f-3650-9f39-44c9a423826e`. Offsets below use
`B=0xfffffff027000000`:

- The real caller runs `8A218..8A230`: comparator address, `PACIA`, 24-byte
  stride, then `BL 6D014`. Return boundary is `8A234`.
- The qsort thunk/body starts at `6D014/6D01C`; insertion helper is `6D77C`,
  median-of-three is `6D934`, and the swap helper is `6DB0C`.
- Comparator `86660` reads `(start,length)` from each row. It returns +1 if
  `b.start+b.length <= a.start`, otherwise -1 if
  `a.start+a.length <= b.start`, otherwise 0. Additions wrap at 64 bits.
  The third 64-bit word travels with its row and is not compared.

The source derivative preserves `n<=7`, median-of-three/ninther selection,
equal-key partition swaps, the `1+n/4` insertion-swap budget, and recursion
on the smaller partition. Confirmed target differences are explicit:
depth-limit/heapsort code is removed; element-size zero returns early; the
two partition byte lengths are truncated to unsigned 32 bits at
`6D698/6D69C` before recursive division. Earlier vector-swap lengths remain
full width. Host changes are limited to the private wrapper name, unused
annotation, pointer-alignment cast, explicit unsigned conversion already
implicit in upstream `MIN`, and the fixed IO comparator/API.

## API

```c
int vm_sptm_io_sort_rows(void *rows, size_t row_bytes, size_t count,
                        uint64_t *comparisons);
```

`row_bytes` is the available buffer capacity in bytes; each record is exactly
24 little-endian bytes, `(uint64_t start, length, opaque)`. The function sorts
that raw buffer in place. It returns 0 on success and 1 for a null nonempty
buffer, multiplication overflow, or insufficient capacity. `comparisons`
may be null. A zero-row call returns successfully without accessing rows.

This is the sorting algorithm's semantic boundary. It does not implement the
generic target's fat-pointer checks, ordered Bus accesses, stack/register
effects, BRK paths, or authenticated-pointer fault behavior. The currently
tested caller uses aligned 24-byte rows; generic integer/byte swap branches
and multi-gigabyte partition truncation are untested.

## New target-first experiment

`Q/sptm-io-sort/experiment.json` records the hypothesis and failure criteria.
The original targets were saved before the C derivative was written. Inputs
are new raw arrays, not sorted outputs or old CPU/RAM snapshots. The DT case
reads the original 2,112-byte/88-row property at offset 278576 under
`/device-tree/defaults` in `DeviceTree.j717ap.im4p.payload`.

The original caller and its complete sorting closure execute directly in
Unicorn CPU model MAX (3), EL1, with the four SCTLR pointer-authentication
enable bits clear and a declared software canary
`0x13579bdf2468ace0`. `PACIA`, `PACIBSP`, `BLRAA`, and `RETAB` execute as
machine instructions; the observer verifies their actual next states.
No host callback changes the PC or supplies authentication success. All five
targets return at `8A234` with an empty strict-fault list.

| Fresh raw input | Original instructions | Comparisons | C result |
| --- | ---: | ---: | --- |
| Actual DT 88 rows | 32,132 | 527 | Exact bytes/count |
| Reversed disjoint 7 rows | 1,988 | 21 | Exact bytes/count |
| Reversed disjoint 8 rows | 1,567 | 18 | Exact bytes/count |
| Equal keys, 8 distinct opaque tags | 1,036 | 10 | Exact bytes/count |
| Overlapping 12 rows, distinct tags | 1,782 | 22 | Exact bytes/count |

Total: **38,505 new original instructions**, **598 actual BLRAA calls**.
The DT case exercises ninther selection and a budgeted-insertion failure
followed by quicksort continuation. The 7-row case exercises the small-table
threshold; the 8-row case enters partitioning. All cases use long-word swaps.
The report derives insertion-budget exhaustion from the saved
`6D690 -> 6D694` edge, not mere reachability of `6D694`.

Equal-key output tag indices are **`[7,1,2,3,4,5,6,0]`** for both target and C.
The target is unstable. The overlapping case also matches complete tagged
row order, including the comparator's nontransitive overlap equality.

Original traces, accesses, CPU events, raw inputs, and full outputs are in
`Q/sptm-io-sort/*-target.json.gz` and `inputs.json.gz`.
`checks.json` and `C-v2/checks.json` hold the five passing results. The first
host compilation's signedness warning is retained in `C/build.log`; the
explicit upstream unsigned conversion fixes it in `C-v2`. Cached target
records were reused during that compiler fix and report-only coverage fix.

Command (from R in the existing WSL environment):

```text
/home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_io_sort_check.py --targets-only
/home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_io_sort_check.py --reference-name C-v2
```

The C library is compiled with `gcc -std=c11 -O2 -fno-strict-aliasing -Wall
-Wextra -Werror -shared -fPIC`. No native Bus output was installed. The
remaining integration is the caller's PC-aware continuation around this
explicit semantic component.
