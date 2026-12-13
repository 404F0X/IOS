# Layout region production and recursive sorting

The real `89094 BL88618` now calls the complete qsort closure through
`sptm_boot_layout_sort.c`. Region coalescing, comparator PACIA, qsort
partitioning/recursion and the return to `89098` share one live Bus.
`SPTM main` and the native loader remain upstream of this explicit ABI.

The new raw input contains twenty 40-byte descriptors with deterministic
page-count permutation and raw output storage. Actual `88618` produces
twenty 24-byte region records and its signed comparator. The original
checkpoint at its qsort tail is resumed without memory declaration or
comparator replacement; C independently recomputes the entire producer
and sorting call from its own raw input and MMU/PAuth ancestor.

`Q/sptm-layout-recursive-sort/report-v2/checks.json` reports
`PASS_LAYOUT_PRODUCED_REGIONS_RECURSIVE_SORT`: 5099 new original words,
1875 ordered accesses, 86932 full mutable physical bytes and 96 PAuth
events match. Four sort entries perform 71 comparisons and 27 swaps.
All complete PA/VA/page-count/tag records retain their associations and
sort in descending page-count order. Known GPR/SP/NZCV and actual SIMD
state match. There are no pending callees or strict faults.

The first comparison assumed SIMD preservation, overlooking actual
`8864C LDR Q0`. Its failed report remains in `C-v1`. The corrected report
derives Q0 from C's own two 8-byte reads at that PC and preserves the
other declared SIMD registers. This correction reruns neither target
nor C. Original targets and all independent C output are retained.

Reproduce in the established WSL environment:

```text
python -u -B research/vm_bootstrap/sptm_layout_recursive_sort_check.py
```

The older same-layout source-workspace scope still has its independently
verified three-row input. This new twenty-row scope covers its actual
consumer closure with explicitly supplied descriptors; its native
descriptor producer and continuous main caller remain to connect.
