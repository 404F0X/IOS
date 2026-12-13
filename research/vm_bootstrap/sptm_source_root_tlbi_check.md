# Produced root metadata reaches the real TLB dispatcher

`Q/sptm-source-root-tlbi/C-v1/checks.json` is `PASS_SOURCE_ROOT_TLBI`.
The source/layout producer allocates root PA `30086A8000` and writes its
kind8 metadata. The actual `86C4C` consumer now reads that row, selects
`86EE0 VAALE1IS X9`, retires it on its own live CPU and authenticates its
return. It executes 75 new original instructions; the 65,508-word original
producer is reused without guest reexecution. Independent C recomputes
the complete raw source/layout chain and consumes its own products.

The previous restrict experiment stopped at `86C78` because its raw fixture
lacked root metadata. This new chain obtains the row from the actual
`87334/87544` allocation path. It declares no root, metadata row, region,
page table or output value. The explicit function ABI sets X0 to its own
published root, X1 to its own first descriptor's actual assigned VA
`FFFFFE0019FA4000`, X2=1 and X3=1. The return marker is `base+89094`.
SP, remaining GPRs, stack and RAM retain the current recipient state.

The actual lookup returns dense row VA `FFFFFE00190A1AA0`, kind8. The
dispatcher selects word `D50883E9` with operand `0FFFE0019FA4`; `emitted=1`
and `returned=1`. All 541,726 cumulative accesses and VA/PA paths, 874,048B
mutable physical RAM, PAuth/standard keys, known GPRs, SP/NZCV and preserved
SIMD match. Known mask `7FFB0F0F` retains unknown X4. Strict/pending and
successful callee-service lists are empty.

The action uses the previously probed Unicorn2.1.4 UC_TLB_CPU contract:
one PE, synchronous Normal RAM, actual instruction on the existing CPU.
It performs no host TLB flush. Native hardware completion, a real main
caller and the two outer retype/restrict returns remain separate boundaries;
this case proves the produced-root dispatcher connection.

Run in the existing WSL analysis environment:

```text
python -u -B research/vm_bootstrap/sptm_source_root_tlbi_check.py
```

The original target precedes the C run. Its saved producer checkpoint is
used only on the original side; target state is never supplied to C.
Evidence includes raw input, dispatcher ABI provenance, target/source,
ancestor proofs and the independent C build/results under the G-backed Q
directory. The dispatcher C implementation itself required no change.
