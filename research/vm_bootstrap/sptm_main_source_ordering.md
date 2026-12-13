# Same-main DSB completion and owned CPU bank read

`Q/sptm-main-source-ordering/C-v1/checks.json` records
**PASS_SAME_MAIN_SOURCE_ORDERING**: **8 new original words**, one ordered
RAM read and four architecture events. Both DSBs complete with counters
**2,579,141 prior public accesses / 854,296 prior public writes**. Actual
`8938C MRS TTBR0_EL1` reads **`0x3008694000`** from each own software CPU.
The following load consumes the produced second root **`0x30086AC000`**;
the actual comparison takes the path to **`893A4 MSR TTBR0_EL1,X8`**, which
remains strict before execution (word `D5182008`).

Complete **1,041,022-byte RAM**, keys, ordered read/path, all architecture
events, known GPRs (`0x7ff80301`), SP/NZCV, pending state and before/after
TTBR0 banks match. Both banks remain `0x3008694000`. C's three completed
software CPU instructions have their actual own translation/fetch proofs
in `C-v1/C.json.gz` under the inherited `PAuth_fetches` journal name.

This continuation resumes the passed analysis-tree same-main endpoints at
`89384`. Its explicit software domain is one PE, synchronous program-order
Normal RAM, no device/DMA/asynchronous observer and unchanged current code
translation. `DSB ISHST` completes the recipient's prior stores; `DSB ISH`
completes its prior accesses. Both recipients derive public completion
counters from their own passed journals. The subsequent original `MRS
TTBR0_EL1` executes on each recipient's own software CPU and reads its
existing bank.

The C continuation restores only its passed independent-C checkpoint,
retaining all ambient source writes, RAM, keys, known active-frame state and
MMU context. The original restores its separate own checkpoint. Neither
passed guest nor C producer chain runs again. The new structured C consumer
implements the actual DSB/read/load/mask/compare/branch tail and asks the
architecture Bus about the next context operation before execution.

Evidence and both continuing checkpoints are in G-backed
`Q/sptm-main-source-ordering`. New translation-context writes and other
operations retain a strict unresolved boundary. No hardware state or
hardware ordering completion is supplied.

The saved DSB ISH journal `scope` label had one spelling typo on each side;
`scope-label-correction.json` records its offline correction and preserves
both raw journals. No instruction or C producer reruns for that label fix.

The next implementation is the actual TTBR0 context-write continuation,
followed by its instruction-context synchronization and subsequent root/TLB
operations. The alternate already-equal-TTBR0 branch was not executed; it
would retain its next ISB as an unresolved operation.
