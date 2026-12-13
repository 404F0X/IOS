# Actual same-main software translation-context publication

The saved original and independently restored C both pass
`PASS_SAME_MAIN_SOURCE_CONTEXT`: 8 new instructions, 1 ordered read,
6 architecture events and all 1,041,022 mutable physical bytes agree.
Each restores its own passed `893A4` endpoint. The explicit
domain retains the single-PE synchronous Normal RAM model and uses the
actual current Unicorn2.1.4 UC_TLB_CPU for TTBR0/TTBR1 MSRs, their ISBs and
`TLBI VMALLE1`. It supplies no native hardware values or completions.

Already-produced physical bytes are copied into CPU transport pages before
the context write, including the own fully initialized page-table pages.
This adds no Reader backing. Every CPU instruction fetch remains checked
through the own current TTBR and actual produced PTEs. MSR execution updates
both the CPU bank and the walker register bank before the following fetch;
the TLBI executes on that same CPU with no host flush. The C result saves
the updated architecture bank for later continuation. The original's
`after(parent, target)` helper also carries that bank into its next reader;
future fresh CPU restores must materialize the own produced physical bytes.

The actual instruction sequence publishes TTBR0_EL1 = `0x30086AC000`,
executes ISB, reads and masks the actual main root at `S+5BB30`, publishes
TTBR1_EL1 = `0x30086A8000`, executes ISB, then issues `TLBI VMALLE1`.
Both subsequent fetch epochs use the newly published roots. The final
known-register mask is `0x7ff80301`; both context publications, both fetch
epochs and the single TLBI agree.

The next `893C4 DSB NSHnXS` instruction (`D503363F`) is outside the admitted
completion provider. The separate `current-context-opcode-probe.json`
restores the own passed independent-C endpoint, verifies the fetch through
its new root, and attempts this one previously unretired word. Unicorn2.1.4
ARM64_MAX raises `UC_ERR_EXCEPTION` at the same PC with both TTBRs unchanged.
The fresh-CPU `backend-opcode-probe.json` records the same exception. The main
recipients retain a strict boundary before that word rather than supplying
its nXS completion. The next software dependency is the explicit NSHnXS
completion; `893C8` ISB and ordinary initialization at `893D0` remain pending.

Evidence and both own checkpoints are in G-backed
`Q/sptm-main-source-context`. Old guest and C producers are reused without
reexecution. Complete RAM, keys, accesses, translation paths, architecture
events, known CPU and updated banks are compared.
`C-v1/checks.json` and root `checks.json` contain the passing comparison;
`C-v1/build.json` records the strict-warning C build. The source-transform
preparation failures are retained separately and occurred before guest
execution. No completed producer or prior guest scope was rerun.
