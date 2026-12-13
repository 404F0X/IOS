# Actual same-main software translation-context publication

This continuation restores each own passed `893A4` endpoint. The explicit
domain retains the single-PE synchronous Normal RAM model and uses the
actual current Unicorn2.1.4 UC_TLB_CPU for TTBR0/TTBR1 MSRs, their ISBs and
`TLBI VMALLE1`. It supplies no native hardware values or completions.

Already-produced physical bytes are copied into CPU transport pages before
the context write, including the own fully initialized page-table pages.
This adds no Reader backing. Every CPU instruction fetch remains checked
through the own current TTBR and actual produced PTEs. MSR execution updates
both the CPU bank and the walker register bank before the following fetch;
the TLBI executes on that same CPU with no host flush. The C result saves
the updated architecture bank for later continuation.

The next `893C4 DSB NSHnXS` instruction (`D503363F`) is outside the admitted
completion provider. A separate new-opcode software-backend probe records
that Unicorn2.1.4 ARM64_MAX raises UC_ERR_EXCEPTION for this word. The main
recipients retain a strict boundary before that word rather than supplying
its nXS completion. Subsequent ordinary initialization remains pending.

Evidence and both own checkpoints are in G-backed
`Q/sptm-main-source-context`. Old guest and C producers are reused without
reexecution. Complete RAM, keys, accesses, translation paths, architecture
events, known CPU and updated banks are compared.
