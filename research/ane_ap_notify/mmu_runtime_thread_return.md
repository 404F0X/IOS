# Resumed System Thread returns to its original caller

`runtime_thread_return_reference` consumes the real `9B768` Frame, current
architecture callbacks and this same Bus's initial RAM. It executes the
scheduler-lock acquire/release and saved request/factory/wrapper stack unwinds,
including active IRQ-accounting end, to the caller loaded from that stack.
There is no allocation, imported thread/context, callee return service or
replayed target write list.

The clock value is calculated by the existing `runtime_timer_reference`; its
CNTPCT read uses the live finite architecture input plan. Accounting updates
reuse the existing `timer_accounting_end` and `timer_accounting_phase`. The C
adapters preserve their real stack frames, caller register effects and original
read/write widths, including paired 16-byte stack accesses. Q/SIMD remains
unchanged on this path. Missing read/write/action stops at its actual PC with
earlier committed writes retained.

Only the newly saved
`Q/ane-mmu-runtime-thread-return/actual-System-Thread-return.json.gz` was
consumed. The reference received its `initial_frame`, `initial_ram` and
`initial_architecture`, plus the already declared immutable own-image backing.
Final state and accesses are comparison-only.

`Q/ane-mmu-runtime-thread-return/C/checks.json` is
`PASS_CACHED_SYSTEM_THREAD_RETURN_FULL_STATE`:

- Returned handle `D8948` at `7C34`, SP `EA8E0`, starting at `9B768/SP EA7F0`.
- Exact complete Frame (31 GPRs, SP, PC, NZCV and 512 SIMD bytes).
- All 6,418,096 RAM bytes, including stack, match.
- Exact 53 ordered data accesses: 37 reads and 16 writes.
- All four architecture actions and complete resulting architecture match;
  the existing finite counter observation is consumed in order.
- Device state is unchanged; new inputs, guest/Unicorn and old ABI runs are 0.

The input, C result/accesses/final RAM/architecture and build log are preserved
under that C output directory. Run the single comparison only for changed C:

```text
python -B research/ane_ap_notify/mmu_runtime_thread_return_check.py
```

This reference implements the actual initially masked, normal-thread return.
Initially unmasked acquisition stops at `9467C`, an idle-thread callback at
`9B784`, and a trace-producing phase at `A4AE8`; their unknown continuation is
not converted into success. The next real caller instruction is `7C34` after
the `7C30` factory BL; GPIO/configuration initialization is a subsequent scope.
