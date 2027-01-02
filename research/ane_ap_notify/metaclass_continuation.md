# OSSymbol metaclass continuation on the saved ANE Bus

`prepare_symbol_metaclass(kernel, results_root, memory, output,
memory_snapshot=None)` aliases the supplied memory dictionary. It reads only
the original compact constructor Frame and bootstrap metadata from
`ane-program-load/checkpoint.json`; original RAM stays caller-owned.

The native constructor is paused at `802711c`, SP `7b7e80`. This component
first executes `OSMetaClass::preModLoad` (`857e6b4..857e788`) to its actual
missing `sStalledClassesLock@aba1678`. A separate serialized class-load
critical-section return ABI continues at `857e6ec`, preserving its real
prologue. The finite module label is the existing `OSSymbol` target name
pointer. It is an explicit function input, not an observed native kext ID.

Actual allocator entry Frames are retained. The bounded software allocation
results are fresh zero32B StalledData, zero80B class-pointer array and zero24B
ExpansionData. Each result returns through its real allocator epilogue:
`8027644`, `8026e0c`, `8027164`. No runtime typedview flags/zone/stats are
supplied. New detached accounting is established only after its native missing
read; the source counter stop remains saved. PreModLoad publishes `sStalled`
at `857e700`, classes at `857e728`, and all context fields at `748..750`.

The pending original constructor stack is untouched while preModLoad executes.
ExpansionData returns through `8027164 → RETAB → 857d8d4`; its SP first moves
by16, then the real base constructor restores80 more bytes. The original base
registers its metaclass in the produced context; the derived constructor signs
and stores its vptr at `85c03dc`. Execution strictly stops at `85c03e4` reading
the absent `OSSymbol_zone@7a92a78`. The complete static constructor is pending.

Target stages are saved before checking. The independent source C model
compares all40B metaclass,32B context,80B class array,24B expansion, accounting
and both SP results; target trace checks the single real derived vptr store.
PAC uses the existing ANE AP LAB QARMA profile. Cached matching inputs replay
the saved delta and do not rerun accepted instructions or C checks.

Standalone CLI: `python research/ane_ap_notify/metaclass_continuation.py
--kernel <21G93 payload> --results-root <Q> --output <Q/ane-metaclass-continuation>`.
The initial Bus defaults to `Q/ane-config-matching/initial-bus.json.gz`.

Saved result: `Q/ane-metaclass-continuation/checks.json` is PASS for91 new
target instructions across7 saved stages. Actual derived store occurs once;
SP is `7b7e90` after the allocator and `7b7ee0` after the base return. All40B
metaclass bytes agree with C, including the preserved child instance count0.
`checkpoint.json.gz` contains the original native Frames, complete pending
derived Frame, declared service inputs, delta RAM and cache input requirements.
