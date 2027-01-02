# Target vm_page_lookup and UPL's real first page

`page_lookup.c` implements `vm_page_lookup@810B0B0..810B388` from 21G93 / `10063.142.1~1`. The public baseline is `xnu-10063.141.1/osfmk/vm/vm_resident.c:2368`. The target instructions determine the structure offsets, pointer encoding, hash arithmetic and access order.

The function consumes this Bus's object, caller-held object lock and page state. It implements empty-resident return; current, next and previous hints; small-object memq traversal; and the locked hash chain. Direct packed pointers expand from the kernel base with shift6. Indexed packed pointers use the actual `vm_pages` base and 48-byte element stride. The hash uses the target's 32-bit multiply/add/XOR and mask, not a host map keyed by object and offset. A matching new page updates the real object hint.

Hash-bucket locking increments the actual thread's preemption count, executes serialized LSE CASA under explicit profile1, then uses the target unlock/AST path. Missing TPIDR and page/hash storage remain faults. A held lock stops before the actual WFE; the wait/contended slow path remains unsupported. Profile0 stops before CASA. Opaque function-return PAC and the software CPU profile do not supply native keys or hardware observations.

`../../vm-page-lookup/checks.json` records **23 new inputs / 1,528 retired original instructions**, all passing independent C comparisons of complete nonprivate RAM, ordered accesses, architecture events, actual hash-bucket addresses and return ABI. Cases cover both packed encodings, hint updates, short-chain miss, hash owner/offset collisions, empty indexed base, missing inventory, contention and the real pending AST tail.

The connected case starts at the existing postallocator UPL ABI with a distinct explicit one-page lite-UPL input. The actual context writer and object lock run first; setup clears the real bitmap bit and calls this implementation. The lookup returns that Bus's page. Ordinary page policy clears overwrite/busy, then collapse/unlock/UPL cleanup returns0 to the saved caller. This case retires389 original words within the total; it adds no successful callee stub or native page inventory.

The first compiler diagnostics for setjmp-clobbered local variables are retained. Moving the algorithm into its own helper keeps the failure boundary in the outer wrapper. The first independent C executions then passed all23 inputs; all target records were reused. Four-byte multiplier/mask, packed list fields, full-width offsets and pointer arithmetic are compared through actual target reads, not only through final page identity.

Four new offset ABI inputs exposed a CPU-regime error in the initial C: it guessed XPACI canonicalization. The actual Unicorn2.1.4 CPU has PAuth inactive, and its [translator](https://github.com/unicorn-engine/unicorn/blob/2.1.4/qemu/target/arm/translate-a64.c#L5337) executes XPACI only when `pauth_active`. The C now explicitly follows this declared software regime and preserves the offset. Plain kernel, tagged scalar and signed kernel-offset inputs therefore retain their actual target lookup/fault behavior. The failed C outputs remain excluded records; only the affected new C cases were recomputed, and original targets were reused. Native/PAuth-active offset stripping still requires its own CPU inputs and is unsupported by this function ABI.

```
python -B research/vm_upl_lifetime/page_lookup_check.py
```

The real two/three-page continuation is documented in [abort_pages.md](abort_pages.md). Native page insertion, BootArgs and allocator inventories remain separate production dependencies.
