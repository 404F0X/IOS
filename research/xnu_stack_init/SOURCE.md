# stack_init at 8052c14

Public baseline: Apple XNU `xnu-10063.141.1`,
[osfmk/kern/stack.c:77–79](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/stack.c#L77-L79)
and [96–131](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/stack.c#L96-L131).
The callback is `stack_init`, registered in TUNABLES with MIDDLE rank.

| Target global | Public symbol |
| --- | --- |
| `fffffe0007a8cb00` | `kernel_stack_size` |
| `fffffe00079d2f80` | `stack_addr_mask` |
| `fffffe00079d2f88` | `kernel_stack_mask` |

The target initializes stack size to 0x4000 and mask to -0x4000, then
calls the existing target parser at 870136c with `kernel_stack_pages`,
a caller-stack u32 output and size 4. A present value updates stack size
using the target's 32-bit shift by 14. Alignment and overflow checks retain
their real branches to panic at 872d078, which remains an external boundary.
The final mask calculation rounds to the next power of two as in the public
`roundup_pow2`; its CLZ and variable shift execute through the existing lifter.

All 69 target instructions in 8052c14..8052d28 are lifted, including panic
argument setup. The current case uses the existing explicitly empty command
line, so the real parser returns no match and the callback publishes default
16 KiB size, address mask 0x3fff, and kernel mask 0xffffffffffffc000.
The same Frame/Bus then continues the dispatcher until the next missing PC.
No new fixture fields are introduced. Earlier checks are reused; their setup
prefix reconstructs the new case's state without running their old checks.
