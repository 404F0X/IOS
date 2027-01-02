# Complete second same-reset mailbox initializer

`mmu_runtime_mailbox_lifecycle_check.py` executes a new C composition from the
saved stage18 Bus at9A97C to the second mailbox's actual return9E544. It links
the existing mailbox/controller/IRQ/heap, mapper, signal/post and callback-vector
C implementations. The production mailbox files need no changes.

## Inputs and actual caller ABI

The sole RAM input is
`Q/ane-mmu-runtime-peripherals/actual-finite-device-caller-18-code-9a97c.json.gz`
`initial_ram`. Its own architecture, TTBR, DAIF2C0, domain, payload backing and
port position54 are restored. The real C signal/post first performs the pending
DA420 CAS0→1 and returns20001 to98238. The target's98238 MOVW0,WZR and saved
return address at this live SP+18 produce the first initializer's return9E534.

The exact subsequent producer words are bound to the original payload and
present in the saved trace; `experiment.json.ordinary_caller_word_bindings`
stores their PCs/bytes/disassembly:

| PC | Actual operation | Produced input |
|---|---|---|
|9E534|CBNZ W0,9E5B4|W0=0 continues the actual caller|
|9E538|ADR X0,DA460|second receiver DA460|
|9E540|BL A512C|LR9E544|
|A512C|LDR X8,[X0]|own actual vptr CDB08|
|A5130/A5134|MOV X2/X3,XZR|X2=0, X3=0|
|A5138|LDR X8,[X8]|own method target97B84|
|A513C|MOV W1,1|command1|
|A5140|BR X8|tail call retaining LR9E544|

ADR/BL immediates and command1 are decoded from those actual words; receiver
and method are not taken from later final RAM. The C method call has defined
X0..3 and LR. Other register-array entries are unused function-ABI slots, not
a reconstructed NativeFrame.

Only the five explicitly declared future Device transactions are copied from
stage23's **input port admission** (`continuation_transactions`). Initial
position remains54. The chronological input is write1100 at PA501604100,
read0/write80 at PA501600A94, then an independently declared read0/write100
at PA501600A94. Each read is consumed exactly once. Future stages contribute
no RAM, allocator result, PTE, registry object or CPU bank.

## Real component calls

- `runtime_device_map` executes twice, deriving VA2E0004000 for the main
  PA501604000 range and VA2E0008000 for the optional PA501608000 range. Both
  consult and increment the existing same-Bus mapping inventory.
- The A3BCC invoke calls `runtime_callback_vector_register` with
  callback98530/argumentDA460/return9846C. Its real heap/realloc algorithm
  requests192 bytes and derives bufferD8E50, capacity12 and count1. The live
  record is atD8E60: `[98530,DA460]`; slot0 remains reserved.
- The existing IRQ C code actually registers40003,100A7 and100A8, performing
  nine real heap allocations and two enables. The three Device writes and two
  separate reads occur in their original order.
- The final9A97C invoke calls `runtime_sync_reference`, performing DA500
  CAS0→1 and returning20001. The initializer's real tail returns W0=0 to9E544.

Both signal/post calls use explicit
`RUNTIME_SYNC_SERIALIZED_SINGLE_PE=1`, the declared serialized software C
execution condition. Callback-vector and IRQ allocations run their actual
boundary-tag heap/lock algorithms on this same Bus. Unknown invokes and
unsupported architecture operations retain strict failure; none occurs here.

## Comparison and result

The target scope joins cached stages18..22 and only stage23's prefix before
the first9E544 fetch. The later logger/new96C14 entry is excluded. The RAM oracle
starts from stage18's own initial bytes and applies only native nonstack writes
inside this scope. These receipts are used solely for comparison after C
execution; they never supply memory or callee output to the C calculation.
Device writes are compared as transactions and never backed by ordinary RAM.

`Q/ane-mmu-runtime-mailbox-lifecycle/checks.json`:
**PASS_CACHED_SECOND_MAILBOX_COMPLETE_C_LIFECYCLE**.

- 255 original/295 canonical ordered nonstack stores and all6348464 nonstack
  RAM bytes match.
- The complete architecture bank/domain and14 architecture actions match.
- Port54→59 contains exactly2 independent reads and3 writes.
- Both source-level method returns and the complete callback/IRQ/heap-produced
  RAM are saved; the final method result is returned1, W0=0, PC9E544.
- 4789 cached fetch rows cover this scope, including saved code-gap boundaries.
  New guest instructions, Unicorn runs, parent replay, foreign/new RAM inputs,
  allocation-return services and callee-write replay are0.

Input/target and the full C output were saved before assertions in
`input-target.json.gz` and `C-observed.json.gz`. C ran once. The first check
looked at vector slot0 instead of the actual incremented count1 record;
the record assertion was corrected using cached C output.

```sh
python research/ane_ap_notify/mmu_runtime_mailbox_lifecycle_check.py --cached
```

The second mailbox initializer is complete in this explicit observation branch.
The reset caller's next96C14 entry belongs to the following component scope.
