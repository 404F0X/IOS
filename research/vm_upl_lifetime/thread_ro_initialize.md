# Actual thread-RO initialization prefix

Target: M4/iPadOS 17.6.1 21G93; `K=0xfffffe0000000000`.
`thread_create_internal` is `K+806C720..806D198`. Its inline
`thread_ro_create` is `K+806C8A0..806C8D0`, corresponding to public XNU
10063.141.1 `osfmk/kern/thread.c:348–356`.

The real producer sequence is:

1. `806C8A0` writes X19/thread to the stack template's `tro_owner`;
   `806C8A4` writes X20/task to `tro_task` at template+28.
2. `806C8A8..8B0` calls `zalloc_ro(3,0x8004)` at `808DE5C`.
3. `806C8B8` publishes the returned element to `thread+3E0`.
4. `806C8BC..8CC` calls `zalloc_ro_mut(3,element,0,SP+10,0x60)` at
   `808DF94`. The owner is copied into RO storage only after this protected
   mutation succeeds; publication alone leaves initialization outstanding.

## New execution and C API

`vm_thread_ro_initialize_reference(bus,entry,registers[31],sp,result)` is
declared in `thread_ro_initialize.h`. Supported entries are the real
preallocator slice `K+806C8A0` and explicit postallocator interior ABI
`K+806C8B4`. For both, X19 is thread, X20 is parent task and the template is
SP+10. The postallocator ABI additionally takes caller-provided fresh
0x60-byte zone-3 storage in X0. It supplies no allocator service and does not
unwind or complete the retained native allocator Frame.

The new input derives from `Q/vfs-vnode-reference/pager-input.json.gz` on
its declared component Bus. The old fixture's owner and t_tro values are
replaced with raw CC before execution. Template credentials/ports are opaque
caller bytes; actual instructions produce owner/task. The original prefix
then supplies the source template to the separate postallocator branch on
the same RAM. RO range/zone-3 metadata remains explicit software ABI input.

Two new original-word scopes and independent readable C passed:

| Scope | New instructions | Actual boundary |
| --- | --- | --- |
| Template production / native allocation prefix | 15 | `808DE84`, missing zone-3 stats at `K+AB61188` |
| Fresh-storage postallocator continuation | 24 | `808DFF8`, missing `kernel_stack_size` at `K+7A8CB00` |

C matches ordered semantic accesses, 19,092 applicable RAM bytes per case,
and architecture events. Escaped template bytes are compared; private
callee stack saves and private clobbered GPRs are covered by the raw runner's
saved Frame rather than claimed as part of the readable C ABI. Saved-target
assertions confirm one real t_tro store, actual template owner/task writes,
and an unchanged raw-CC destination element. Old VFS scopes are not executed.

Results: `Q/thread-ro-initialize/{01-preallocator,02-postallocator}-input.json.gz`
and corresponding `*-target.json.gz`; `C/01-target.json.gz`,
`C/02-target.json.gz`, `checks.json`, `metadata-checks.json`. The
`checkpoint.json.gz` contains the exact pending mutation Frame, same-Bus RAM,
and the original native allocator Frame. `source.json` contains target words.

## Remaining producer dependencies

Native zone-3 stats/page inventory remains missing at `808DE84`. The
postallocator branch has actually published t_tro, but the RO owner is still
uninitialized: source validation first requires runtime `kernel_stack_size`.
Its file word is zero; `osfmk/kern/stack.c:78,114–128` identifies the real
`stack_init` producer. No cold zero or guessed stack size is admitted.

After source validation, the actual protected-copy chain is
`808E0D0 -> 814A678 pmap_ro_zone_memcpy`, whose first VA-to-PA query is
`814A6B8 -> 8726990` and first metadata read is `87269A4` at `K+7AD6468`.
It later validates RO geometry and uses SPRR plus a writable alias before
copying. That chain needs the current Bus's real translation/architecture
state; this prefix supplies no alias or protection-register success value.
VFS may consume this producer only after the mutation finishes, while the
preserved strict branches provide exact continuation points.

## Real earlier stack producer and protected-copy continuation

The next actual producer is `stack_init` at `K+8052C14..8052D28`.
Startup record `K+AC70530` declares TUNABLES=1/rank=0x7FFFFFFF. The real
`8052C38` store produces size0x4000; `8052C44` writes its negative mask.
`8052C68` then runs `PE_parse_boot_argn_internal@870136C` for
`kernel_stack_pages`, which can overwrite that default at `8052C78`.
The earlier producer must finish before its default is used.

`--stack-producer` introduces a separate, explicitly non-native empty
command-line/PE boot_args function ABI **before** stack_init and before the
thread-RO slices. All size/mask destinations begin as raw CC. The complete
73-instruction target function really parses the empty command line and
returns with size0x4000, address mask0x3FFF and kernel mask-0x4000. The C
entry is `vm_thread_ro_stack_initialize_reference(bus,sp,return_pc,result)`.
Nonempty boot-argument parsing remains at its actual unsupported continuation.

Every successful read of the old 15+24-instruction slices is proved against
the new earlier producer output; their original ordered writes are replayed
on this same Bus, with no completed RAM imported. From the retained
`808DFF8` Frame, 36 **new** instructions then pass source-stack validation,
enter `pmap_ro_zone_memcpy`, and stop at `87269A4` reading missing
`K+7AD6468/1B`. Independent C matches all applicable ordered reads/writes,
35,521 bytes for the producer and 35,617 bytes for the continuation.
Total new instructions: **109**; cached39 prefix instructions reexecuted:0.

Outputs are in `Q/thread-ro-initialize/stack-producer/`: the `03-*` and
`04-*` inputs/targets, `C/*-target.json.gz`, `checks.json`,
`cached-prefix-read-proof.json` and `checkpoint.json.gz`. The original
native allocation and stack-validation targets remain preserved above.

The old shared Unicorn hook snapshot zeroed X8 on its failed
`LDR X8,[X8,#B00]`. A zero-retirement continuation exposed this snapshot
defect and is retained as `diagnostic-imprecise-load-frame-{input,target}.json.gz`,
excluded from the effective chain. X8 is recovered from the immediately
preceding actual `808DFF4 ADRP`, without reexecuting the prefix. New fault
targets preserve the before-instruction Frame and separately retain the raw
post-hook Frame; failed loads commit no architectural destination update.

The new remaining producer is **`libsptm_init@87268B0`**, which publishes
`K+7AD6468` at `8726980` after consuming its actual initialization structure.
Public `osfmk/arm64/sptm/arm_init_sptm.c:643` supplies
`&const_sptm_args.libsptm_state`. That SPTM-owned handoff and its mapping
descriptors are absent on this VFS component Bus. RO storage therefore
remains raw CC and the owner is still not copied; no initialized flag,
writable alias, SPRR value or copy-success service is supplied.
