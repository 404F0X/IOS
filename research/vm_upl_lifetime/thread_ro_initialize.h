#ifndef VM_THREAD_RO_INITIALIZE_H
#define VM_THREAD_RO_INITIALIZE_H
#include "../ane_ap_notify/mmu_runtime_service_table.h"

typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word thread,parent_task,template_address,element;
 unsigned status,returned,template_owner_written,thread_pointer_published;
} vm_thread_ro_initialize_result;

/* Target21G93 thread_create_internal's inline thread_ro_create:
 * 806C8A0 is its preallocator slice; X19=thread, X20=task, template=SP+10.
 * 806C8B4 is an explicit postallocator interior ABI; X0=fresh 0x60-byte
 * zone3 storage supplied by the caller. It is not allocator success service.
 * 808DFF8 resumes the saved validator Frame: X19=size, X20=source,
 * X21=element, X29=validator FP. No source-validation step is skipped.
 * The source template and live registers/stack belong to this same Bus.
 * Callee-private save slots are private C scratch; the escaped template is
 * read/written on Bus. Missing inventory/stack validation/pmap state stops
 * at its original PC. Neither source validation nor RO aliasing is bypassed.
 * An unimplemented real callee is exposed in pending, never successful.
 */
int vm_thread_ro_initialize_reference(const mapper_bus *,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,
 vm_thread_ro_initialize_result *);
/* Complete actual8052C14 stack_init for the explicit empty-command-line
 * software boot_args ABI. Default size/masks are written by target logic;
 * unknown PE pointer/command bytes remain strict. Nonempty parser paths
 * remain at their real continuation, not a successful parse service. */
int vm_thread_ro_stack_initialize_reference(const mapper_bus *,mapper_word sp,
 mapper_word return_pc,vm_thread_ro_initialize_result *);
#endif
