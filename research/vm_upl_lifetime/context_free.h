#ifndef VM_UPL_CONTEXT_FREE_H
#define VM_UPL_CONTEXT_FREE_H
#include "error_completion.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word view,pointer,zone,stats,size,metadata,thread,cache;
 unsigned status,returned,reached_boundary;
} upl_context_free_result;
/* 808D6A0 kfree_type_impl_internal: args={typed_view,pointer}; this is the
 * target's overloaded zfree(dw_ctx_zone,context) implementation. Also accepts
 * 808838C zfree_ext args={zone,stats,pointer,combined_size}. Complete strict
 * view/security/slab/signature routing, real bzero and small-zone magazine
 * release, using this Bus only. This legacy entry keeps DC ZVA strict:
 * stop4/reached_boundary at7FC0C48 preserves preceding actual clears;
 * the explicit-CPU entry below can perform the whole zero/release sequence.
 * MRS8 uses exact word; slow/panic/replenish callbacks never default success.
 * Private function stack is excluded from this function-ABI C projection;
 * all persistent and caller-stack bytes are retained by the original target.
 */
int upl_context_free_reference(const mapper_bus*,mapper_word entry,
 const mapper_word arguments[4],mapper_word return_pc,
 service_table_invoke_fn,void*,upl_context_free_result*);

/* Explicit CPU function input. The zero callback implements the existing
 * mmu_runtime_zva.py Memory.zva contract: preflight the entire aligned block,
 * then emit one ordered zero-byte write per destination on this same Bus.
 * DCZID is not inferred from the target's 64-byte loop stride. */
typedef int (*upl_context_zva_fn)(void*,mapper_word pc,mapper_word word,
 mapper_word operand,mapper_word aligned,mapper_word bytes);
typedef struct {
 mapper_word dczid_el0;unsigned el1_allowed;
 upl_context_zva_fn zva;void*opaque;
} upl_context_free_cpu;
/* Actual7FC0C00 bzero large-range entry, shared with early zone cramming.
 * The same CPU contract and zero algorithm execute directly. Sizes below
 * 128 bytes retain the distinct7FC0D00 path as a strict boundary. */
int upl_kernel_bzero_reference_cpu(const mapper_bus*,mapper_word pointer,
 mapper_word bytes,mapper_word return_pc,const upl_context_free_cpu*,
 service_table_invoke_fn,void*,upl_context_free_result*);
int upl_context_free_reference_cpu(const mapper_bus*,mapper_word entry,
 const mapper_word arguments[4],mapper_word return_pc,const upl_context_free_cpu*,
 service_table_invoke_fn,void*,upl_context_free_result*);

typedef struct {
 upl_context_free_result release;
 mapper_word registers[31],valid_registers,sp,value,stop,missing,width;
 unsigned status,returned;
} upl_context_free_cleanup_result;
/* Starts with the retained actual typed-free callee Frame. The real free
 * executes through invoke, then the original 8100588..81005AC epilogue reads
 * this Bus's saved caller stack. No earlier UPL/unlock prefix is repeated. */
int upl_context_free_cleanup_reference(const mapper_bus*,const mapper_word[31],
 mapper_word sp,const upl_context_free_cpu*,service_table_invoke_fn,void*,
 upl_context_free_cleanup_result*);
typedef struct {
 const mapper_bus*bus;service_table_invoke_fn next;void*opaque;
 upl_context_free_result*result;mapper_word reads,writes,actions,calls;
} upl_context_free_bridge;
/* Direct bridge for abort_return/abort_context_cleanup invoke. Known free
 * functions execute the C algorithm, all other callees forward or stop. */
int upl_context_free_invoke(void*,const service_table_call*,service_table_callee_result*);
#endif
