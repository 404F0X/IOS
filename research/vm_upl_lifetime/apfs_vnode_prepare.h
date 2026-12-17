#ifndef APFS_VNODE_PREPARE_H
#define APFS_VNODE_PREPARE_H
#include "../ane_ap_notify/mmu_runtime_service_table.h"

typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word node,source_inode,params,vtype;
 unsigned status,returned,prepared;
} apfs_vnode_prepare_result;

/* Target-bound source-inode / initialized-fsnode to vnode parameter producer.
 * The entry selects the actual target function or a documented interior ABI.
 * All runtime bytes belong to the caller's Bus; unknown callees retain their
 * precise call boundary. A70938C selects a resource name and stops at
 * snprintf. A709414 consumes its result in X0 and preserved X24, then
 * publishes the parameter block and takes the new fsnode lock. "prepared"
 * describes that block, independently of vnode_initialize's later result.
 * 81A9158 follows an ordinary existing vnode through v_data publication
 * at 81A3F9C. Success here has stop=81A3FA0 and returned=0.
 * A70949C consumes the errno and SP+A0 vnode slot, tags and links the
 * vnode to X28, then stops at A709694 with value=vnode, returned=0.
 * A79E6DC accepts raw attribute-key storage. A79E76C resumes a successful
 * lookup with the result pair at SP and the saved caller's X19..X29.
 * A709694 consumes that record after linking. A709750 resumes after
 * attaching a data-stream xfield. Both paths update the UBC size before
 * the fsnode registration lookup.
 * A708C8C and A708DB0 expose the outer result pointer in value at their
 * interior stops. A7090C4 saves X23 in the local result-pointer slot.
 * A708CD4 resolves the volume and source inode. A708F3C retries the ID
 * lookup. value is X26 (object ID at A708D90 or errno at A709020).
 * A7090B4 issues the scratch request. At the later A79E6D8 attribute
 * allocation request, value carries the computed key length in bytes.
 * Profile 7 reports allocation boundaries. Profile 15 at A7090B4 and
 * A7090B8 runs the stocked allocator and returns the caller's X0 in
 * value at A7090B8 and A79E6DC respectively. At A79E6DC profile 15
 * builds the key and hands off to the workspace loader at A79E804.
 * Direct 85ED4C4 takes a size in X0 and returns to the supplied LR.
 */
int apfs_vnode_prepare_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,apfs_vnode_prepare_result*);
/* A709840 inner return, A708DE4 ordinary success, A708F4C cache hit,
 * A709020 outer exit. X0, X19..X30
 * and SP are in/out; the remaining caller-saved registers are unspecified. */
int apfs_vnode_return_reference(const mapper_bus*,mapper_word entry,
 mapper_word registers[31],mapper_word *sp,unsigned profile,apfs_vnode_prepare_result*);
/* A758170: X19 points to the source fsnode. Produces X0..5, X19..30
 * and SP at A708C8C. A708C8C resolves the inode and lookup key.
 * A709AA4 consumes the lookup return, restores
 * the wrapper frame and returns to A758194 on ordinary volumes. */
int apfs_resource_call_reference(const mapper_bus*,mapper_word entry,
 mapper_word registers[31],mapper_word *sp,unsigned profile,apfs_vnode_prepare_result*);
/* One A758170 call through the cache lookup. A miss leaves the caller
 * at A708DF4. A hit or ENOATTR unwinds both frames back to A758194. */
int apfs_resource_lookup_reference(const mapper_bus*,mapper_word registers[31],
 mapper_word *sp,unsigned profile,apfs_vnode_prepare_result*);
/* Extend the miss through vnode and fsnode allocation, name construction
 * and the second lookup. On A7090B4, X0 and X19..30 form the inner ABI. */
int apfs_resource_construct_reference(const mapper_bus*,mapper_word registers[31],
 mapper_word *sp,unsigned profile,apfs_vnode_prepare_result*);
/* Continue the live A7090B4 frame, or enter at A758170. On a miss the
 * stocked allocator produces the key and X0, X19..30, SP at A79E804. */
int apfs_resource_key_continue(const mapper_bus*,mapper_word registers[31],
 mapper_word *sp,apfs_vnode_prepare_result*);
int apfs_resource_key_reference(const mapper_bus*,mapper_word registers[31],
 mapper_word *sp,unsigned profile,apfs_vnode_prepare_result*);
/* A79E8F0 restores the query's caller. A79E76C publishes the record,
 * restores the constructor's frame and continues its flag decision.
 * 81A4A8C restores the saved APFS frame and binds the returned vnode. */
int apfs_resource_unwind_reference(const mapper_bus*,mapper_word entry,
 mapper_word registers[31],mapper_word *sp,apfs_vnode_prepare_result*);
int apfs_vnode_constructor_step(const mapper_bus*,mapper_word entry,
 mapper_word registers[31],mapper_word *sp,apfs_vnode_prepare_result*);
#endif
