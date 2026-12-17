#ifndef APFS_QUERY_H
#define APFS_QUERY_H
#include "context_free.h"

typedef struct {
    service_table_call pending;
    mapper_word value,stop,missing,width,reads,writes,actions;
    unsigned status,returned;
} apfs_query_result;

/* 21G93 ordinary inode query. A79D774 builds the lower bound and
 * requests temporary storage. A79E0A4 resumes with X0 = buffer and
 * the iterator SP. Mode 3 uses A7D9C88 and A7E13A4 for the first
 * record at or above the key. A79E47C consumes the record callback
 * result. A79E588 terminates a scan on a neighbouring object. A79E11C
 * drops the outer tree reference after IOFree. 808DE20 allocates
 * from the zone view in X0 and returns to LR.
 *
 * Type-4 query. A79E804 consumes the zone slot,
 * A79E80C formats the returned allocation and A79EE8C selects the tree.
 * value carries the allocation, the packed key length or the tree pointer
 * at those respective stops. A79E8A0 takes the shared root lock, A7D9C88
 * writes the insertion index and match bit. A7E13A4 resumes an ordinary
 * root hit with x25 = workspace, x26 = root, x0 = search status. It returns
 * the copy status at A7E1014, with the caller still holding the root.
 * A7E1014 consumes x0 = copy status, x19 = tree, x26 = hint slot, x28 =
 * held leaf. It releases the non-final reference and returns to A79E8CC.
 * A79E8CC drops x26's outer reference and selects record decoding or
 * workspace cleanup based on the saved read status. A79E914 allocates
 * and publishes the type-4 record at *x19 before A79E92C. Private helper spills
 * use the profile-7 ABI. */
int apfs_query_reference(const mapper_bus *,mapper_word entry,
    const mapper_word x[31],mapper_word sp,unsigned profile,
    const upl_context_free_cpu *,apfs_query_result *);
/* A758170 through A79E8A0 on a named miss with a stocked query zone and
 * a cached tree. The root is held in X26, with SP and X19..30 live. */
int apfs_resource_tree_reference(const mapper_bus *,mapper_word x[31],mapper_word *sp,
    const upl_context_free_cpu *,apfs_query_result *);
/* A758170 through A79E92C on a matching type-4 root leaf. The lookup
 * releases its tree references and publishes the decoded record at *X19. */
int apfs_resource_record_reference(const mapper_bus *,mapper_word x[31],mapper_word *sp,
    const upl_context_free_cpu *,apfs_query_result *);
/* A758170 through A70938C. X27 carries the record after workspace and
 * key release, with the original constructor frame restored. */
int apfs_resource_publish_reference(const mapper_bus *,mapper_word x[31],mapper_word *sp,
    const upl_context_free_cpu *,apfs_query_result *);
/* A758170 through 81A3FA0. At the v_data store X21 is the vnode,
 * X24 is the parameter block and SP points into vnode_create_internal. */
int apfs_resource_initialize_reference(const mapper_bus *,mapper_word x[31],mapper_word *sp,
    const upl_context_free_cpu *,apfs_query_result *);
/* Continue at the constructor PC carried by the accumulated query result. */
int apfs_resource_constructor_step(const mapper_bus *,mapper_word x[31],mapper_word *sp,
    apfs_query_result *);
/* Continue the same lookup through UBC, pager and VM object creation and
 * mount insertion. The next call at 8189944 takes the component name. */
int apfs_resource_mount_reference(const mapper_bus *,mapper_word x[31],mapper_word *sp,
    const upl_context_free_cpu *,apfs_query_result *);
/* A758170 through name insertion, VFS return and the A709690 back-link. */
int apfs_resource_link_reference(const mapper_bus *,mapper_word x[31],mapper_word *sp,
    const upl_context_free_cpu *,apfs_query_result *);
/* The type-8 data stream has been appended and sized at A79BE7C.
 * X8 is the bucket index and the registration frame is live. */
int apfs_resource_stream_reference(const mapper_bus *,mapper_word x[31],mapper_word *sp,
    const upl_context_free_cpu *,apfs_query_result *);
/* Ordinary mixed-leaf named miss or cached hit from A758170. The vnode goes to
 * the caller's output slot. Only the return to A758194 sets returned. */
int apfs_resource_complete_reference(const mapper_bus *,mapper_word x[31],mapper_word *sp,
    const upl_context_free_cpu *,apfs_query_result *);
#endif
