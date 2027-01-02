#ifndef VM_SPTM_MAIN_BOOTARGS_H
#define VM_SPTM_MAIN_BOOTARGS_H
#include "macho_query.h"
typedef struct {
 service_table_call pending;
 mapper_word x[31],q[64],sp,nzcv,pc;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word phase_before,source,destination,copy_size,store_bytes;
 unsigned status,returned;
} sptm_main_bootargs_result;
/* Actual main73670 phase/copy caller, stopping at its real BL73694->72924.
 * The supplied entry defines the actual image base(entry-73670).
 * Current source/destination take the nonoverlapping forward<4096 vector path;
 * other memmove paths stop at their actual operation boundary.
 * q[64] contains the32 SIMD registers as little-endian low/high64-bit lanes.
 * Profile8 requires genuine PACIBSP action17 and RETAB action19; operand=LR,
 * *result initially SP, replaced by signed LR(action17) or return PC(action19).
 * RAM is serialized single-PE Normal RAM; LDSETL uses ordered read/write beats.
 */
int vm_sptm_main_bootargs_reference(const mapper_bus *,mapper_word entry,
 const mapper_word x[31],const mapper_word q[64],mapper_word sp,mapper_word nzcv,
 unsigned profile,service_table_invoke_fn,void *,sptm_main_bootargs_result *);
/* The same target memmove body, exposed for its next actual callers. The
 * explicit base binds the direct6BB30 and veneer6DC28/6DC30 entries. Forward
 * copies below4096 bytes are implemented; other paths retain their real PC.
 * ret is the raw expected return, authenticated by action19. */
int vm_sptm_memmove_at_reference(const mapper_bus *,mapper_word image_base,
 mapper_word entry,const mapper_word x[31],const mapper_word q[64],
 mapper_word sp,mapper_word nzcv,mapper_word ret,unsigned profile,
 service_table_invoke_fn,void *,sptm_main_bootargs_result *);
#endif
