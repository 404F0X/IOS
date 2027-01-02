#ifndef VM_SPTM_BOOT_RANGE_ORDER_H
#define VM_SPTM_BOOT_RANGE_ORDER_H
#include "macho_query.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word queries,order_index,checked,skipped,previous_name,previous_end;
 mapper_word fixup_slot,fixup_value;
 unsigned status,returned;
} sptm_boot_range_order_result;
/*73914..73B4C main-caller workspace/range/order validation. Also exposes the
 * actual nonauthenticated format7 pointer writer737DC..73830 as a per-node
 * software ABI: X10=format7, X13=original link base, X14=raw chain slot.
 * Status0 denotes an internal boundary, not a function return. Profile7 is
 * inactive PAuth/opaque returns on serialized single-PE software memory.
 */
int vm_sptm_boot_range_order_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,sptm_boot_range_order_result*);
/* Defined continuation at73B4C. Volatile helper outputs, NZCV and SIMD
 * are unknown; strict/fixup-only stops leave known_mask0. */
typedef struct {
 mapper_word x[31],sp,pc,known_mask;
} sptm_boot_range_order_state;
int vm_sptm_boot_range_order_state_at_reference(const mapper_bus*,
 mapper_word image_base,mapper_word entry,const mapper_word registers[31],
 mapper_word input_known_mask,mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,sptm_boot_range_order_state*,
 sptm_boot_range_order_result*);
/* Explicit relocated base; profile8 delegates genuine helper signing and
 * authentication to the existing debug_header/io_ranges architecture API.
 * Full438 static pointers and workspace slots must already be produced. */
int vm_sptm_boot_range_order_at_reference(const mapper_bus*,mapper_word image_base,
 mapper_word entry,const mapper_word registers[31],mapper_word sp,
 mapper_word return_pc,unsigned profile,service_table_invoke_fn,void*,
 sptm_boot_range_order_result*);
#endif
