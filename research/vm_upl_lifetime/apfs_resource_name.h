#ifndef APFS_RESOURCE_NAME_H
#define APFS_RESOURCE_NAME_H
#include "../ane_ap_notify/mmu_runtime_device_mapper.h"

typedef struct {
    mapper_word x[31], sp, pc, nzcv, q[64];
} apfs_resource_name_state;

typedef struct {
    mapper_word value, stop, missing, width, reads, writes, actions, retired;
    unsigned status, returned;
} apfs_resource_name_result;

/* Full snprintf function ABI, target 21G93 8497994, on the caller's Bus.
 * X0=buffer, X1=capacity, X2=format; variadic words are at input->sp.
 * NZCV is four bits. All registers/SIMD and the real return PC are explicit.
 * Link the generated original-word _doprnt/putc map, not host libc printf.
 * Architecture actions: 17 PACIBSP, 18 RETAB, 21 PACIA, 23 BLRAA.
 * operand is the input pointer; *result supplies the modifier and receives
 * the actual architecture result. Missing Bus inputs retain their exact PC.
 */
int apfs_resource_name_reference(const mapper_bus *, mapper_word entry,
    const apfs_resource_name_state *input, mapper_word return_pc,
    apfs_resource_name_result *, apfs_resource_name_state *out);
#endif
