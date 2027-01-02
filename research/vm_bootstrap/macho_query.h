#ifndef VM_MACHO_QUERY_H
#define VM_MACHO_QUERY_H
#include "../ane_ap_notify/mmu_runtime_service_table.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 unsigned status,returned;
} macho_query_result;

/* Original target string comparison and Mach-O section lookup helpers.
 * Inputs and image bytes are read from the caller's Bus. Profile7 denotes
 * inactive PAuth and opaque caller returns in the software component ABI.
 */
int vm_macho_query_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,macho_query_result*);
#endif
