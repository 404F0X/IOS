#ifndef VM_SPTM_BOOTARGS_SOURCE_H
#define VM_SPTM_BOOTARGS_SOURCE_H
#include <stddef.h>
#include <stdint.h>
/* Explicit raw-component ABI; native loader inputs stay unknown. */
typedef struct {
    uint64_t phys_base,mem_size,adt_base,guest_base,bootargs_off,top_of_kernel_data;
} vm_sptm_bootargs_layout;
typedef int (*vm_sptm_bootargs_write)(void *,uint64_t,const uint8_t *,size_t);
enum { VM_BOOTARGS_WRITTEN=0,VM_BOOTARGS_MISSING_RAW=1,
       VM_BOOTARGS_UNSUPPORTED_REVISION=2,VM_BOOTARGS_NONASCII=3,
       VM_BOOTARGS_BUILD_RANGE=4,VM_BOOTARGS_PUBLICATION_PENDING=5,
       VM_BOOTARGS_MISSING_ARGUMENT=6 };
/* updated_fields bits: virt_base,phys_base,mem_size,top_of_kernel_data,devtree. */
typedef struct {
    uint64_t required_size,missing_offset,missing_width,available,
             write_address,write_size,updated_fields;
    uint32_t status,revision;
} vm_sptm_bootargs_result;
int vm_sptm_bootargs_source_reference(const uint8_t *,size_t,
    const vm_sptm_bootargs_layout *,vm_sptm_bootargs_write,void *,vm_sptm_bootargs_result *);
#endif
