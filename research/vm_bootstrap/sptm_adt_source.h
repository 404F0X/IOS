#ifndef VM_SPTM_ADT_SOURCE_H
#define VM_SPTM_ADT_SOURCE_H
#include <stdint.h>
#include <stddef.h>
/* Explicit raw ADT component. Edits address canonical node paths, not host
 * source objects. SET_RAW clears an old property's type/template binding. */
enum { VM_ADT_SET_RAW=0,VM_ADT_DELETE=1 };
typedef struct {
    const char *path,*key;
    const uint8_t *data;
    size_t length;
    uint32_t kind;
} vm_sptm_adt_edit;
typedef struct {uint64_t address,capacity;uint32_t known_address,known_capacity;} vm_sptm_adt_layout;
typedef int (*vm_sptm_adt_write)(void *,uint64_t,const uint8_t *,size_t);
enum {VM_ADT_PUBLISHED=0,VM_ADT_MISSING_RAW=1,VM_ADT_MISSING_NAME=2,
      VM_ADT_UNSUPPORTED_WIRE=3,VM_ADT_MISSING_NODE=4,VM_ADT_MISSING_PROPERTY=5,
      VM_ADT_CAPACITY=6,VM_ADT_UNKNOWN_CAPACITY=7,VM_ADT_UNKNOWN_ADDRESS=8,
      VM_ADT_PUBLICATION_PENDING=9,VM_ADT_ALLOCATION=10,VM_ADT_DEPTH=11,
      VM_ADT_INVALID_ARGUMENT=12};
typedef struct {
    uint64_t input_consumed,serialized_size,nodes,properties,missing_offset,
             missing_width,edit_index,write_address,write_size;
    uint32_t status,parsed,built;
} vm_sptm_adt_result;
int vm_sptm_adt_source_reference(const uint8_t *,size_t,const vm_sptm_adt_edit *,
    size_t,const vm_sptm_adt_layout *,vm_sptm_adt_write,void *,vm_sptm_adt_result *);
#endif
