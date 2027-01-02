#ifndef VM_SPTM_ADT_OSLOG_SOURCE_H
#define VM_SPTM_ADT_OSLOG_SOURCE_H
#include "sptm_adt_source.h"
/* Snapshot is a complete/partial retained object, not a boot publication. */
typedef int (*vm_sptm_adt_oslog_snapshot)(void *,const uint8_t *,size_t);
enum {VM_OSLOG_TRANSFORMED=0,VM_OSLOG_WIRE_PENDING=1,VM_OSLOG_ARM_IO_MISSING=2,
      VM_OSLOG_NAMES_TYPE=3,VM_OSLOG_RANGES_MISSING=4,VM_OSLOG_RANGES_TYPE=5,
      VM_OSLOG_TYPED_RANGES_UNSUPPORTED=6,VM_OSLOG_SNAPSHOT_PENDING=7,
      VM_OSLOG_PUBLICATION_PENDING=8};
typedef struct {
    vm_sptm_adt_result wire;
    uint64_t matches,names_updated,ranges_updated,error_node_offset;
    uint32_t status,transformed,snapshot_retired,published;
} vm_sptm_adt_oslog_result;
int vm_sptm_adt_oslog_transform(const uint8_t *,size_t,vm_sptm_adt_oslog_snapshot,
                              void *,vm_sptm_adt_oslog_result *);
/* layout=NULL selects transform-only. On transform failure, only the explicit
 * diagnostic snapshot can retire; write is never called. */
int vm_sptm_adt_oslog_source_reference(const uint8_t *,size_t,const vm_sptm_adt_layout *,
    vm_sptm_adt_oslog_snapshot,void *,vm_sptm_adt_write,void *,vm_sptm_adt_oslog_result *);
#endif
