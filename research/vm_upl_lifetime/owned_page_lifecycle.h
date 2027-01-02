#ifndef OWNED_PAGE_LIFECYCLE_H
#define OWNED_PAGE_LIFECYCLE_H
#include <stdint.h>
typedef uint64_t owned_page_u64;
typedef struct {
 void *context;
 int (*read)(void *,owned_page_u64,void *,owned_page_u64);
 int (*write)(void *,owned_page_u64,const void *,owned_page_u64);
 int (*maintain)(void *,owned_page_u64,owned_page_u64);
} owned_page_services;
typedef struct {
 owned_page_u64 stop_pc,pages,retyped,pte_writes,maintenance;
} owned_page_retype_result;
/* Explicit AVAILABLE function ABI; every field/row comes from this Bus. */
int owned_page_retype_reference(owned_page_services *,owned_page_u64,
 owned_page_u64,owned_page_u64,owned_page_u64,owned_page_retype_result *);
typedef struct {owned_page_u64 stop_pc,fault_pc;} owned_page_export_result;
int owned_page_export_reference(owned_page_services *,owned_page_u64,
 owned_page_export_result *);
#include "object_lock.h"
#include "object_unlock.h"
#include "page_insert.h"
#include "page_free.h"
#include "page_grab.h"
typedef struct {
 upl_object_lock_result lock;
 vm_page_insert_result insert;
 vm_page_free_result free_page;
 upl_object_unlock_result unlock;
 vm_page_grab_result grab;
 owned_page_u64 value,stop,missing,width,reads,writes,metadata_status;
 unsigned status,returned,stage,initialized,metadata_initialized;
} owned_page_ap_result;
/* New virgin AP function ABI on the already owned same-domain resource.
 * Initializes libsptm using this Bus's real exported Args, then actual
 * page-init -> object lock -> insert -> full free -> unlock -> grab.
 * No physical metadata or successful callee is supplied by this API. */
int owned_page_ap_reference(const mapper_bus *,owned_page_u64 libsptm_args,
 owned_page_u64 page,owned_page_u64 ppnum,owned_page_u64 array_lo,
 owned_page_u64 array_hi,const mapper_word insert_registers[31],
 owned_page_u64 sp,owned_page_u64 return_pc,unsigned profile,
 service_table_invoke_fn,void *,owned_page_ap_result *);
#endif
