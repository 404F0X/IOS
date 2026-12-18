#ifndef VM_MONITOR_PUBLICATION_H
#define VM_MONITOR_PUBLICATION_H
#include "monitor_caller.h"
#include "monitor_regions.h"
#include "sptm_shared_export_relocated.h"
#include "sptm_boot_args_state.h"
#include "monitor_slot_fields.h"

typedef struct vm_monitor_publication vm_monitor_publication;
typedef void (*vm_monitor_observe)(void *,unsigned write,uint64_t pc,uint64_t va,
                                   uint64_t pa,unsigned width,uint64_t value);
typedef struct {
    uint64_t base,count_pa,rows_pa;
    vm_monitor_read physical;
    mapper_action_fn action;
    vm_monitor_observe observe;
    void *context;
} vm_monitor_source;

typedef struct {
    monitor_image_args_result args;
    sptm_shared_export_result shared;
    sptm_boot_allocate_state handoff,exit;
    uint64_t address,regions,stores,stored_bytes,missing,width;
    unsigned stage,memory_status;
} vm_monitor_publish_result;

/* Run the ordinary 75E3C and 76024 fragments on a private sparse copy.
 * The physical reader and its context must remain valid until release.
 * An incomplete fragment reports its dependency and publishes no view. */
int vm_monitor_publish(const vm_monitor_source *,const sptm_boot_allocate_state *,
                       vm_monitor_publish_result *,vm_monitor_publication **);
typedef struct {
    sptm_io_ranges_result result;
    sptm_boot_allocate_state entry;
} vm_monitor_prefix;
/* The saved 75D50 caller owns its register inputs. Its first eight stack
 * writes and the fragments above use one private view throughout. */
int vm_monitor_publish_constructor(const vm_monitor_source *,const sptm_boot_allocate_state *,
                                   vm_monitor_prefix *,vm_monitor_publish_result *,
                                   vm_monitor_publication **);
typedef struct {
    sptm_io_ranges_result result;
    sptm_boot_allocate_state frame;
} vm_monitor_return;
/* The external action provider must supply the counter. The saved frame
 * and its validity tags are owned by this invocation, including its BL. */
int vm_monitor_publish_return(const vm_monitor_source *,const sptm_boot_allocate_state *,
                              vm_monitor_prefix *,vm_monitor_publish_result *,
                              vm_monitor_return *,vm_monitor_publication **);
typedef struct {
    vm_monitor_return update;
    uint64_t record,word440;
    unsigned char byte410,byte438;
} vm_monitor_current_fields;
/* The constructor and returned caller share the same private stores.
 * The observed fields are read back from this view after the last store. */
int vm_monitor_publish_current(const vm_monitor_source *,const sptm_boot_allocate_state *,
                               vm_monitor_prefix *,vm_monitor_publish_result *,
                               vm_monitor_return *,vm_monitor_current_fields *,
                               vm_monitor_publication **);
int vm_monitor_published_read(void *,uint64_t,void *,size_t);
/* Extract just the three current-record stores retired in this view.
 * Their PC, physical address and value come from the producer, not an
 * inferred address or a previous execution's exit frame. */
int vm_monitor_cpu_stores(const vm_monitor_publication *,uint64_t record,uint64_t slot,
                          vm_monitor_slot_field_evidence out[3]);
void vm_monitor_publication_release(vm_monitor_publication *);
#endif
