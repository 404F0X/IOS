#ifndef VM_BOOTSTRAP_EARLY_MAP_CRAM_SEQUENCE_H
#define VM_BOOTSTRAP_EARLY_MAP_CRAM_SEQUENCE_H
#include "early_map_cram.h"

typedef struct {
 service_table_call pending;
 early_map_cram_result last_cram;
 mapper_word stop,missing,width,reads,writes,actions;
 mapper_word zones[3],elements[3],pages,stolen_delta;
 unsigned status,returned,completed_crams;
} early_map_cram_sequence_result;
/* The retained vm_map_init Frame has reached its first actual8731890 call,
 * with X19=map zone and X20=the map-size global page. Continue that call and
 * its real873514C..8735220 caller; ret is the original vm_map_init return.
 * No constructor, allocator or physical-page output is supplied here. */
int vm_early_map_cram_sequence_reference(const mapper_bus*,
 const mapper_word registers[31],mapper_word return_pc,
 const upl_context_free_cpu*,unsigned profile,service_table_invoke_fn,void*,
 early_map_cram_sequence_result*);
#endif
