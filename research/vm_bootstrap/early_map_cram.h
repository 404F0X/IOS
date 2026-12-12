#ifndef VM_BOOTSTRAP_EARLY_MAP_CRAM_H
#define VM_BOOTSTRAP_EARLY_MAP_CRAM_H
#include "../vm_upl_lifetime/context_free.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word zone,memory,size,metadata,bitmap,thread,free_elements,pages;
 unsigned status,returned;
} early_map_cram_result;
/*8731890 zone_cram_early,80870F8 zcram_and_lock. Same-Bus bytes only.
 * profile1 declares serialized atomics; cpu is an independent explicit CPU
 * interface, never inferred from loop stride. Normal, untagged new chunks;
 * partial/percpu/permanent/inline-special paths keep exact strict boundaries.
 * Methods are void; use produced fields, not value as an allocator result. */
int vm_early_map_cram_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word return_pc,
 const upl_context_free_cpu*,unsigned profile,service_table_invoke_fn,void*,
 early_map_cram_result*);
#endif
