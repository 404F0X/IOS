#ifndef VM_BOOTSTRAP_EARLY_MAP_RUNTIME_H
#define VM_BOOTSTRAP_EARLY_MAP_RUNTIME_H
#include "early_map_allocate.h"
#include "early_map_prng.h"
typedef struct {
 early_map_allocate_result allocator;
 early_prng_result random[2];
 service_table_call pending;
 mapper_word value,stop,missing,width,map,holes,random_calls;
 unsigned status,returned;
} early_map_runtime_result;
/* Actual80D4ED8 map-create on this Bus. PRNG8138D14 executes its real C,
 * reading only this Bus's previously produced random state. No seed/cache,
 * allocator result, stolen_count or map/holes object is supplied. */
int vm_early_map_runtime_reference(const mapper_bus*,const mapper_word[31],
 mapper_word return_pc,unsigned profile,service_table_invoke_fn,void*,
 early_map_runtime_result*);
typedef struct {
 early_prng_result producer;
 early_map_runtime_result consumer;
 mapper_word value,stop,missing,width;
 unsigned status,returned;
} early_map_bootstrap_result;
/* Two explicit ordered function-ABI stages on one Bus: actual Args/DRBG/
 * random_bool_init producer, then complete map_create_options. Entropy,
 * storage, software nonce and signing actions are declared Bus inputs. */
int vm_early_map_runtime_bootstrap_reference(const mapper_bus*,
 mapper_word args_source,mapper_word generator,const mapper_word[31],
 mapper_word return_pc,unsigned profile,service_table_invoke_fn,void*,
 early_map_bootstrap_result*);
#endif
