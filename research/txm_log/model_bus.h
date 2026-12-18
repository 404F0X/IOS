#ifndef TXM_LOG_MODEL_BUS_H
#define TXM_LOG_MODEL_BUS_H
#include "start.h"
#include "command.h"
#include "boot_range.h"

/* PC-relative storage reads. The caller can expose individual readable
 * spans of the runtime tree and the image's string and vector constants. */
typedef struct {
    uint64_t property, missing;
    uint32_t size, stop, width, properties, families;
    uint8_t found, identity;
} txm_model_result;
int txm_model_bus(txm_log_state *,unsigned char *,uint64_t,
                  txm_command_read,void *,txm_model_result *);

typedef struct {
    txm_boot_range range;
    txm_model_result lookup;
    uint64_t node;
    uint32_t segments,skipped;
} txm_startup_metadata;

/* Ordinary array-return path. Consume the ADT range descriptor and stop
 * before the next call. Neither the contents nor a service result are read. */
int txm_startup_metadata_read(const txm_cold_state *,uint64_t,
                             txm_command_read,void *,txm_startup_metadata *);
/* The initial links exist before the first tree property read. */
void txm_startup_metadata_init(uint64_t,txm_startup_metadata *);
int txm_startup_metadata_lookup(const txm_cold_state *,uint64_t,
                               txm_command_read,void *,txm_startup_metadata *);
#endif
