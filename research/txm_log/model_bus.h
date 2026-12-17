#ifndef TXM_LOG_MODEL_BUS_H
#define TXM_LOG_MODEL_BUS_H
#include "start.h"
#include "command.h"

/* PC-relative storage reads. The caller can expose individual readable
 * spans of the runtime tree and the image's string and vector constants. */
typedef struct {
    uint64_t property, missing;
    uint32_t size, stop, width, properties, families;
    uint8_t found, identity;
} txm_model_result;
int txm_model_bus(txm_log_state *,unsigned char *,uint64_t,
                  txm_command_read,void *,txm_model_result *);
#endif
