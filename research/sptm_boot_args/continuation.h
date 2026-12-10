#ifndef SPTM_ARGS_CONTINUATION_H
#define SPTM_ARGS_CONTINUATION_H
#include <stdint.h>
struct sptm_args_property {uint64_t address;uint32_t size;int32_t status;};
struct sptm_args_services {
    void *context;
    int (*read)(void *,uint64_t,void *,uint64_t);
    int (*write)(void *,uint64_t,const void *,uint64_t);
    int (*property)(void *,uint64_t,struct sptm_args_property *);
    int (*counter)(void *,uint64_t *);
};
struct sptm_args_result {uint64_t stop_pc,physical,object;uint32_t complete,reserved;};
/* Full constructor field semantics, after its real CPU-bank selection.
 * Stack/PAC/return belong to the original instruction executor. No source
 * object memset, property value, physical fallback or timer is fabricated. */
int sptm_args_constructor_fields(const struct sptm_args_services *,uint64_t,
                                uint64_t,struct sptm_args_result *);
#endif
