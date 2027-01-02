#ifndef SPTM_SHARED_EXPORT_H
#define SPTM_SHARED_EXPORT_H
#include <stdint.h>
struct sptm_export_services {
    void *context;
    int (*read)(void *,uint64_t,void *,uint64_t);
    int (*write)(void *,uint64_t,const void *,uint64_t);
};
struct sptm_export_result {uint64_t stop_pc,fault_pc;};
/*76024..760ec: x8=B+a5070, x19=B+59000, x20=B+5b000.
 *The caller has already crossed the required loader-property queries. */
int sptm_shared_export(const struct sptm_export_services *,uint64_t,
                       struct sptm_export_result *);
#endif
