#ifndef SPTM_MAPPED_RETURN_H
#define SPTM_MAPPED_RETURN_H
#include <stdint.h>
struct mapped_return_frame {
    uint64_t x[31];uint8_t q[32][16];uint64_t sp,pc,nzcv;
};
typedef int(*mapped_return_read)(void *,uint64_t pc,uint64_t address,void *,uint64_t);
typedef int(*mapped_return_auth)(void *,uint64_t pc,uint64_t pointer,uint64_t modifier,uint64_t *target);
struct mapped_return_services {void *context;mapped_return_read read;mapped_return_auth authenticate;};
/* Entry89a70/SP is explicitly bound to the preserved original88770 prologue.
 * The function reads the saved target-produced register values and authenticates
 * the actual signed pointer; there is no LR/FP input substituted for its loads. */
int sptm_mapped_return(const struct mapped_return_services *,uint64_t base,
    struct mapped_return_frame *,uint64_t *stop);
#endif
