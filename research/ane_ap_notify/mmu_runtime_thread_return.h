#ifndef ANE_MMU_RUNTIME_THREAD_RETURN_H
#define ANE_MMU_RUNTIME_THREAD_RETURN_H
#include "mmu_runtime_device_mapper.h"

typedef struct {
    uint64_t x[31],sp,pc,nzcv;
    unsigned char q[512];
} thread_return_frame;
typedef int (*thread_return_read)(void*,uint64_t pc,uint64_t address,unsigned width,unsigned char*);
typedef int (*thread_return_write)(void*,uint64_t pc,uint64_t address,unsigned width,const unsigned char*);
typedef struct {
    thread_return_frame frame;
    uint64_t daif,missing,width,reads,writes,actions;
    unsigned status,returned;
} thread_return_result;

/* Same-Bus 9B768 continuation, including real saved-stack unwinds to7C34.
 * Byte callbacks preserve original 8/16-byte stack accesses and order.
 * action is the live mapper architecture interface: no counter/default
 * register is supplied here. Read sees initial RAM plus this call's writes.
 * status1/2/3/4 = missing read/write/action or unsupported actual branch.
 * Current normal System Thread, initially masked IRQs, and active-accounting
 * end/quiet trace phase are supported; an initially unmasked lock-acquisition
 * path, idle-thread callback or trace-producing phase remains strict.
 */
int runtime_thread_return_reference(const thread_return_frame*,uint64_t daif,
    thread_return_read,thread_return_write,mapper_action_fn,void*,thread_return_result*);
#endif
