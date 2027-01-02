/* Public lck_mtx_unlock fast path, target 802c9d8..802c9fc.
 * The current-thread ABI is the same explicit TPIDR_EL1 identity as raw ARM.
 * This finite serial model exposes the actual slow entry on owner mismatch. */
#include <stdint.h>
#include <string.h>
typedef uint64_t u64;
struct services {void *context;int(*read)(void*,u64,void*,u64);int(*write)(void*,u64,const void*,u64);int(*pointer)(void*,u64,u64,int,u64*);};
struct result {u64 stop_pc,mount,label_zone,label_flags;};
int vfs_owner_unlock(struct services*s,u64 base,u64 thread,u64 lock,struct result*r){
    uint32_t tid,data,zero=0;memset(r,0,sizeof(*r));
    if(s->read(s->context,thread+0x4a0,&tid,4)||s->read(s->context,lock+8,&data,4))return -1;
    if(data!=tid){r->stop_pc=base+0x802ca00;return 1;}
    return s->write(s->context,lock+8,&zero,4);
}
