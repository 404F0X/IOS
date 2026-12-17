#include "apfs_volume.h"

int apfs_volume_start_reference(const mapper_bus *bus,mapper_word x[31],mapper_word *sp,
                                const upl_context_free_cpu *cpu,apfs_query_result *out){
    int status=apfs_volume_construct_reference(bus,x,sp,cpu,out);
    if(status || out->stop!=UINT64_C(0xfffffe000a7cba98))return status;
    apfs_query_result locks;
    status=apfs_volume_locks_reference(bus,x,sp,cpu,&locks);
    locks.reads+=out->reads;
    locks.writes+=out->writes;
    locks.actions+=out->actions;
    *out=locks;
    return status;
}
