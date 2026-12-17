/* Single-bus ResourceFork lookup through the cached APFS tree handoff. */
#include "apfs_query.h"
#include "apfs_vnode_prepare.h"

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))

static int query_step(const mapper_bus *bus,U x[31],U sp,
                      const upl_context_free_cpu *cpu,apfs_query_result *out){
    U reads=out->reads,writes=out->writes,actions=out->actions;
    int status=apfs_query_reference(bus,out->stop,x,sp,7,cpu,out);
    out->reads+=reads;
    out->writes+=writes;
    out->actions+=actions;
    return status;
}

int apfs_resource_tree_reference(const mapper_bus *bus,U x[31],U *sp,
                                 const upl_context_free_cpu *cpu,apfs_query_result *out){
    if(!out || !sp || !x)return 4;
    apfs_vnode_prepare_result key;
    int status=apfs_resource_key_reference(bus,x,sp,7,&key);
    *out=(apfs_query_result){.pending=key.pending,.stop=key.stop,.status=key.status,
        .missing=key.missing,.width=key.width,.returned=key.returned,.value=key.value,
        .reads=key.reads,.writes=key.writes,.actions=key.actions};
    if(status || out->stop!=K(a79e804))return status;

    if(query_step(bus,x,*sp,cpu,out) || out->stop!=K(a79e80c))return (int)out->status;
    x[0]=out->value;
    x[30]=out->stop;
    if(query_step(bus,x,*sp,cpu,out) || out->stop!=K(a79ee8c))return (int)out->status;
    x[21]=x[0];
    x[27]=K(ae14de0);
    x[0]=x[20];x[1]=x[25];x[2]=0;x[3]=x[22];x[4]=*sp+0x10;
    x[30]=K(a79e868);
    if(query_step(bus,x,*sp,cpu,out) || out->stop!=K(a79e8a0))return (int)out->status;
    x[0]=0;
    x[25]=x[21]+0x340;
    x[26]=out->value;
    return 0;
}
