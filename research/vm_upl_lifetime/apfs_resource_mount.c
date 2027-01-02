/* Attach the named VREG to its own UBC, pager, VM object and mount queue. */
#include "apfs_query.h"
#include "vnode_ubc_initialize.h"
#include "apfs_vnode_prepare.h"
#include "vfs_string_cache.h"
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))

static int vreg(const mapper_bus *bus,U x[31],U sp,vnode_ubc_state *state,
                apfs_query_result *out){
    vnode_ubc_result r;
    int status=vnode_ubc_initialize_reference(bus,out->stop,x,sp,15,state,&r);
    out->reads+=r.reads;
    out->writes+=r.writes;
    out->actions+=r.actions;
    out->pending=r.pending;
    out->stop=r.stop;
    out->status=r.status;
    out->missing=r.missing;
    out->width=r.width;
    return status;
}

static int mount_resource(const mapper_bus *bus,U x[31],U *sp,const upl_context_free_cpu *cpu,
                          vnode_ubc_state *state,apfs_query_result *out){
    int status=apfs_resource_initialize_reference(bus,x,sp,cpu,out);
    if(status || out->stop!=K(81a3fa0))return status;
    if(vreg(bus,x,*sp,state,out) || out->stop!=K(81a4054))return (int)out->status;
    x[19]=1;
    x[0]=0;
    x[30]=K(81a3fe8);
    if(x[22]){
        out->status=4;
        out->missing=out->stop=K(81a4068);
        return 4;
    }
    status=vreg(bus,x,*sp,state,out);
    if(status==4 && out->stop==K(8189944) && out->pending.pc==K(81a472c)){
        /* The ordinary VREG takes 81A4108, 81A44E0, then the name call. */
        x[25]=1;
        x[19]=0;
        memcpy(x,out->pending.arguments,4*sizeof(U));
        x[30]=out->pending.return_pc;
    }
    return status;
}

int apfs_resource_mount_reference(const mapper_bus *bus,U x[31],U *sp,
                                  const upl_context_free_cpu *cpu,apfs_query_result *out){
    vnode_ubc_state state={0};
    return mount_resource(bus,x,sp,cpu,&state,out);
}

static int string_step(const mapper_bus *bus,U x[31],U sp,vfs_string_state *cache,
                       apfs_query_result *out){
    vfs_string_result r;
    int status=vfs_string_cache_reference(bus,out->stop,x,sp,7,cache,&r);
    *out=(apfs_query_result){.pending=r.pending,.stop=r.stop,.status=r.status,.value=r.value,
        .missing=r.missing,.width=r.width,.returned=r.returned,.reads=out->reads+r.reads,
        .writes=out->writes+r.writes,.actions=out->actions+r.actions};
    return status;
}

int apfs_resource_link_reference(const mapper_bus *bus,U x[31],U *sp,
                                 const upl_context_free_cpu *cpu,apfs_query_result *out){
    vnode_ubc_state state={0};
    int status=mount_resource(bus,x,sp,cpu,&state,out);
    if(status!=4 || !out || out->stop!=K(8189944) || out->pending.pc!=K(81a472c))return status;
    vfs_string_state cache={0};
    if(string_step(bus,x,*sp,&cache,out) || out->stop!=K(81a4730))return (int)out->status;
    x[0]=out->value;
    status=string_step(bus,x,*sp,&cache,out);
    if(status!=4 || out->stop!=K(8090af4) || out->pending.pc!=K(81a475c))return status;
    x[30]=out->pending.return_pc;

    /* The policy helper computes the return status. Resume the actual
     * epilogue so that the stack supplies both the caller PC and registers. */
    vnode_ubc_result policy;
    U result=0;
    status=vnode_ubc_complete_reference(bus,x,K(81a4a8c),7,&state,&result,&policy);
    *out=(apfs_query_result){.pending=policy.pending,.stop=policy.stop,.status=policy.status,
        .missing=policy.missing,.width=policy.width,.reads=out->reads+policy.reads,
        .writes=out->writes+policy.writes,.actions=out->actions+policy.actions};
    if(status || policy.stop!=K(81a4a8c))return status;
    x[25]=result;
    apfs_vnode_prepare_result link;
    status=apfs_resource_unwind_reference(bus,policy.stop,x,sp,&link);
    *out=(apfs_query_result){.pending=link.pending,.stop=link.stop,.status=link.status,
        .missing=link.missing,.width=link.width,.value=link.value,.returned=link.returned,
        .reads=out->reads+link.reads,.writes=out->writes+link.writes,.actions=out->actions+link.actions};
    return status;
}
