/* ResourceFork read through the APFS wrapper and the mounted inode cache.
 * Both frames and all persistent state stay on the caller's Bus. */
#include "apfs_vnode_prepare.h"
#include "apfs_hash_lookup.h"
#include "apfs_empty_vnode.h"
#include "apfs_fsnode_initialize.h"
#include "apfs_xfield_append.h"
#include "../typed_heap/iomalloc_allocator.h"
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))

static int lookup_key(const mapper_bus *bus,U x[31],U sp,unsigned profile,
                      apfs_vnode_prepare_result *out){
    apfs_hash_lookup_result lookup;
    apfs_outer_lookup_reference(bus,x,sp,profile,&lookup);
    out->reads+=lookup.reads;
    out->writes+=lookup.writes;
    out->actions+=lookup.actions;
    out->pending=lookup.pending;
    out->status=lookup.status;
    out->stop=lookup.stop;
    out->missing=lookup.missing;
    out->width=lookup.width;
    out->value=lookup.value;
    if(!lookup.status){
        /* A708DA8 loads the reserved vnode into X8 only on a miss. */
        x[0]=lookup.stop==K(a708f4c)?lookup.value:0;
        x[30]=K(a708da4);
    }
    return (int)lookup.status;
}

int apfs_resource_lookup_reference(const mapper_bus *bus,U x[31],U *sp,
                                   unsigned profile,apfs_vnode_prepare_result *out){
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    U pc=K(a758170);
    for(;;){
        if(pc==K(a708d90)){
            if(lookup_key(bus,x,*sp,profile,out) || out->stop!=K(a708f4c))
                return (int)out->status;
        }else{
            apfs_vnode_prepare_result part;
            if(pc==K(a708f4c) || pc==K(a709020))
                apfs_vnode_return_reference(bus,pc,x,sp,profile,&part);
            else
                apfs_resource_call_reference(bus,pc,x,sp,profile,&part);
            part.reads+=out->reads;
            part.writes+=out->writes;
            part.actions+=out->actions;
            *out=part;
            if(part.status || pc==K(a709aa4))return (int)part.status;
            if(part.returned && part.stop!=K(a709aa4))return 0;
        }
        pc=out->stop;
    }
}

static int prepare_step(const mapper_bus *bus,U pc,U x[31],U sp,
                        apfs_vnode_prepare_result *out){
    apfs_vnode_prepare_result part;
    apfs_vnode_prepare_reference(bus,pc,x,sp,x[30],7,NULL,NULL,&part);
    part.reads+=out->reads;
    part.writes+=out->writes;
    part.actions+=out->actions;
    *out=part;
    return (int)out->status;
}

static int allocate_pair(const mapper_bus *bus,U x[31],U sp,apfs_vnode_prepare_result *out){
    apfs_release_result empty;
    apfs_empty_vnode_live_reference(bus,x,sp,&empty);
    out->reads+=empty.reads;
    out->writes+=empty.writes;
    out->actions+=empty.actions;
    if(empty.status || !empty.returned){
        out->pending=empty.pending;
        out->stop=empty.stop;
        out->missing=empty.missing;
        out->width=empty.width;
        out->status=empty.status?empty.status:4;
        return (int)out->status;
    }
    iomalloc_allocator_result allocation={0};
    iomalloc_allocator_context cache={.bus=bus,.result=&allocation};
    apfs_fsnode_initialize_result node;
    apfs_fsnode_initialize_reference(bus,empty.stop,x,sp,7,iomalloc_zone_cache_invoke,&cache,&node);
    out->reads+=node.reads+cache.reads;
    out->writes+=node.writes+cache.writes;
    out->actions+=node.actions+cache.actions;
    if(node.status || !node.reached_boundary){
        out->pending=allocation.pending.target?allocation.pending:node.pending;
        out->stop=node.stop;
        out->missing=node.missing;
        out->width=node.width;
        out->status=node.status?node.status:4;
        return (int)out->status;
    }
    x[26]=node.fsnode;
    return prepare_step(bus,node.stop,x,sp,out);
}

static int field_step(const mapper_bus *bus,U args[31],apfs_vnode_prepare_result *out){
    apfs_xfield_result field;
    apfs_xfield_append_reference(bus,out->stop,args,15,&field);
    out->reads+=field.reads;
    out->writes+=field.writes;
    out->actions+=field.actions;
    out->pending=field.pending;
    out->stop=field.stop;
    out->missing=field.missing;
    out->width=field.width;
    out->status=field.status;
    args[0]=field.value;
    return (int)field.status;
}

/* A8163B4 keeps table and length in X19/X20 across both allocations.
 * The original outer registers remain live until the helper returns. */
static int construct_name(const mapper_bus *bus,U x[31],U sp,apfs_vnode_prepare_result *out){
    x[27]=out->value;
    x[28]=out->params;
    U args[31]={x[28],x[27]};
    args[19]=x[28];
    args[20]=x[27];
    if(field_step(bus,args,out))return (int)out->status;
    if(out->stop==K(a8163ec) && field_step(bus,args,out))return (int)out->status;
    if(out->stop==K(a81643c) && field_step(bus,args,out))return (int)out->status;
    if(out->stop!=K(a708f08))return 4;
    if(prepare_step(bus,out->stop,x,sp,out))return (int)out->status;
    x[22]=out->source_inode;
    x[28]=sp+0x27;
    x[30]=K(a708f28);
    U append[31]={out->params,4,2,x[23],x[27]};
    append[30]=x[30];
    if(field_step(bus,append,out))return (int)out->status;
    if(out->stop!=K(a708f28))return 4;
    return prepare_step(bus,out->stop,x,sp,out);
}

int apfs_resource_construct_reference(const mapper_bus *bus,U x[31],U *sp,
                                 unsigned profile,apfs_vnode_prepare_result *out){
    int status=apfs_resource_lookup_reference(bus,x,sp,profile,out);
    if(status || out->stop!=K(a708df4))return status;
    if(allocate_pair(bus,x,*sp,out))return (int)out->status;
    status=construct_name(bus,x,*sp,out);
    if(status){
        out->status=status;
        return status;
    }
    if(out->stop!=K(a708d90))return 0;
    x[26]=out->value;
    if(lookup_key(bus,x,*sp,profile,out) || out->stop!=K(a708db0))
        return (int)out->status;
    if(prepare_step(bus,out->stop,x,*sp,out))return (int)out->status;
    x[0]=1024;
    x[19]=x[26];
    x[20]=x[25];
    x[22]=*sp+0x38;
    x[23]=out->value;
    x[25]=x[24];
    x[26]=*sp-0x120;
    x[27]=*sp+0x28;
    x[29]=*sp-0x10;
    x[30]=K(a708de4);
    *sp-=0x210;
    return 0;
}

int apfs_resource_key_reference(const mapper_bus *bus,U x[31],U *sp,
                                unsigned profile,apfs_vnode_prepare_result *out){
    int status=apfs_resource_construct_reference(bus,x,sp,profile,out);
    if(status || out->stop!=K(a7090b4))return status;
    return apfs_resource_key_continue(bus,x,sp,out);
}
