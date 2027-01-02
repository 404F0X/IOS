/* Return the two temporary allocations to their own zones before handing
 * the independently allocated ResourceFork record to the vnode constructor. */
#include "apfs_workspace_release.h"
#include "apfs_release.h"
#include "apfs_vnode_prepare.h"

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))

static int unwind(const mapper_bus *bus,U pc,U x[31],U *sp,apfs_query_result *out){
    apfs_vnode_prepare_result part;
    int status=apfs_resource_unwind_reference(bus,pc,x,sp,&part);
    out->reads+=part.reads;
    out->writes+=part.writes;
    out->actions+=part.actions;
    out->status=part.status;
    out->stop=part.stop;
    out->missing=part.missing;
    out->width=part.width;
    out->value=part.value;
    out->pending=part.pending;
    out->returned=part.returned;
    return status;
}

int apfs_resource_publish_reference(const mapper_bus *bus,U x[31],U *sp,
                                    const upl_context_free_cpu *cpu,apfs_query_result *out){
    int status=apfs_resource_record_reference(bus,x,sp,cpu,out);
    if(status || out->stop!=K(a79e92c))return status;
    apfs_query_result work;
    status=apfs_workspace_release_reference(bus,out->stop,x,7,cpu,&work);
    work.reads+=out->reads;
    work.writes+=out->writes;
    work.actions+=out->actions;
    *out=work;
    if(status || work.stop!=K(a79e73c))return status;
    x[24]=work.value;
    if(unwind(bus,K(a79e8f0),x,sp,out))return (int)out->status;

    x[20]=x[0];
    apfs_release_result key;
    status=apfs_release_reference(bus,out->stop,x,*sp,7,cpu,&key);
    *out=(apfs_query_result){.status=key.status,.pending=key.pending,.value=key.value,
        .stop=key.stop,.missing=key.missing,.width=key.width,.returned=key.returned,
        .reads=out->reads+key.reads,.writes=out->writes+key.writes,.actions=out->actions+key.actions};
    if(status || key.stop!=K(a79e76c))return status;
    return unwind(bus,key.stop,x,sp,out);
}
