/* Finish registration, free both temporary buffers and unwind the
 * constructor, lookup and ResourceFork wrapper using their saved frames. */
#include "apfs_query.h"
#include "apfs_hash_lookup.h"
#include "apfs_release.h"
#include "apfs_vnode_prepare.h"

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))

static int resume_caller(const mapper_bus *bus,U x[31],U *sp,apfs_query_result *out){
    apfs_vnode_prepare_result part;
    int status;
    if(out->stop==K(a709aa4))
        status=apfs_resource_call_reference(bus,out->stop,x,sp,7,&part);
    else
        status=apfs_vnode_return_reference(bus,out->stop,x,sp,7,&part);
    *out=(apfs_query_result){.status=part.status,.pending=part.pending,.value=part.value,
        .stop=part.stop,.missing=part.missing,.width=part.width,
        .reads=out->reads+part.reads,.writes=out->writes+part.writes,.actions=out->actions+part.actions};
    return status;
}

int apfs_resource_complete_reference(const mapper_bus *bus,U x[31],U *sp,
                                     const upl_context_free_cpu *cpu,apfs_query_result *out){
    int status=apfs_resource_stream_reference(bus,x,sp,cpu,out);
    if(!out || !sp || !x)return status;
    if(!status && out->stop==K(a758194) && out->returned)return 0;
    out->returned=0;
    if(status || out->stop!=K(a79be7c))return status;
    apfs_hash_lookup_result registration;
    status=apfs_register_vnode_reference(bus,x,sp,&registration);
    *out=(apfs_query_result){.status=registration.status,.pending=registration.pending,
        .value=registration.value,.stop=registration.stop,.missing=registration.missing,
        .width=registration.width,.reads=out->reads+registration.reads,
        .writes=out->writes+registration.writes,.actions=out->actions+registration.actions};
    if(status || out->stop!=K(a70980c))return status;
    apfs_release_result cleanup;
    status=apfs_release_reference(bus,out->stop,x,*sp,7,cpu,&cleanup);
    *out=(apfs_query_result){.status=cleanup.status,.pending=cleanup.pending,.value=cleanup.value,
        .stop=cleanup.stop,.missing=cleanup.missing,.width=cleanup.width,
        .reads=out->reads+cleanup.reads,.writes=out->writes+cleanup.writes,.actions=out->actions+cleanup.actions};
    if(status || !cleanup.returned || out->stop!=K(a709840))return status;
    const U returns[]={K(a708de4),K(a709aa4),K(a758194)};
    for(unsigned i=0;i<3;i++){
        status=resume_caller(bus,x,sp,out);
        if(status)return status;
        if(out->stop!=returns[i]){
            out->missing=out->stop;
            return (int)(out->status=4);
        }
    }
    out->returned=1;
    return 0;
}
