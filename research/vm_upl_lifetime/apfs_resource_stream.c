/* Append the decoded data stream to the new fsnode's type-4 name. */
#include "apfs_query.h"
#include "apfs_named_stream.h"

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))

int apfs_resource_stream_reference(const mapper_bus *bus,U x[31],U *sp,
                                   const upl_context_free_cpu *cpu,apfs_query_result *out){
    int status=apfs_resource_link_reference(bus,x,sp,cpu,out);
    if(status || out->stop!=K(a709694))return status;
    if(apfs_resource_constructor_step(bus,x,sp,out) || out->stop!=K(a816844))
        return (int)out->status;
    apfs_xfield_result field;
    status=apfs_named_stream_reference(bus,out->stop,x,*sp,7,&field);
    *out=(apfs_query_result){.pending=field.pending,.stop=field.stop,.status=field.status,
        .missing=field.missing,.width=field.width,.value=field.value,.returned=field.returned,
        .reads=out->reads+field.reads,.writes=out->writes+field.writes,.actions=out->actions+field.actions};
    if(status || field.stop!=K(a709750))return status;
    x[0]=field.value;
    return apfs_resource_constructor_step(bus,x,sp,out);
}
