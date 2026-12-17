/* Ordinary named-stream construction, through the VFS v_data store. */
#include "apfs_query.h"
#include "apfs_vnode_prepare.h"
#include "apfs_resource_name.h"
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))

int apfs_resource_constructor_step(const mapper_bus *bus,U x[31],U *sp,apfs_query_result *out){
    apfs_vnode_prepare_result part;
    int status=apfs_vnode_constructor_step(bus,out->stop,x,sp,&part);
    *out=(apfs_query_result){.status=part.status,.stop=part.stop,.pending=part.pending,
        .missing=part.missing,.width=part.width,.value=part.value,.returned=part.returned,
        .reads=out->reads+part.reads,.writes=out->writes+part.writes,.actions=out->actions+part.actions};
    return status;
}

int apfs_resource_initialize_reference(const mapper_bus *bus,U x[31],U *sp,
                                       const upl_context_free_cpu *cpu,apfs_query_result *out){
    int status=apfs_resource_publish_reference(bus,x,sp,cpu,out);
    if(status || out->stop!=K(a70938c))return status;
    if(apfs_resource_constructor_step(bus,x,sp,out) || out->stop!=K(8497994))return (int)out->status;

    /* snprintf takes the two variadic arguments from the real caller SP.
     * Its ABI leaves X3..18, the flags and SIMD inputs unspecified. */
    apfs_resource_name_state input={.pc=out->stop,.sp=*sp},formatted;
    memcpy(input.x,x,3*sizeof(U));
    memcpy(input.x+19,x+19,12*sizeof(U));
    apfs_resource_name_result name;
    status=apfs_resource_name_reference(bus,input.pc,&input,x[30],&name,&formatted);
    out->reads+=name.reads;
    out->writes+=name.writes;
    out->actions+=name.actions;
    out->stop=name.stop;
    out->value=name.value;
    out->missing=name.missing;
    out->width=name.width;
    out->status=name.status;
    if(status)return status;
    if(!name.returned || formatted.pc!=K(a709414) || formatted.sp!=*sp){
        out->status=4;
        out->missing=formatted.pc;
        return 4;
    }
    memcpy(x,formatted.x,sizeof(formatted.x));
    if(apfs_resource_constructor_step(bus,x,sp,out) || out->stop!=K(81a9158))return (int)out->status;
    return apfs_resource_constructor_step(bus,x,sp,out);
}
