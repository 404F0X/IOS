/* APFS query workspace return through 808D358 and the existing zone free. */
#include "apfs_workspace_release.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {
    const mapper_bus *bus;
    apfs_query_result *out;
    jmp_buf escape;
} H;

static _Noreturn void stop(H *h,unsigned status,U pc,U address,U width){
    h->out->status=status;h->out->stop=pc;
    h->out->missing=address;h->out->width=width;
    longjmp(h->escape,1);
}
static U rd(H *h,U pc,U address,unsigned width){
    U value=0;
    if(!h->bus || !h->bus->read ||
       !h->bus->read(h->bus->opaque,pc,address,width,&value))
        stop(h,1,pc,address,width);
    h->out->reads++;
    return width==8?value:value&((UINT64_C(1)<<(8*width))-1);
}
static void wr(H *h,U pc,U address,U value){
    if(!h->bus || !h->bus->write ||
       !h->bus->write(h->bus->opaque,pc,address,8,value))
        stop(h,2,pc,address,8);
    h->out->writes++;
}
static void merge(H *h,const upl_context_free_result *child){
    h->out->reads+=child->reads;
    h->out->writes+=child->writes;
    h->out->actions+=child->actions;
    if(child->status || !child->returned){
        h->out->pending=child->pending;
        stop(h,child->status?child->status:4,child->stop,child->missing,child->width);
    }
}
int apfs_workspace_release_reference(const mapper_bus *bus,U entry,
        const U x[31],unsigned profile,const upl_context_free_cpu *cpu,
        apfs_query_result *out){
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    H h={.bus=bus,.out=out};
    if(setjmp(h.escape))return (int)out->status;
    if(profile!=7)stop(&h,3,entry,profile,0);
    if(!x || (entry!=K(a79e8dc) && entry!=K(a79e92c)))stop(&h,4,entry,entry,0);
    int decoded=entry==K(a79e92c);
    U handle=rd(&h,entry,x[28]+0xd28,8);
    U zone=rd(&h,K(808d370),handle,8);
    U stats=rd(&h,K(808d370),handle+8,8);
    U size=rd(&h,K(808d374),zone+0x34,2);
    upl_context_free_result child;
    upl_kernel_bzero_reference_cpu(bus,x[21],size,K(808d384),cpu,NULL,NULL,&child);
    merge(&h,&child);
    U args[4]={zone,stats,x[21],size};
    upl_context_free_reference_cpu(bus,K(808838c),args,entry+12,
                                    cpu,NULL,NULL,&child);
    merge(&h,&child);
    U charged=rd(&h,entry+16,x[27],8);
    wr(&h,entry+16,x[27],charged-UINT64_C(0x1220));
    if(decoded && !rd(&h,K(a79e940),x[19],8))stop(&h,4,K(a79e950),K(a79e950),0);
    out->value=decoded?0:x[24];
    out->stop=K(a79e73c);
    out->returned=1;
    return 0;
}
