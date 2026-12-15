/* Actual 21G93 APFS hash-table allocation, clearing and lock-vector setup. */
#include "apfs_hash_setup.h"
#include "../typed_heap/iomalloc_allocator.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000) + UINT64_C(0x##x))
typedef struct {
    const mapper_bus *bus;
    apfs_hash_setup_result *r;
    jmp_buf escape;
} Host;

static _Noreturn void stop(Host *h,unsigned status,U pc,U address,U width){
    h->r->status=status;h->r->stop=pc;
    h->r->missing=address;h->r->width=width;
    longjmp(h->escape,1);
}
static _Noreturn void boundary(Host *h,U pc){stop(h,4,pc,pc,0);}
static U get(Host *h,U pc,U address,unsigned width){
    U value=0;
    if(!h->bus || !h->bus->read ||
       !h->bus->read(h->bus->opaque,pc,address,width,&value))
        stop(h,1,pc,address,width);
    h->r->reads++;
    return width==8 ? value : value&((UINT64_C(1)<<(width*8))-1);
}
static void put(Host *h,U pc,U address,unsigned width,U value){
    if(width<8)value&=(UINT64_C(1)<<(width*8))-1;
    if(!h->bus || !h->bus->write ||
       !h->bus->write(h->bus->opaque,pc,address,width,value))
        stop(h,2,pc,address,width);
    h->r->writes++;
}
static void ldadd(Host *h,U pc,U address,U value){
    U old=get(h,pc,address,8);
    put(h,pc,address,8,old+value);
}
static _Noreturn void pending(Host *h,U pc,U target,const U args[8],U mask){
    h->r->pending=(service_table_call){.pc=pc,.target=target,
        .return_pc=pc+4,.defined_argument_mask=mask};
    memcpy(h->r->pending.arguments,args,8*sizeof(U));
    boundary(h,target);
}
static _Noreturn void allocate(Host *h,U view,U size,U ret){
    /* 85ED564..574: tagged typed view, flags 0x1f1004, X3=0. */
    U args[4]={view|1,size,0x1f1004,0};
    iomalloc_allocator_result r;
    h->r->value=size;
    if(!h->bus)stop(h,1,K(8026c88),view+0x48,4);
    iomalloc_allocator_reference(h->bus,K(8026c54),args,ret,0,0,&r);
    h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
    h->r->pending=r.pending;
    if(r.status || !r.returned)
        stop(h,r.status ? r.status : 4,r.stop,r.missing,r.width);
    boundary(h,ret);
}
static _Noreturn void sysctl_request(Host *h,U table,U mask_pointer,U sp){
    put(h,K(a715fb4),K(ae14d48),8,table);
    U mask=get(h,K(a715fb8),mask_pointer,4);
    put(h,K(a715fc0),K(ae14d40),4,(uint32_t)(mask+1));
    if(!table)boundary(h,K(a716114));
    U args[8]={K(797e000),sp+0x1c,sp+0x10,0,0};
    pending(h,K(a715fe0),K(8477470),args,31);
}
static _Noreturn void clear_hash(Host *h,const U x[31],U sp){
    U table=x[0];
    if(!table)boundary(h,K(a7836b4));
    ldadd(h,K(a783638),K(ae14de0),x[20]);
    uint32_t power=(uint32_t)x[22],buckets=(uint32_t)x[21];
    if(power>=2){
        uint32_t count=buckets>1 ? buckets : 1;
        U remaining=((U)count+1)&UINT64_C(0xfffffffe);
        U last=(U)count-1;
        U lane0=get(h,K(a783660),K(7956170),8);
        U lane1=get(h,K(a783660),K(7956178),8);
        U cursor=table+8;
        do{
            if(last>=lane0)put(h,K(a783680),cursor-8,8,0);
            if(last>=lane1)put(h,K(a78368c),cursor,8,0);
            lane0+=2;lane1+=2;cursor+=16;remaining-=2;
        }while(remaining);
    }
    put(h,K(a7836a4),x[19],4,(uint32_t)(buckets-1));
    /* A7836CC..D8 restore the private 0x30-byte callee frame. */
    sysctl_request(h,table,x[19],sp+0x30);
}
static _Noreturn void prefix(Host *h,U sp){
    put(h,K(a715f7c),sp+0x1c,4,0);
    put(h,K(a715f84),sp+0x10,8,4);
    U pointer=get(h,K(a715f8c),K(7f64f40),8);
    int32_t count=(int32_t)get(h,K(a715f90),pointer,4);
    count>>=2;
    put(h,K(a715f9c),K(ae14d40),4,(uint32_t)count);
    if(count<1)sysctl_request(h,0,K(ae14d44),sp);
    uint32_t power=1;
    while(power<=(uint32_t)count)power<<=1;
    U bytes=(U)(power>>1)<<3;
    allocate(h,K(7f70710),bytes,K(a78362c));
}
static _Noreturn void sysctl_return(Host *h,const U x[31],U sp){
    if((uint32_t)x[0])boundary(h,K(a715fec));
    uint32_t count=(uint32_t)get(h,K(a71602c),sp+0x1c,4)<<1;
    put(h,K(a716034),K(ae14d08),4,count);
    U bytes=(count>>31) ? UINT64_C(0x8000000000000000) : (U)count<<3;
    allocate(h,K(7f70990),bytes,K(a716054));
}
static void lock_request(Host *h,U group_base,U attribute_base){
    U args[8]={get(h,K(a716080),group_base+0xcf0,8),0};
    args[1]=get(h,K(a716084),attribute_base+0xce0,8);
    pending(h,K(a716088),K(802d294),args,3);
}
static void vector_return(Host *h,const U x[31]){
    U count=(U)(int64_t)(int32_t)get(h,K(a716054),x[19]+0xd08,4);
    if(!x[0])boundary(h,K(a7160f4));
    ldadd(h,K(a716068),K(ae14de0),count<<3);
    put(h,K(a716070),K(ae14d00),8,x[0]);
    if((int32_t)count>=1)lock_request(h,x[24],x[23]);
    h->r->stop=K(a7160a4);
}
static void lock_return(Host *h,const U x[31]){
    U vector=get(h,K(a71608c),x[25]+0xd00,8);
    put(h,K(a716090),vector+(x[26]<<3),8,x[0]);
    U index=x[26]+1;
    U count=(U)(int64_t)(int32_t)get(h,K(a716098),x[19]+0xd08,4);
    if((int64_t)index<(int64_t)count)lock_request(h,x[24],x[23]);
    h->r->stop=K(a7160a4);
}
int apfs_hash_setup_reference(const mapper_bus *bus,U entry,const U x[31],
    U sp,unsigned profile,apfs_hash_setup_result *r){
    if(!r)return 4;
    memset(r,0,sizeof(*r));
    Host h={.bus=bus,.r=r};
    if(setjmp(h.escape))return (int)r->status;
    if(!x)boundary(&h,entry);
    if(profile!=7)stop(&h,3,entry,profile,0);
    switch(entry){
    case K(a715f7c):prefix(&h,sp);
    case K(a78362c):clear_hash(&h,x,sp);
    case K(a715fe4):sysctl_return(&h,x,sp);
    case K(a716054):vector_return(&h,x);break;
    case K(a71608c):lock_return(&h,x);break;
    default:boundary(&h,entry);
    }
    return 0;
}
