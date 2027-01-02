/* 21G93 APFS existing-name stream append and data growth. */
#include "apfs_named_stream.h"
#include "apfs_release.h"
#include "../typed_heap/iomalloc_allocator.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus *bus;apfs_xfield_result *out;jmp_buf escape;} H;
static _Noreturn void stop(H *h,unsigned s,U pc,U a,U n){
    h->out->status=s;h->out->stop=pc;h->out->missing=a;h->out->width=n;
    longjmp(h->escape,1);
}
static _Noreturn void boundary(H *h,U pc){stop(h,4,pc,pc,0);}
static U rd(H *h,U pc,U a,unsigned n){
    U v=0;
    if(!h->bus||!h->bus->read||!h->bus->read(h->bus->opaque,pc,a,n,&v))stop(h,1,pc,a,n);
    h->out->reads++;
    return n==8?v:v&((UINT64_C(1)<<(8*n))-1);
}
static void wr(H *h,U pc,U a,unsigned n,U v){
    if(n<8)v&=(UINT64_C(1)<<(8*n))-1;
    if(!h->bus||!h->bus->write||!h->bus->write(h->bus->opaque,pc,a,n,v))stop(h,2,pc,a,n);
    h->out->writes++;
}
static void account(H *h,U pc,U delta){
    U n=rd(h,pc,K(ae14de0),8);
    wr(h,pc,K(ae14de0),8,n+delta);
}
static void copy(H *h,U dst,U src,U n){
    if(n>=64)boundary(h,K(7fc0a74));
    if(dst-src<n)boundary(h,K(7fc0b2c));
    for(U i=0;i<n;){
        unsigned width=n-i>=8?8:1;
        U v=rd(h,width==8?K(7fc0af8):K(7fc0b10),src+i,width);
        wr(h,width==8?K(7fc0afc):K(7fc0b14),dst+i,width,v);
        i+=width;
    }
}
static U allocate(H *h,U n){
    h->out->pending=(service_table_call){.pc=K(a816b34),.target=K(85ed478),
        .arguments={n},.defined_argument_mask=1,.return_pc=K(a816b38)};
    U args[4]={K(7ad5e60),n,0x31000,0};
    iomalloc_allocator_result child;
    iomalloc_zone_cache_reference(h->bus,K(8026c54),args,K(85ed4a8),NULL,NULL,&child);
    h->out->reads+=child.reads;h->out->writes+=child.writes;h->out->actions+=child.actions;
    if(child.pending.target)h->out->pending=child.pending;
    if(child.status||!child.returned)stop(h,child.status?child.status:4,child.stop,child.missing,child.width);
    if(child.value){
        U charged=rd(h,K(85ed4b4),K(aba38a8),8);
        wr(h,K(85ed4b4),K(aba38a8),8,charged+n);
    }
    memset(&h->out->pending,0,sizeof(h->out->pending));
    return child.value;
}
static void grown(H *,const U [31],U);
static void request(H *h,const U x[31],U sp){
    U table=x[0];
    U count=rd(h,K(a816878),table,2);
    if(!count)boundary(h,K(a8168d0));
    U desc=rd(h,K(a816890),table+8,8);
    for(U i=0;i<count;i++){
        U type=rd(h,K(a81689c),desc+4*i,1);
        if(type==x[1])boundary(h,K(a8168d8));
        (void)rd(h,K(a8168ac),desc+4*i+2,2);
    }
    U capacity=rd(h,K(a816944),table+2,2);
    if(count>=capacity)boundary(h,K(a816950));
    U used=rd(h,K(a8169c0),table+4,2);
    U size=(x[4]+7)&~UINT64_C(7);
    U old=rd(h,K(a8169d0),table+6,2);
    if(used+size<=old)boundary(h,K(a8169f0));
    old=rd(h,K(a816b20),table+6,2);
    U preserved[31];
    memcpy(preserved,x,sizeof(preserved));
    preserved[0]=allocate(h,old+size);
    preserved[19]=old+size;
    preserved[20]=table;
    preserved[24]=x[3];
    preserved[26]=count;
    grown(h,preserved,sp-0x90);
}
static void append(H *h,U table,U source,U count){
    U used=rd(h,K(a8169ec),table+4,2);
    U desc=rd(h,K(a8169f0),table+8,8);
    U storage=rd(h,K(a8169f0),table+16,8);
    wr(h,K(a8169f8),desc+4*count,1,8);
    wr(h,K(a8169fc),desc+4*count+1,1,0x20);
    wr(h,K(a816a00),desc+4*count+2,2,40);
    U n=rd(h,K(a816a04),table,2);
    wr(h,K(a816a0c),table,2,n+1);
    wr(h,K(a816a18),table+4,2,used+40);
    if(!storage)boundary(h,K(a816ae8));
    copy(h,storage+used,source,40);
    h->out->stop=K(a709750);h->out->returned=1;
}
static void publish(H *h,const U x[31]){
    U table=x[20];
    wr(h,K(a816b88),table+16,8,x[21]);
    wr(h,K(a816b8c),table+6,2,x[19]);
    append(h,table,x[24],x[26]);
}
static void grown(H *h,const U x[31],U sp){
    if(!x[0])boundary(h,K(a816b94));
    U size=x[19],table=x[20],storage=x[0];
    account(h,K(a816b48),size);
    U old=rd(h,K(a816b4c),table+16,8);
    if(!old)boundary(h,K(a816b84));
    U capacity=rd(h,K(a816b54),table+6,2);
    copy(h,storage,old,size<capacity?size:capacity);
    old=rd(h,K(a816b68),table+16,8);
    if(!old)boundary(h,K(a816b84));
    capacity=rd(h,K(a816b70),table+6,2);
    account(h,K(a816b78),0-capacity);
    capacity=rd(h,K(a816b7c),table+6,2);
    U args[31]={old,capacity};
    args[30]=K(a816b84);
    apfs_release_result child;
    apfs_release_reference(h->bus,K(85ed510),args,sp,7,NULL,&child);
    h->out->reads+=child.reads;h->out->writes+=child.writes;h->out->actions+=child.actions;
    if(child.status||!child.returned){
        h->out->pending=child.pending;
        stop(h,child.status?child.status:4,child.stop,child.missing,child.width);
    }
    U preserved[31];
    memcpy(preserved,x,sizeof(preserved));
    preserved[21]=storage;
    publish(h,preserved);
}
int apfs_named_stream_reference(const mapper_bus *bus,U entry,const U x[31],U sp,
                               unsigned profile,apfs_xfield_result *out){
    if(!out)return 4;
    memset(out,0,sizeof(*out));H h={.bus=bus,.out=out};
    if(setjmp(h.escape))return (int)out->status;
    if(profile!=7)stop(&h,3,entry,profile,0);
    if(!x)boundary(&h,entry);
    if(entry==K(a816844)){
        if(x[1]!=8||x[2]!=0x20||x[4]!=40)boundary(&h,entry);
        request(&h,x,sp);
    }else if(entry==K(a816b38)){
        if(x[19]!=64||x[22]!=0x20||x[23]!=8||x[26]!=1)boundary(&h,entry);
        grown(&h,x,sp);
    }else boundary(&h,entry);
    return (int)out->status;
}
