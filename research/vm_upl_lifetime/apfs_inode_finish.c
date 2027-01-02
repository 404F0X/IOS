/* Native APFS inode-read completion, ordinary filesystem profile. */
#include "apfs_inode_finish.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct { const mapper_bus *bus; apfs_hash_lookup_result *out;
    jmp_buf escape; } Host;

static _Noreturn void stop(Host *h,unsigned status,U pc,U address,U width) {
    h->out->status=status;h->out->stop=pc;
    h->out->missing=address;h->out->width=width;
    longjmp(h->escape,1);
}
static _Noreturn void boundary(Host *h,U pc) { stop(h,4,pc,pc,0); }
static U rd(Host *h,U pc,U address,unsigned width) {
    U value=0;
    if(!h->bus || !h->bus->read ||
       !h->bus->read(h->bus->opaque,pc,address,width,&value))
        stop(h,1,pc,address,width);
    h->out->reads++;
    return width==8?value:value&((UINT64_C(1)<<(8*width))-1);
}
static void wr(Host *h,U pc,U address,unsigned width,U value) {
    if(width<8)value&=(UINT64_C(1)<<(8*width))-1;
    if(!h->bus || !h->bus->write ||
       !h->bus->write(h->bus->opaque,pc,address,width,value))
        stop(h,2,pc,address,width);
    h->out->writes++;
}
static U add(Host *h,U pc,U address,unsigned width,U delta) {
    U old=rd(h,pc,address,width);wr(h,pc,address,width,old+delta);return old;
}
static _Noreturn void call(Host *h,U pc,U target,U ret,
    U a,U b,U c,U d,U e,U f,unsigned mask) {
    h->out->pending=(service_table_call){.pc=pc,.target=target,
        .return_pc=ret,.arguments={a,b,c,d,e,f},.defined_argument_mask=mask};
    boundary(h,target);
}
static void reference_group(Host *h,U pc,U group) {
    uint32_t old=(uint32_t)add(h,pc,group,4,1);
    if((uint32_t)(old+UINT32_C(0xf0000001))<=UINT32_C(0xf0000001))
        call(h,pc==K(802d390)?K(802d3b0):K(802bc4c),K(8738138),
            pc==K(802d390)?K(802d3b4):K(802bc50),group,0,0,0,0,0,1);
}
static void rwinit(Host *h,U lock,U group,U attr) {
    U bits=rd(h,K(802d350),attr?attr:K(79d1cc0),4);
    U tag=rd(h,K(802d368),K(700da10),8);
    wr(h,K(802d36c),lock,8,tag);
    wr(h,K(802d370),lock+8,2,0);
    wr(h,K(802d374),lock+0xa,2,0x42^((bits>>15)&2));
    wr(h,K(802d378),lock+0xc,4,0);
    add(h,K(802d384),group+0x14,4,1);
    if(rd(h,K(802d388),group+4,4)>>31)reference_group(h,K(802d390),group);
}
static void mtxinit(Host *h,U lock,U group) {
    U bits=rd(h,K(802bc08),group+4,4);
    wr(h,K(802bc10),lock,4,0x22000000);
    wr(h,K(802bc10),lock+4,4,bits);
    wr(h,K(802bc14),lock+8,8,0);
    add(h,K(802bc20),group+0x10,4,1);
    if(rd(h,K(802bc24),group+4,4)>>31)reference_group(h,K(802bc2c),group);
}
static U thread(Host *h,U pc) {
    U value=0;
    if(!h->bus || !h->bus->action ||
       !h->bus->action(h->bus->opaque,MAPPER_MRS,pc,0xd538d081,&value))
        stop(h,3,pc,0xd538d081,0);
    h->out->actions++;return value;
}
/* The selector-2 list is borrowed while the volume spinlock is held. */
static void records(Host *h,U volume,U id,U sp) {
    U slot=sp-0x38;
    wr(h,K(a7e8bd4),slot,8,0);
    if(rd(h,K(a7e7c30),volume+0x138,8))boundary(h,K(a7e7c38));
    U t=thread(h,K(802bd74));
    U token=rd(h,K(802bd78),t+0x4a0,4);
    U old=rd(h,K(802bd80),volume+0x338,8);
    wr(h,K(802bd80),volume+0x338,8,old?old:token);
    if(old)boundary(h,K(802bd90));
    U list=rd(h,K(a7e7c68),volume+0x328,8);
    wr(h,K(a7e7c6c),slot,8,list);
    if(id && rd(h,K(a7e8be8),slot,8))boundary(h,K(a7e8bf0));
    if(rd(h,K(a7e7d08),volume+0x138,8))boundary(h,K(a7e7d10));
    t=thread(h,K(802c9dc));
    token=rd(h,K(802c9e4),t+0x4a0,4);
    old=rd(h,K(802c9ec),volume+0x338,4);
    wr(h,K(802c9ec),volume+0x338,4,old==token?0:old);
    if(old!=token)boundary(h,K(802c9fc));
}
static void finish_return(Host *h,U node,U sp) {
    (void)rd(h,K(a79da98),sp+0xa0,8);
    U ret=rd(h,K(a79da98),sp+0xa8,8);
    for(unsigned i=0;i<3;i++){
        (void)rd(h,K(a79da9c)+4*i,sp+0x90-16*i,8);
        (void)rd(h,K(a79da9c)+4*i,sp+0x98-16*i,8);
    }
    h->out->value=node;h->out->stop=ret;h->out->returned=1;
}
static void after_xattr(Host *h,U node,U volume,U id,U sp) {
    records(h,volume,id,sp);
    wr(h,K(a79da8c),node+0x160,8,0);
    wr(h,K(a79da90),node+0x168,8,0);
    finish_return(h,node,sp);
}
static void xattr_return(Host *h,const U x[31],U sp) {
    U flags=rd(h,K(a79da2c),x[19]+0x68,8);
    wr(h,(uint32_t)x[0]?K(a79da38):K(a79da44),x[19]+0x68,8,
        flags|((uint32_t)x[0]?0x8000:0x4000));
    if(!(uint32_t)x[0]){
        U record=rd(h,K(a79da48),sp+0x30,8);
        call(h,K(a79da4c),K(a79dab8),K(a79da50),record,0,0,0,0,0,1);
    }
    flags=rd(h,K(a79da50),x[19]+0x98,8);
    wr(h,K(a79da58),x[19]+0x98,8,flags|0x40000);
    after_xattr(h,x[19],x[20],x[21],sp);
}
static void run(Host *h,const U x[31],U sp) {
    U node=rd(h,K(a79d804),sp+0x40,8);
    if(!node){
        uint32_t error=rd(h,K(a79d870),sp+0x50,4);
        if(error&UINT32_C(0xfffffffd))boundary(h,K(a79d87c));
        if(!error){error=2;wr(h,K(a79d95c),sp+0x50,4,error);}
        if(x[22]){
            error=rd(h,K(a79d964),sp+0x50,4);
            wr(h,K(a79d970),x[22],4,(uint32_t)x[0]?(uint32_t)x[0]:error);
        }
        finish_return(h,0,sp);return;
    }
    if(!rd(h,K(a79d80c),sp+0x54,4)){
        U flags=rd(h,K(a79d814),node+0x98,8);
        wr(h,K(a79d81c),node+0x98,8,flags|UINT64_C(0x200000000));
    }
    wr(h,K(a79d824),node+0x28,4,rd(h,K(a79d820),x[20]+0x3a8,4));
    for(unsigned i=0;i<2;i++){
        U pc=i?K(a79d834):K(a79d82c),dest=node+(i?0xb8:0xc8);
        U lo=rd(h,pc,x[24],8),hi=rd(h,pc,x[24]+8,8);
        wr(h,pc+4,dest,8,lo);wr(h,pc+4,dest+8,8,hi);
    }
    U mode=rd(h,K(a79d83c),node+0x88,2)&0xf000;
    if(mode!=0x8000)boundary(h,mode==0xa000?K(a79d8e0):K(a79d854));
    wr(h,K(a79d8bc),node+0x140,4,UINT32_MAX);
    U lo=rd(h,K(a79d8c4),K(7956150),8),hi=rd(h,K(a79d8c4),K(7956158),8);
    wr(h,K(a79d8c8),node+0xe8,8,lo);wr(h,K(a79d8c8),node+0xf0,8,hi);
    for(unsigned i=0;i<4;i++)wr(h,K(a79d8d4),node+0x108+8*i,8,0);
    wr(h,K(a79d8d8),node+0x128,8,node+0x120);
    U group=rd(h,K(a79d9ac),K(ae14cf0),8);
    U attr=rd(h,K(a79d9b4),K(ae14ce0),8);
    rwinit(h,node+0xa0,group,attr);
    group=rd(h,K(a79d9c0),K(ae14cf0),8);attr=rd(h,K(a79d9c4),K(ae14ce0),8);
    rwinit(h,node+0x170,group,attr);
    group=rd(h,K(a79d9d0),K(ae14cf0),8);attr=rd(h,K(a79d9d4),K(ae14ce0),8);
    rwinit(h,node+0x180,group,attr);
    group=rd(h,K(a79d9e4),K(ae14ce8),8);(void)rd(h,K(a79d9e8),K(ae14ce0),8);
    mtxinit(h,node+0x198,group);
    U flags=rd(h,K(a79d9f0),node+0x98,8);
    wr(h,K(a79d9f8),node+0x98,8,flags|UINT64_C(0x100000000000));
    if(!(rd(h,K(a79d9fc),node+0x69,1)&0xc0)){
        wr(h,K(a79da08),sp+0x30,8,0);
        U id=rd(h,K(a79da0c),node+8,8);
        U transaction=rd(h,K(a79da10),x[20]+0xf8,8);
        call(h,K(a79da28),K(a79e658),K(a79da2c),x[20],id,transaction,
            node+0xb8,K(799ba38),sp+0x30,63);
    }
    after_xattr(h,node,x[20],x[21],sp);
}
int apfs_inode_finish_reference(const mapper_bus *bus,U entry,const U x[31],
    U sp,unsigned profile,apfs_hash_lookup_result *out) {
    if(!out)return 4;
    memset(out,0,sizeof(*out));Host h={.bus=bus,.out=out};
    if(setjmp(h.escape))return (int)out->status;
    if(!x)boundary(&h,entry);
    if(profile!=7)stop(&h,3,entry,profile,0);
    if(entry==K(802d334)) {
        rwinit(&h,x[0],x[1],x[2]);
        out->stop=x[30];
        out->returned=1;
    }
    else if(entry==K(a79d804))run(&h,x,sp);
    else if(entry==K(a79da2c))xattr_return(&h,x,sp);
    else boundary(&h,entry);
    return 0;
}
