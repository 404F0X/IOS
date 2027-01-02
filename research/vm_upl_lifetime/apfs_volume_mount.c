/* APFS volume allocation and publication on an initialized empty mount. */
#include "apfs_volume_mount.h"
#include "page_release.h"
#include "../typed_heap/iomalloc_allocator.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {
    const mapper_bus *bus;
    apfs_release_result *out;
    jmp_buf escape;
} Host;

static _Noreturn void stop(Host *h,unsigned status,U pc,U missing,U width) {
    h->out->status=status;
    h->out->stop=pc;
    h->out->missing=missing;
    h->out->width=width;
    longjmp(h->escape,1);
}
static _Noreturn void boundary(Host *h,U pc) {
    stop(h,4,pc,pc,0);
}
static U rd(Host *h,U pc,U address,unsigned width) {
    U v=0;
    if(!h->bus || !h->bus->read ||
       !h->bus->read(h->bus->opaque,pc,address,width,&v))
        stop(h,1,pc,address,width);
    h->out->reads++;
    return width<8?v&((UINT64_C(1)<<(8*width))-1):v;
}
static void wr(Host *h,U pc,U address,unsigned width,U v) {
    if(width==4)v=(uint32_t)v;
    if(!h->bus || !h->bus->write ||
       !h->bus->write(h->bus->opaque,pc,address,width,v))
        stop(h,2,pc,address,width);
    h->out->writes++;
}
static U thread(Host *h,U pc,U word) {
    U v=0;
    if(!h->bus || !h->bus->action ||
       !h->bus->action(h->bus->opaque,MAPPER_MRS,pc,word,&v))
        stop(h,3,pc,word,0);
    h->out->actions++;
    return v;
}

static U allocate(Host *h,U view,U ret,U failure) {
    iomalloc_type_result typed;
    iomalloc_allocator_result allocated={0};
    iomalloc_allocator_context context={.bus=h->bus,.result=&allocated};
    iomalloc_type_reference(h->bus,K(85eccdc),view,0,ret,
        iomalloc_zone_cache_invoke,&context,&typed);
    h->out->reads+=typed.reads+context.reads;
    h->out->writes+=context.writes;
    h->out->actions+=typed.actions+context.actions;
    if(typed.status || !typed.returned){
        h->out->pending=allocated.pending.target?allocated.pending:typed.pending;
        stop(h,typed.status?typed.status:4,typed.stop,typed.missing,typed.width);
    }
    if(!typed.value)boundary(h,failure);
    return typed.value;
}
static void charge(Host *h,U pc,U size) {
    U before=rd(h,pc,K(ae14de0),8);
    wr(h,pc,K(ae14de0),8,before+size);
}

/* Both spin paths release through 802CA00 when the CAS sees spin bits. */
static void spin_release(Host *h,U lock,U th,U load,U cas,U ret) {
    U token=rd(h,load,th+0x4a0,4);
    U old=rd(h,cas,lock+8,4);
    wr(h,cas,lock+8,4,old==token?0:old);
    if(old==token)return;
    vm_page_release_result child;
    vm_page_release_unlock_reference(h->bus,lock,th,old,ret,1,NULL,NULL,&child);
    h->out->reads+=child.reads;
    h->out->writes+=child.writes;
    h->out->actions+=child.actions;
    if(child.status || !child.returned){
        h->out->pending=child.pending;
        stop(h,child.status?child.status:4,child.stop,child.missing,child.width);
    }
}
static void lock_local(Host *h,U mp) {
    U th=thread(h,K(81ad10c),0xd538d095);
    U token=rd(h,K(81ad110),th+0x4a0,4);
    U depth=rd(h,K(81ad114),th+0x1a8,4);
    wr(h,K(81ad11c),th+0x1a8,4,depth+1);
    U old=rd(h,K(81ad128),mp+0x20,8);
    wr(h,K(81ad128),mp+0x20,8,old?old:token|0x30000000);
    if(old)boundary(h,K(81ad188));
    U flags=rd(h,K(81ad134),mp+0x74,4);
    wr(h,K(81ad13c),mp+0x74,4,flags|0x100000);
    spin_release(h,mp+0x18,th,K(81ad140),K(81ad148),K(81ad1a8));
}

/* vnode_ref on the container device, before APFS selects the volume rdev. */
static void device_ref(Host *h,U device) {
    U th=thread(h,K(81a4c64),0xd538d094);
    U token=rd(h,K(81a4c68),th+0x4a0,4);
    U depth=rd(h,K(81a4c6c),th+0x1a8,4);
    wr(h,K(81a4c74),th+0x1a8,4,depth+1);
    U old=rd(h,K(81a4c80),device+8,8);
    wr(h,K(81a4c80),device+8,8,old?old:token|0x30000000);
    if(old)boundary(h,K(81a4e24));
    if((int32_t)rd(h,K(81a4c8c),device+0x64,4)<=0 &&
       (int32_t)rd(h,K(81a4c98),device+0x60,4)<=0)boundary(h,K(81a4e7c));
    if(rd(h,K(81a4ca8),device+0x58,2)&0x16)boundary(h,K(81a4cb8));
    U uses=rd(h,K(81a4ce8),device+0x60,4);
    wr(h,K(81a4ce8),device+0x60,4,uses+1);
    if(rd(h,K(81a4d14),device+0x54,4)&0x10)boundary(h,K(81a4d1c));
    if(rd(h,K(81a4d90),device+0x60,4)==1 &&
       rd(h,K(81a4d9c),device+0x70,2)==1)boundary(h,K(81a4da8));
    spin_release(h,device,th,K(81a4df4),K(81a4e00),K(81a4e44));
}

static U existing_container(Host *h,const U x[31],U sp) {
    U container=x[0];
    if(!container)boundary(h,K(a780ec8));
    U info=rd(h,K(a780e98),container+0xc0,8);
    U slot=rd(h,K(a780e98),container+0xc8,8);
    wr(h,K(a780e9c),sp+0x60,8,container);
    U size=rd(h,K(a780ea0),info+0x24,4);
    U device=rd(h,K(a780ea4),slot,8);
    wr(h,K(a780ea8),sp+0x350,8,device);
    if(device && rd(h,K(8422f8c),x[27]+0x18,4))boundary(h,K(a781324));
    if(!(x[21]&1))boundary(h,K(a780ed4));
    (void)rd(h,K(a780ec0),sp+0x58,4);
    if(rd(h,K(a781004),sp+0x300,8))boundary(h,K(a78100c));
    device_ref(h,rd(h,K(a781014),sp+0x350,8));
    return size;
}

static void acquire(Host *h,U th,U address,U load,U cas,U slow) {
    U token=rd(h,load,th+0x4a0,4);
    U old=rd(h,cas,address,8);
    wr(h,cas,address,8,old?old:token);
    if(old)boundary(h,slow);
}
static void release(Host *h,U th,U address,U load,U cas,U slow) {
    U token=rd(h,load,th+0x4a0,4);
    U old=rd(h,cas,address,4);
    wr(h,cas,address,4,old==token?0:old);
    if(old!=token)boundary(h,slow);
}

static void iterate_empty(Host *h,U mp) {
    U th=thread(h,K(819d8ec),0xd538d094);
    acquire(h,th,mp+0xa08,K(819d8f0),K(819d8f8),K(819de78));
    acquire(h,th,mp+0x20,K(819d90c),K(819d914),K(819de8c));
    U first=rd(h,K(819d924),mp+0x40,8);
    U flags=rd(h,K(819d928),mp+0x7c,4);
    wr(h,K(819d930),mp+0x7c,4,flags|0x10);
    if(first)boundary(h,K(819d938));
    wr(h,K(819de20),mp+0x7c,4,flags&~UINT64_C(0x10));
    release(h,th,mp+0x20,K(819de24),K(819de30),K(819dea0));
    release(h,th,mp+0xa08,K(819de3c),K(819de48),K(819deb0));
}

static void publish(Host *h,U mp,U volume) {
    lock_local(h,mp);
    iterate_empty(h,mp);
    U th=thread(h,K(81cff78),0xd538d093);
    acquire(h,th,mp+0x20,K(81cff7c),K(81cff84),K(81cffb8));
    wr(h,K(81cff90),mp+0x8f8,8,volume);
    release(h,th,mp+0x20,K(81cff94),K(81cff9c),K(81cffcc));
    th=thread(h,K(81cf3fc),0xd538d094);
    acquire(h,th,mp+0x20,K(81cf400),K(81cf408),K(81cf444));
    U flags=rd(h,K(81cf414),mp+0x70,4);
    wr(h,K(81cf41c),mp+0x70,4,flags|0x800000);
    release(h,th,mp+0x20,K(81cf420),K(81cf428),K(81cf458));
}

typedef struct { U lo,hi; } Quad;
static Quad load_q(Host *h,U pc,U addr) {
    Quad q;
    q.lo=rd(h,pc,addr,8);
    q.hi=rd(h,pc,addr+8,8);
    return q;
}
static void store_q(Host *h,U pc,U addr,Quad q) {
    wr(h,pc,addr,8,q.lo);
    wr(h,pc,addr+8,8,q.hi);
}

static void options(Host *h,U volume,U sp,U src) {
    Quad q1=load_q(h,K(a7810a4),src+0xc0);
    Quad q0=load_q(h,K(a7810a4),src+0xd0);
    store_q(h,K(a7810a8),volume+0x158,q1);
    store_q(h,K(a7810a8),volume+0x168,q0);
    U value=rd(h,K(a7810ac),sp+0x310,8);
    wr(h,K(a7810b0),volume+0x1a8,8,value);
    Quad q2=load_q(h,K(a7810b4),src+0x100);
    q1=load_q(h,K(a7810b8),src+0xe0);
    q0=load_q(h,K(a7810b8),src+0xf0);
    store_q(h,K(a7810bc),volume+0x188,q0);
    store_q(h,K(a7810bc),volume+0x198,q2);
    store_q(h,K(a7810c0),volume+0x178,q1);
    if(rd(h,K(a7810c4),sp+0x2a0,8))boundary(h,K(a7810cc));
    if(rd(h,K(a7810ec),sp+0x240,8))boundary(h,K(a7810f4));
    if(rd(h,K(a781118),sp+0x1e0,8))boundary(h,K(a781120));
    if(rd(h,K(a781148),sp+0x180,8))boundary(h,K(a781150));
}

static void run(Host *h,const U x[31],U sp) {
    U mp=x[20];
    U size=existing_container(h,x,sp);
    U volume=allocate(h,K(7f6d4b0),K(a781028),K(a7812cc));
    wr(h,K(a781030),sp+0x50,8,size);
    charge(h,K(a781040),0x22e8);
    wr(h,K(a781044),sp+0x358,8,volume);
    U backing=allocate(h,K(7f6d4f0),K(a781054),K(a781394));
    charge(h,K(a78105c),0x150);
    wr(h,K(a781060),volume+0x380,8,backing);
    U container=rd(h,K(a781064),sp+0x60,8);
    wr(h,K(a781068),volume+0xd0,8,container);
    if(!container)boundary(h,K(a781654));
    U field=rd(h,K(a781070),container+0xc8,8);
    wr(h,K(a781074),backing,8,field);
    field=rd(h,K(a781078),container+0x1c0,8);
    wr(h,K(a78107c),backing+8,8,field);
    wr(h,K(a781084),backing+0x128,4,2);
    wr(h,K(a781088),backing+0x100,8,0);
    store_q(h,K(85cb158),backing+0x20,load_q(h,K(85cb154),x[29]-0x78));
    backing=rd(h,K(a781098),volume+0x380,8);
    wr(h,K(a78109c),backing+0x148,8,0);
    options(h,volume,sp,x[24]);
    wr(h,K(a78117c),volume+0x1a0,8,volume);
    wr(h,K(a781180),volume+0x370,8,mp);
    U device=rd(h,K(a781184),sp+0x350,8);
    if(x[22])device=x[22];
    U spec=rd(h,K(81d10cc),device+0x78,8);
    U rdev=rd(h,K(81d10dc),spec+0x18,4);
    wr(h,K(a781194),volume+0x3a8,4,rdev);
    publish(h,mp,volume);
    rdev=rd(h,K(a7811b8),volume+0x3a8,4);
    U info=rd(h,K(a7811bc),sp+0x68,8);
    wr(h,K(a7811c0),info+0x3c,4,rdev);
    U table=rd(h,K(81cf38c),mp+0x30,8);
    U type=rd(h,K(81cf39c),table+0x18,4);
    wr(h,K(a7811cc),info+0x40,4,type);
    h->out->value=type;
    h->out->stop=K(a7811d0);
}

int apfs_volume_mount_reference(const mapper_bus *bus,const U x[31],U sp,
                                unsigned profile,apfs_release_result *out) {
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    Host h={.bus=bus,.out=out};
    if(setjmp(h.escape))return (int)out->status;
    if(!x)boundary(&h,K(a780e94));
    if(profile!=7)stop(&h,3,K(a780e94),profile,0);
    run(&h,x,sp);
    return (int)out->status;
}
