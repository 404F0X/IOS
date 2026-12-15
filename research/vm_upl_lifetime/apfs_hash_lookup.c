/* Ordinary APFS registration: A79BE74..A79BED4 and empty A79B9E4 lookup. */
#include "apfs_hash_lookup.h"
#include "object_lock.h"
#include "object_unlock.h"
#include "mount_initialize.h"
#include "../vm_bootstrap/macho_query.h"
#include "../typed_heap/iomalloc_allocator.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000) + UINT64_C(0x##x))
typedef struct {
    const mapper_bus *bus;
    apfs_hash_lookup_result *out;
    jmp_buf escape;
} Host;

static _Noreturn void stop(Host *h,unsigned status,U pc,U address,U width) {
    h->out->status=status;h->out->stop=pc;
    h->out->missing=address;h->out->width=width;
    longjmp(h->escape,1);
}
static _Noreturn void boundary(Host *h,U pc) {stop(h,4,pc,pc,0);}
static U rd(Host *h,U pc,U address,unsigned width) {
    U value=0;
    if(!h->bus || !h->bus->read ||
       !h->bus->read(h->bus->opaque,pc,address,width,&value))
        stop(h,1,pc,address,width);
    h->out->reads++;
    return width==8?value:value&((UINT64_C(1)<<(width*8))-1);
}
static void lock_bucket(Host *h,U lock,U ret) {
    upl_object_lock_result child;
    upl_object_lock_reference(h->bus,K(802dc10),lock,ret,
        UPL_LOCK_SERIAL_SINGLE_PE,NULL,NULL,&child);
    h->out->reads+=child.reads;h->out->writes+=child.writes;
    h->out->actions+=child.actions;
    if(child.status || !child.returned) {
        h->out->pending=child.pending;
        stop(h,child.status?child.status:4,child.stop,child.missing,child.width);
    }
}
static void request_node(Host *h) {
    h->out->pending=(service_table_call){.pc=K(a79bed4),.target=K(85eccdc),
        .arguments={K(7f6d970)},.defined_argument_mask=1,.return_pc=K(a79bed8)};
    iomalloc_type_result typed;
    iomalloc_allocator_result allocated={0};
    iomalloc_allocator_context context={.bus=h->bus,.result=&allocated};
    iomalloc_type_reference(h->bus,K(85eccdc),K(7f6d970),0,K(a79bed8),
        iomalloc_zone_cache_invoke,&context,&typed);
    h->out->reads+=typed.reads+context.reads;
    h->out->writes+=context.writes;
    h->out->actions+=typed.actions+context.actions;
    if(allocated.pending.target)h->out->pending=allocated.pending;
    else if(typed.pending.target)h->out->pending=typed.pending;
    if(typed.status || !typed.returned)
        stop(h,typed.status?typed.status:4,typed.stop,typed.missing,typed.width);
    h->out->value=typed.value;
    h->out->stop=typed.stop;
    memset(&h->out->pending,0,sizeof(h->out->pending));
}
static void require_empty_bucket(Host *h,uint32_t sum) {
    U table=rd(h,K(a79ba0c),K(ae14d48),8);
    U mask=rd(h,K(a79ba18),K(ae14d44),4);
    U bucket=rd(h,K(a79ba20),table+((sum&mask)<<3),8);
    if(bucket)boundary(h,K(a79ba28));
}

static void lookup_bucket(Host *h,const U x[31],U hash) {
    U divisor=(U)(int64_t)(int32_t)rd(h,K(a79be80),K(ae14d08),4);
    U quotient=divisor?hash/divisor:0;
    U remainder=hash-quotient*divisor;
    U locks=rd(h,K(a79be90),K(ae14d00),8);
    U index=(U)(int64_t)(int32_t)(uint32_t)remainder;
    U lock=rd(h,K(a79be9c),locks+(index<<3),8);
    lock_bucket(h,lock,K(a79bea4));
    U volume_id=rd(h,K(a79bea4),x[19]+0x28,4);
    U object_id=rd(h,K(a79bea8),x[19]+8,8);
    (void)rd(h,K(a79beac),x[19],1);
    /* BEBC calls A79B9E4(volume,volume_id,id,type,name,0).
     * The empty-bucket branch does not consume volume or name memory. */
    require_empty_bucket(h,(uint32_t)(volume_id+object_id));
    /* BAD0 returns NULL, BEC0 branches through BECC to BED4. */
    request_node(h);
}
int apfs_hash_lookup_reference(const mapper_bus *bus,const U x[31],
    unsigned profile,apfs_hash_lookup_result *out) {
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    Host h={.bus=bus,.out=out};
    if(!setjmp(h.escape)) {
        if(!x)boundary(&h,K(a79be74));
        if(profile!=7)stop(&h,3,K(a79be74),profile,0);
        U mask=rd(&h,K(a79be74),x[24]+0xd44,4);
        lookup_bucket(&h,x,x[8]&mask);
    }
    return (int)out->status;
}

static void wr(Host *h,U pc,U address,unsigned width,U value) {
    if(width==4)value=(uint32_t)value;
    if(!h->bus || !h->bus->write ||
       !h->bus->write(h->bus->opaque,pc,address,width,value))
        stop(h,2,pc,address,width);
    h->out->writes++;
}

static U vector_lock(Host *h,U index,U pc) {
    U vector=rd(h,pc,K(ae14d00),8);
    return rd(h,pc+4,vector+8*index,8);
}

static void unlock_bucket(Host *h,U lock,unsigned exclusive) {
    upl_object_unlock_result child;
    upl_object_unlock_reference(h->bus,lock,exclusive?K(802e91c):K(802e8c8),1,NULL,NULL,&child);
    h->out->reads+=child.reads;
    h->out->writes+=child.writes;
    h->out->actions+=child.actions;
    if(child.status || !child.returned){
        h->out->pending=child.pending;
        stop(h,child.status ? child.status : 4,child.stop,child.missing,child.width);
    }
    if(child.value!=(exclusive?2u:1u))boundary(h,exclusive?K(802e934):K(802e8e0));
}

static void unlock_exclusive(Host *h,U lock) {
    unlock_bucket(h,lock,1);
}

static unsigned resource_fork(Host *h,U name,U sp) {
    if(!name)return 0;
    U args[31]={name,K(799ba38),0x17};
    args[29]=sp-0x10;
    args[30]=K(a79bb94);
    macho_query_result cmp;
    vm_macho_query_reference(h->bus,K(7fc6950),args,sp-0x30,args[30],7,NULL,NULL,&cmp);
    h->out->reads+=cmp.reads;
    h->out->writes+=cmp.writes;
    if(cmp.status || !cmp.returned)
        stop(h,cmp.status?cmp.status:4,cmp.stop,cmp.missing,cmp.width);
    return !(uint32_t)cmp.value;
}

static void shared_lookup(Host *h,uint32_t sum,U sp) {
    U hash=sum&rd(h,K(a79b7fc),K(ae14d44),4);
    U count=(U)(int64_t)(int32_t)rd(h,K(a79b808),K(ae14d08),4);
    U index=(U)(int64_t)(int32_t)(count?hash%count:hash);
    U vector=rd(h,K(a79b818),K(ae14d00),8);
    U lock=rd(h,K(a79b824),vector+8*index,8);
    vfs_mount_initialize_result child;
    vfs_shared_lock_reference(h->bus,lock,sp-0x80,sp-0x10,K(a79b82c),7,&child);
    h->out->reads+=child.reads;
    h->out->writes+=child.writes;
    h->out->actions+=child.actions;
    if(child.status || !child.returned){
        h->out->pending=child.pending;
        stop(h,child.status?child.status:4,child.stop,child.missing,child.width);
    }
    require_empty_bucket(h,sum);
    unlock_bucket(h,vector_lock(h,index,K(a79b8e4)),0);
}

int apfs_outer_lookup_reference(const mapper_bus *bus,const U x[31],U sp,
    unsigned profile,apfs_hash_lookup_result *out) {
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    Host h={.bus=bus,.out=out};
    if(setjmp(h.escape))return (int)out->status;
    if(!x)boundary(&h,K(a708d90));
    if(profile!=7)stop(&h,3,K(a708d90),profile,0);
    U volume_id=rd(&h,K(a708d90),x[25]+0x3a8,4);
    if(resource_fork(&h,x[23],sp))shared_lookup(&h,(uint32_t)(volume_id+x[26]),sp);
    out->value=rd(&h,K(a708da8),sp+0x38,8);
    out->stop=out->value?K(a708db0):K(a708df4);
    return 0;
}

static void change_owner(Host *h,U gate,unsigned acquire) {
    U flags=rd(h,acquire ? K(8031a18) : K(8031b34),gate+0x10,4);
    if((flags&0x60000)!=0x60000)boundary(h,acquire ? K(8031af4) : K(8031ca8));
    U owner=rd(h,acquire ? K(8031a28) : K(8031b44),gate,8);
    if((owner>>2)==UINT64_C(0x37ab6fbbf7ab6fbb))
        boundary(h,acquire ? K(8031afc) : K(8031cb0));
    U thread=0, mrs=acquire ? K(8031a48) : K(8031b60);
    if(!h->bus->action || !h->bus->action(h->bus->opaque,MAPPER_MRS,mrs,0xd538d094,&thread))
        stop(h,3,mrs,0xd538d094,0);
    h->out->actions++;
    U pc=acquire ? K(8031a4c) : K(8031b68);
    U old=rd(h,pc,gate,8);
    U expected=acquire ? 0 : thread;
    U desired=acquire ? thread : 0;
    wr(h,pc,gate,8,old==expected ? desired : old);
    if(old!=expected)boundary(h,acquire ? K(8031a58) : K(8031b74));
}

static void publish(Host *h,const U x[31]) {
    U gate=x[0],node=x[19],index=x[23];
    if(!gate)boundary(h,K(a79bf94));
    if(x[22]!=K(ae14000) || x[24]!=K(ae14000))boundary(h,K(a79bed8));
    U used=rd(h,K(a79beec),K(ae14de0),8);
    wr(h,K(a79beec),K(ae14de0),8,used+32);
    wr(h,K(a79bef0),node+0x30,8,gate);
    (void)vector_lock(h,index,K(a79bef4));
    wr(h,K(80316a0),gate+8,8,0);
    wr(h,K(80316a0),gate+16,8,0);
    wr(h,K(80316a4),gate,8,0);
    wr(h,K(80316b0),gate+16,4,0x60001);
    U flags=rd(h,K(a79bf00),node+0x2c,4);
    wr(h,K(a79bf08),node+0x2c,4,flags|2);
    (void)vector_lock(h,index,K(a79bf0c));
    change_owner(h,rd(h,K(a79bf14),node+0x30,8),1);
    flags=rd(h,K(a79bf1c),node+0x2c,4);
    if((flags&0x22)==0x20)boundary(h,K(a79c0bc));
    U kind=rd(h,K(a79bf34),node,1);
    flags=(flags&~UINT64_C(8))|((kind==3 && x[20]) ? 8 : 0);
    wr(h,K(a79bf50),node+0x2c,4,flags);
    U table=rd(h,K(a79bf58),K(ae14d48),8);
    U volume=rd(h,K(a79bf5c),node+0x28,4);
    U id=rd(h,K(a79bf60),node+8,4);
    U mask=rd(h,K(a79bf68),K(ae14d44),4);
    U slot=table+8*((id+volume)&mask);
    if(rd(h,K(a79bf74),slot,8))boundary(h,K(a79bf7c));
    wr(h,K(a79bfbc),node+0x10,8,0);
    wr(h,K(a79bfc4),slot,8,node);
    wr(h,K(a79bfc8),node+0x18,8,slot);
    unlock_exclusive(h,vector_lock(h,index,K(a79bfcc)));
    h->out->stop=K(a7098f4);
    h->out->returned=1;
}

static void finish(Host *h,U node) {
    U id=rd(h,K(a79c0f0),node+8,4);
    U volume=rd(h,K(a79c0f4),node+0x28,4);
    U mask=rd(h,K(a79c100),K(ae14d44),4);
    U hash=(id+volume)&mask;
    U count=(U)(int64_t)(int32_t)rd(h,K(a79c10c),K(ae14d08),4);
    U index=count ? hash%count : hash;
    U vector=rd(h,K(a79c11c),K(ae14d00),8);
    lock_bucket(h,rd(h,K(a79c128),vector+8*index,8),K(a79c130));
    U flags=rd(h,K(a79c138),node+0x2c,4);
    wr(h,K(a79c138),node+0x2c,4,flags&~UINT64_C(3));
    if(flags&2){
        (void)vector_lock(h,index,K(a79c140));
        change_owner(h,rd(h,K(a79c148),node+0x30,8),0);
    }
    unlock_exclusive(h,vector_lock(h,index,K(a79c150)));
    h->out->stop=K(a709984);
}

static void output_vnode(Host *h,const U x[31],U sp) {
    if((uint32_t)x[22])boundary(h,K(a709988));
    U lock=rd(h,K(a7099a4),sp+0x30,8);
    unlock_exclusive(h,lock);
    if(rd(h,K(a7099ac),x[25]+0x98,1)&0x18)boundary(h,K(a7099b8));
    U output=rd(h,K(a7099c4),sp+0x68,8);
    wr(h,K(a7099c8),output,8,x[26]);
    U temporary=rd(h,K(a7099cc),sp+0x40,8);
    wr(h,K(a7099d0),temporary,8,0);
    output=rd(h,K(a7094dc),sp+0x68,8);
    U vnode=rd(h,K(a7094e0),output,8);
    if(!vnode)boundary(h,K(a709574));
    U node=rd(h,K(81d10b4),vnode+0xe0,8);
    if(rd(h,K(a7094f0),sp+0xb8,8))boundary(h,K(a7094f8));
    if(!(rd(h,K(a709508),sp+0x64,4)&1)){
        U source=rd(h,K(a709510),x[25]+0x20,8);
        (void)rd(h,K(a709514),output,8);
        U mount=rd(h,K(81cd480),source+0xd8,8);
        if(rd(h,K(81cd490),mount+0x76,1)&4)boundary(h,K(81cd4a4));
    }
    h->out->value=node;
    h->out->stop=K(a709528);
}

static void release_source(Host *h,const U x[31],U sp) {
    U debug=rd(h,K(a70952c),K(7f64f90),8);
    if(rd(h,K(a709530),debug,4)&UINT32_C(0xfffffff7))boundary(h,K(a70953c));
    U lock=rd(h,K(a709578),sp+0x70,8);
    uint32_t count=(uint32_t)rd(h,K(a70957c),x[25]+0x144,4);
    wr(h,K(a709584),x[25]+0x144,4,count+1u);
    unlock_exclusive(h,lock);
    if((uint32_t)x[21])boundary(h,K(a709590));
    U vnode=rd(h,K(a7095ac),x[26],8);
    if(vnode && x[24] && (rd(h,K(a7095b8),x[24]+0x10,1)&2))
        h->out->stop=K(a7095c0);
    else
        h->out->stop=K(a70980c);
}

int apfs_source_inode_reference(const mapper_bus *bus,U entry,const U x[31],
    U sp,unsigned profile,apfs_hash_lookup_result *out) {
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    Host h={.bus=bus,.out=out};
    if(setjmp(h.escape))return (int)out->status;
    if(!x)boundary(&h,entry);
    if(profile!=7)stop(&h,3,entry,profile,0);
    if(entry==K(a709248)){
        U lock=x[25]+0xa0;
        wr(&h,K(a70924c),sp+0x70,8,lock);
        lock_bucket(&h,lock,K(a709254));
        out->stop=K(a709254);
    }else if(entry==K(a709528))release_source(&h,x,sp);
    else boundary(&h,entry);
    return 0;
}

int apfs_output_vnode_reference(const mapper_bus *bus,const U x[31],
    U sp,unsigned profile,apfs_hash_lookup_result *out) {
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    Host h={.bus=bus,.out=out};
    if(setjmp(h.escape))return (int)out->status;
    if(!x)boundary(&h,K(a709984));
    if(profile!=7)stop(&h,3,K(a709984),profile,0);
    output_vnode(&h,x,sp);
    return 0;
}

int apfs_hash_publish_reference(const mapper_bus *bus,U entry,const U x[31],
    unsigned profile,apfs_hash_lookup_result *out) {
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    Host h={.bus=bus,.out=out};
    if(setjmp(h.escape))return (int)out->status;
    if(!x)boundary(&h,entry);
    if(profile!=7)stop(&h,3,entry,profile,0);
    if(entry==K(a79be7c))lookup_bucket(&h,x,x[8]);
    else if(entry==K(a79bed8))publish(&h,x);
    else if(entry==K(a7098f4)){
        if((uint32_t)x[0])boundary(&h,K(a7098f8));
        finish(&h,x[28]);
    }else boundary(&h,entry);
    return 0;
}
