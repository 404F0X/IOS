/* APFS fsnode lookup and registration on the ordinary named-stream path. */
#include "apfs_hash_lookup.h"
#include "vnode_getwithvid.h"
#include "object_lock.h"
#include "object_unlock.h"
#include "page_release.h"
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
/* Both callers pass W5=0. X4 distinguishes a named fork from an unnamed
 * lookup. The name was classified before the shared lock was taken. */
static U find_node(Host *h,U volume,uint32_t volume_id,U id,unsigned kind,U name) {
    uint32_t sum=volume_id+(uint32_t)id;
    U table=rd(h,K(a79ba0c),K(ae14d48),8);
    U mask=rd(h,K(a79ba18),K(ae14d44),4);
    U node=rd(h,K(a79ba20),table+((sum&mask)<<3),8);
    for(;node;node=rd(h,K(a79bac0),node+0x10,8)){
        U candidate_volume=rd(h,K(a79ba44),node+0x28,4);
        if(!candidate_volume)boundary(h,K(a79baf0));
        if(rd(h,K(a79ba4c),node+8,8)!=id)continue;
        if(rd(h,K(a79ba58),node,1)!=kind || candidate_volume!=volume_id)continue;
        U flags=rd(h,K(a79ba68),node+0x2c,4);
        if(flags&0x20){
            if(!(flags&2))boundary(h,K(a79bb3c));
            return node;
        }
        if(kind!=3)return node;
        if(id<=0x190){
            U vnode=rd(h,K(a79ba80),node+0x20,8);
            U mount=vnode?rd(h,K(81d0fb4),vnode+0xd8,8):0;
            if(mount && mount!=rd(h,K(a79ba90),volume+0x370,8))continue;
        }
        flags=rd(h,K(a79ba9c),node+0x2c,4);
        if(!!(flags&8)==!!name)return node;
    }
    return 0;
}

static U unlock_exclusive(Host *h,U lock);
static U vector_lock(Host *h,U index,U pc);

static U lookup_bucket(Host *h,U node,U name,U volume,U hash,U ret) {
    U divisor=(U)(int64_t)(int32_t)rd(h,K(a79be80),K(ae14d08),4);
    U quotient=divisor?hash/divisor:0;
    U remainder=hash-quotient*divisor;
    U locks=rd(h,K(a79be90),K(ae14d00),8);
    U index=(U)(int64_t)(int32_t)(uint32_t)remainder;
    U lock=rd(h,K(a79be9c),locks+(index<<3),8);
    lock_bucket(h,lock,K(a79bea4));
    U volume_id=rd(h,K(a79bea4),node+0x28,4);
    U object_id=rd(h,K(a79bea8),node+8,8);
    U kind=rd(h,K(a79beac),node,1);
    if(find_node(h,volume,volume_id,object_id,kind,name)){
        unlock_exclusive(h,vector_lock(h,index,K(a79bfcc)));
        h->out->value=0x11;
        h->out->returned=1;
        h->out->stop=ret;
        return index;
    }
    /* BAD0 returns NULL, BEC0 branches through BECC to BED4. */
    request_node(h);
    return index;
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
        lookup_bucket(&h,x[19],x[20],x[21],x[8]&mask,x[30]);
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

static U unlock_bucket(Host *h,U lock,unsigned exclusive) {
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
    return child.value;
}

static U unlock_exclusive(Host *h,U lock) {
    return unlock_bucket(h,lock,1);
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

static void drop_hold(Host *h,U vnode) {
    uint32_t count=rd(h,K(819e1d8),vnode+0xb4,4);
    wr(h,K(819e1d8),vnode+0xb4,4,count-1);
    if((int32_t)count<=0)boundary(h,K(819e490));
    if(rd(h,K(819e1e8),K(abed448),4) && count==1 &&
       (rd(h,K(819e1f8),vnode+0x57,1)&1) &&
       (rd(h,K(819e200),vnode+0x58,2)&0x10))boundary(h,K(819e214));
}

static U acquire_vnode(Host *h,U node,U index,U volume,U id) {
    U flags=rd(h,K(a79b850),node+0x2c,4);
    if(flags&2)boundary(h,K(a79b858));
    if(flags&0x20)boundary(h,K(a79b9c8));
    U vnode=rd(h,K(a79b8f8),node+0x20,8);
    U vid=rd(h,K(81d0fa8),vnode+0x74,4);
    U count=rd(h,K(81a19f0),vnode+0xb4,4);
    wr(h,K(81a19f0),vnode+0xb4,4,count+1);
    if(count==INT32_MAX)boundary(h,K(81a1a0c));
    unlock_bucket(h,vector_lock(h,index,K(a79b914)),0);
    apfs_hash_lookup_result acquired;
    vnode_getwithvid_reference(h->bus,vnode,vid,K(a79b92c),7,&acquired);
    h->out->reads+=acquired.reads;
    h->out->writes+=acquired.writes;
    h->out->actions+=acquired.actions;
    if(acquired.status || !acquired.returned){
        h->out->pending=acquired.pending;
        stop(h,acquired.status?acquired.status:4,acquired.stop,acquired.missing,acquired.width);
    }
    drop_hold(h,vnode);
    if((uint32_t)acquired.value)return 0;
    U mount=rd(h,K(81d0fb4),vnode+0xd8,8);
    if(mount!=rd(h,K(a79b944),volume+0x370,8))boundary(h,K(a79b950));
    U data=rd(h,K(81d10b4),vnode+0xe0,8);
    if(rd(h,K(a79b98c),data+8,8)!=id)boundary(h,K(a79b998));
    return vnode;
}

static void shared_lock(Host *h,U lock,U sp,U fp,U ret) {
    vfs_mount_initialize_result child;
    vfs_shared_lock_reference(h->bus,lock,sp,fp,ret,7,&child);
    h->out->reads+=child.reads;
    h->out->writes+=child.writes;
    h->out->actions+=child.actions;
    if(child.status || !child.returned){
        h->out->pending=child.pending;
        stop(h,child.status?child.status:4,child.stop,child.missing,child.width);
    }
}

static U shared_lookup(Host *h,U volume,uint32_t volume_id,U id,U name,U sp) {
    uint32_t sum=volume_id+(uint32_t)id;
    U hash=sum&rd(h,K(a79b7fc),K(ae14d44),4);
    U count=(U)(int64_t)(int32_t)rd(h,K(a79b808),K(ae14d08),4);
    U index=(U)(int64_t)(int32_t)(count?hash%count:hash);
    U vector=rd(h,K(a79b818),K(ae14d00),8);
    U lock=rd(h,K(a79b824),vector+8*index,8);
    shared_lock(h,lock,sp-0x80,sp-0x10,K(a79b82c));
    U node=find_node(h,volume,volume_id,id,3,name);
    if(node)return acquire_vnode(h,node,index,volume,id);
    unlock_bucket(h,vector_lock(h,index,K(a79b8e4)),0);
    return 0;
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
    if(resource_fork(&h,x[23],sp)){
        U vnode=shared_lookup(&h,x[25],volume_id,x[26],x[23],sp);
        if(vnode){
            out->value=vnode;
            out->stop=K(a708f4c);
            return 0;
        }
    }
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

static void publish(Host *h,U gate,U node,U name,U index,U ret) {
    if(!gate)boundary(h,K(a79bf94));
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
    flags=(flags&~UINT64_C(8))|((kind==3 && name) ? 8 : 0);
    wr(h,K(a79bf50),node+0x2c,4,flags);
    U table=rd(h,K(a79bf58),K(ae14d48),8);
    U volume=rd(h,K(a79bf5c),node+0x28,4);
    U id=rd(h,K(a79bf60),node+8,4);
    U mask=rd(h,K(a79bf68),K(ae14d44),4);
    U slot=table+8*((id+volume)&mask);
    U first=rd(h,K(a79bf74),slot,8);
    if(first){
        if(rd(h,K(a79bf7c),first+0x18,8)!=slot)boundary(h,K(a79bff4));
        wr(h,K(a79bf88),node+0x10,8,first);
        wr(h,K(a79bf8c),first+0x18,8,node+0x10);
    }else{
        wr(h,K(a79bfbc),node+0x10,8,0);
    }
    wr(h,K(a79bfc4),slot,8,node);
    wr(h,K(a79bfc8),node+0x18,8,slot);
    unlock_exclusive(h,vector_lock(h,index,K(a79bfcc)));
    h->out->value=0;
    h->out->stop=ret;
    h->out->returned=1;
}

static void restore_pairs(Host *h,U *x,U top,U pc,unsigned n) {
    for(unsigned i=0;i<n;i++,pc+=4,top-=16){
        x[i?18+2*i:29]=rd(h,pc,top,8);
        x[i?17+2*i:30]=rd(h,pc,top+8,8);
    }
}

static void finish(Host *h,U node,U *x,U sp) {
    if(x){
        for(unsigned i=0;i<3;i++){
            U pc=K(a79c0dc)+4*i,base=sp-0x30+16*i;
            wr(h,pc,base,8,x[i==2?29:22-2*i]);
            wr(h,pc,base+8,8,x[i==2?30:21-2*i]);
        }
    }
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
    U lock=vector_lock(h,index,K(a79c150));
    if(x)restore_pairs(h,x,sp-0x10,K(a79c158),3);
    h->out->value=unlock_exclusive(h,lock);
    h->out->stop=K(a709984);
}

static void output_vnode(Host *h,const U x[31],U sp,U *live) {
    if((uint32_t)x[22])boundary(h,K(a709988));
    U lock=rd(h,K(a7099a4),sp+0x30,8);
    unlock_exclusive(h,lock);
    if(rd(h,K(a7099ac),x[25]+0x98,1)&0x18)boundary(h,K(a7099b8));
    U output=rd(h,K(a7099c4),sp+0x68,8);
    wr(h,K(a7099c8),output,8,x[26]);
    U temporary=rd(h,K(a7099cc),sp+0x40,8);
    wr(h,K(a7099d0),temporary,8,0);
    output=rd(h,K(a7094dc),sp+0x68,8);
    if(live){
        live[23]=0;
        live[24]=live[27];
        live[26]=output;
    }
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
    output_vnode(&h,x,sp,NULL);
    return 0;
}

static void register_node(Host *h,U volume,U node,U name,U ret) {
    if(rd(h,K(a79be54),node+0x18,8))boundary(h,K(a79c030));
    U volume_id=rd(h,K(a79be5c),node+0x28,4);
    if(!volume_id)boundary(h,K(a79c07c));
    uint32_t sum=volume_id+rd(h,K(a79be68),node+8,4);
    U mask=rd(h,K(a79be74),K(ae14d44),4);
    U index=lookup_bucket(h,node,name,volume,sum&mask,ret);
    if(!h->out->returned)publish(h,h->out->value,node,name,index,ret);
}

int apfs_hash_publish_reference(const mapper_bus *bus,U entry,const U x[31],
    unsigned profile,apfs_hash_lookup_result *out) {
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    Host h={.bus=bus,.out=out};
    if(setjmp(h.escape))return (int)out->status;
    if(!x)boundary(&h,entry);
    if(profile!=7)stop(&h,3,entry,profile,0);
    if(entry==K(a79be30)){
        register_node(&h,x[0],x[1],x[2],x[30]);
    }else if(entry==K(a79be7c)){
        lookup_bucket(&h,x[19],x[20],x[21],x[8],x[30]);
    }else if(entry==K(a79bed8)){
        if(x[22]!=K(ae14000) || x[24]!=K(ae14000))boundary(&h,entry);
        publish(&h,x[0],x[19],x[20],x[23],K(a7098f4));
    }else if(entry==K(a79c0d8)){
        finish(&h,x[0],NULL,0);
        out->stop=x[30];
        out->returned=1;
    }else if(entry==K(a7098f4)){
        if((uint32_t)x[0])boundary(&h,K(a7098f8));
        finish(&h,x[28],NULL,0);
    }else boundary(&h,entry);
    return 0;
}

int apfs_register_vnode_reference(const mapper_bus *bus,U x[31],U *sp,
                                  apfs_hash_lookup_result *out) {
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    Host h={.bus=bus,.out=out};
    if(setjmp(h.escape))return (int)out->status;
    if(!x || !sp || x[24]!=K(ae14000))boundary(&h,K(a79be7c));
    U index=lookup_bucket(&h,x[19],x[20],x[21],x[8],x[30]);
    if(!out->returned)publish(&h,out->value,x[19],x[20],index,x[30]);
    x[0]=out->value;
    out->returned=0;
    restore_pairs(&h,x,*sp+0x60,K(a79bfdc),4);
    *sp+=0x70;
    if(x[30]!=K(a7098f4))boundary(&h,x[30]);
    if((uint32_t)x[0])boundary(&h,K(a7098f8));
    x[30]=K(a709984);
    finish(&h,x[28],x,*sp);
    if(x[30]!=K(a709984))boundary(&h,x[30]);
    output_vnode(&h,x,*sp,x);
    x[19]=out->value;
    release_source(&h,x,*sp);
    return 0;
}

/* The lookup frame survives the inode read and the vnode_initialize call.
 * Its saved registers, temporary hash entry and caller slot are all visible. */
static void pair_store(Host *h,U pc,U addr,U first,U second) {
    wr(h,pc,addr,8,first);
    wr(h,pc,addr+8,8,second);
}

static void clear_quad_pair(Host *h,U pc,U addr) {
    pair_store(h,pc,addr,0,0);
    pair_store(h,pc,addr+16,0,0);
}

static void source_return(Host *h,U sp,U code) {
    (void)rd(h,K(a742e30),sp+0x1d0,8);
    U caller=rd(h,K(a742e30),sp+0x1d8,8);
    for(unsigned i=0;i<5;i++){
        U addr=sp+0x1c0-16*i;
        (void)rd(h,K(a742e34)+4*i,addr,8);
        (void)rd(h,K(a742e34)+4*i,addr+8,8);
    }
    h->out->value=code;
    h->out->returned=1;
    h->out->stop=caller;
}

static void source_lookup(Host *h,const U x[31],U sp) {
    for(unsigned i=0;i<5;i++){
        pair_store(h,K(a7425d4)+4*i,sp+0x180+16*i,x[28-2*i],x[27-2*i]);
    }
    pair_store(h,K(a7425e8),sp+0x1d0,x[29],x[30]);
    U flags=rd(h,K(a742610),sp+0x1e8,1);
    wr(h,K(a742614),sp+0x4c,4,flags);
    U empty=rd(h,K(a742618),sp+0x1e0,8);
    wr(h,K(a74261c),sp+0x140,8,0);
    clear_quad_pair(h,K(a742624),sp+0x120);
    clear_quad_pair(h,K(a74262c),sp+0x100);
    pair_store(h,K(a742630),sp+0xf0,0,0);
    wr(h,K(a742634),sp+0xec,4,0);
    clear_quad_pair(h,K(a742638),sp+0xc0);
    clear_quad_pair(h,K(a74263c),sp+0xa0);
    pair_store(h,K(a742644),sp+0x68,0x103,x[5]);
    pair_store(h,K(a742648),sp+0x80,0,0);
    wr(h,K(a74264c),sp+0x78,8,0);
    U device=rd(h,K(a742650),x[0]+0x3a8,4);
    wr(h,K(a742658),sp+0x90,4,device);
    wr(h,K(a742658),sp+0x94,4,0x20);
    wr(h,K(a74265c),sp+0x98,8,0);
    U vnode=shared_lookup(h,x[0],device,x[5],0,sp);
    wr(h,K(a742678),x[7],8,vnode);
    if(vnode){
        U node=rd(h,K(81d10b4),vnode+0xe0,8);
        U mode=rd(h,K(a7426b0),node+0x88,2);
        if((mode&0xf000)==0x8000 && x[6])boundary(h,K(a7426c4));
        if(empty)boundary(h,K(a7426f8));
        source_return(h,sp,0);
        return;
    }
    if(rd(h,K(a79c460),x[0]+0x125,1)&0x20)boundary(h,K(a79c468));
    register_node(h,x[0],sp+0x68,0,K(a742698));
    h->out->returned=0;
    if(h->out->value)boundary(h,K(a74269c));
    pair_store(h,K(a742708),sp+0x50,0,0);
    wr(h,K(a74270c),sp+0x40,8,x[1]);
    if(x[2])boundary(h,K(a742714));
    h->out->pending=(service_table_call){.pc=K(a742770),.target=K(a79d774),
        .return_pc=K(a742774),.arguments={x[0],x[5],0,sp+0xec},.defined_argument_mask=15};
    boundary(h,K(a79d774));
}

static U current_thread(Host *h,U pc,U instruction) {
    U thread=0;
    if(!h->bus->action || !h->bus->action(h->bus->opaque,MAPPER_MRS,pc,instruction,&thread))
        stop(h,3,pc,instruction,0);
    h->out->actions++;
    return thread;
}
static U source_thread(Host *h,U pc) {
    return current_thread(h,pc,0xd538d081);
}

/* A7E8BB0, selector 2. The ordinary volume has no secondary record list. */
static void source_records(Host *h,U volume,U id,U sp) {
    U local=sp-0x38;
    wr(h,K(a7e8bd4),local,8,0);
    if(rd(h,K(a7e7c30),volume+0x138,8))boundary(h,K(a7e7c38));
    U thread=source_thread(h,K(802bd74));
    U token=rd(h,K(802bd78),thread+0x4a0,4);
    U old=rd(h,K(802bd80),volume+0x338,8);
    wr(h,K(802bd80),volume+0x338,8,old?old:token);
    if(old)boundary(h,K(802bd90));
    U records=rd(h,K(a7e7c68),volume+0x328,8);
    wr(h,K(a7e7c6c),local,8,records);
    if(id && rd(h,K(a7e8be8),local,8))boundary(h,K(a7e8bf0));
    if(rd(h,K(a7e7d08),volume+0x138,8))boundary(h,K(a7e7d10));
    thread=source_thread(h,K(802c9dc));
    token=rd(h,K(802c9e4),thread+0x4a0,4);
    old=rd(h,K(802c9ec),volume+0x338,4);
    wr(h,K(802c9ec),volume+0x338,4,old==token?0:old);
    if(old!=token)boundary(h,K(802c9fc));
}

static void vnode_put_begin(Host *h,U vnode) {
    U thread=source_thread(h,K(81a1b40));
    U owner=rd(h,K(81a1b44),thread+0x4a0,4);
    U depth=rd(h,K(81a1b48),thread+0x1a8,4);
    wr(h,K(81a1b50),thread+0x1a8,4,depth+1);
    U lock=rd(h,K(81a1b5c),vnode+8,8);
    wr(h,K(81a1b5c),vnode+8,8,lock?lock:owner|0x30000000);
    if(lock)boundary(h,K(81a1bac));
    U holds=rd(h,K(81a1b70),vnode+0xb4,4);
    wr(h,K(81a1b70),vnode+0xb4,4,holds+1);
    if(holds==INT32_MAX)boundary(h,K(81a1bbc));
    h->out->pending=(service_table_call){.pc=K(81a1b88),.target=K(819e554),
        .return_pc=K(81a1b8c),.arguments={vnode,0},.defined_argument_mask=3};
    boundary(h,K(819e554));
}

/* The caller still owns the empty vnode on an inode miss. The temporary
 * hash node remains registered until the subsequent A79C178 call. */
static void source_miss(Host *h,const U x[31]) {
    if(rd(h,K(a79c4bc),x[20]+0x125,1)&0x20)boundary(h,K(a79c4c4));
    U code=rd(h,K(a7427c0),x[29]-0xe4,4);
    wr(h,K(a742978),x[29]-0xe4,4,code?code:2);
    if(!x[22])boundary(h,K(a742cbc));
    vnode_put_begin(h,x[22]);
}

static void source_after_read(Host *h,const U x[31],U sp) {
    U node=x[0],volume=x[20];
    if(!node){
        source_miss(h,x);
        return;
    }
    if(rd(h,K(a74277c),volume+0x124,1)&8)boundary(h,K(a7427d4));
    if((rd(h,K(a742784),node+0x88,2)&0xf000)==0x4000)boundary(h,K(a742794));
    if(rd(h,K(a79c4bc),volume+0x125,1)&0x20)boundary(h,K(a79c4c4));
    U mode=rd(h,K(a7427ec),node+0x88,2);
    if((mode&0xf000)==0x8000){
        if(!rd(h,K(a7427fc),node+0x70,4)){
            h->out->pending=(service_table_call){.pc=K(a742968),.target=K(a79dab8),
                .return_pc=K(a74296c),.arguments={node},.defined_argument_mask=1};
            boundary(h,K(a79dab8));
        }
        if(rd(h,K(a742804),volume+0x2178,8))boundary(h,K(a74280c));
    }
    wr(h,K(a742868),sp+0x38,8,x[23]);
    U id=rd(h,K(a74286c),node+8,8);
    source_records(h,volume,id,sp);
    if(!rd(h,K(a742918),volume+0x138,8) && !rd(h,K(a742920),volume+0x354,4)){
        wr(h,K(a742928),x[29]-0x80,8,0);
        if(rd(h,K(a816bd8),node+0x148,2))boundary(h,K(a816be0));
    }
    if(x[28])boundary(h,K(a76cce0));
    if((rd(h,K(a76cd20),node+0x88,2)&0xf000)==0x4000)boundary(h,K(a76cd30));
    h->out->value=node;
    h->out->stop=K(a7429bc);
}

static void source_replace(Host *h,const U x[31],U sp) {
    U node=x[21];
    uint32_t device=rd(h,K(a742d58),sp+0x90,4);
    U actual=rd(h,K(a742d5c),node+0x28,4);
    if(!device || !actual)boundary(h,K(a742ebc));
    uint32_t sum=device+(uint32_t)rd(h,K(a742d68),sp+0x70,4);
    U hash=sum&rd(h,K(a742d74),K(ae14d44),4);
    U count=(U)(int64_t)(int32_t)rd(h,K(a742d80),K(ae14d08),4);
    U index=(U)(int64_t)(int32_t)(count?hash%count:hash);
    U vector=rd(h,K(a742d90),K(ae14d00),8);
    lock_bucket(h,rd(h,K(a742d98),vector+8*index,8),K(a742da0));
    U next=rd(h,K(a742da0),sp+0x78,8);
    if(next){
        wr(h,K(a742dac),node+0x10,8,next);
        wr(h,K(a742db0),next+0x18,8,node+0x10);
    }
    U prev=rd(h,K(a742db8),sp+0x80,8);
    wr(h,K(a742dbc),node+0x18,8,prev);
    wr(h,K(a742dc0),prev,8,node);
    pair_store(h,K(a742dc4),sp+0x78,0,0);
    if(rd(h,K(a742dc8),sp+0x94,1)&2){
        (void)vector_lock(h,index,K(a742dd0));
        change_owner(h,rd(h,K(a742dd8),sp+0x98,8),0);
    }
    wr(h,K(a742de4),node+0x30,8,rd(h,K(a742de0),sp+0x98,8));
    wr(h,K(a742de8),sp+0x98,8,0);
    unlock_exclusive(h,vector_lock(h,index,K(a742dec)));
    unlock_exclusive(h,x[26]);
    if(x[19]==sp+0xa0 && rd(h,K(a742e0c),sp+0xb8,8))boundary(h,K(a742e14));
    source_return(h,sp,rd(h,K(a742e2c),x[29]-0xe4,4));
}

/* lck_rw_gate_destroy's ordinary, unowned gate. Its private stack is ABI
 * storage; the gate interlock and the thread preemption depth are visible. */
static void destroy_source_gate(Host *h,U gate) {
    U flags=rd(h,K(80316fc),gate+0x10,4);
    if((flags&0x60000)!=0x60000)boundary(h,K(803173c));
    U owner=rd(h,K(803170c),gate,8);
    if((owner>>2)==UINT64_C(0x37ab6fbbf7ab6fbb))boundary(h,K(8031744));
    if(flags&0x10000)boundary(h,K(8031748));
    U thread=0;
    if(!h->bus->action || !h->bus->action(h->bus->opaque,MAPPER_MRS,
        K(8031764),UINT64_C(0xd538d094),&thread))
        stop(h,3,K(8031764),UINT64_C(0xd538d094),0);
    h->out->actions++;
    uint32_t depth=rd(h,K(8031768),thread+0x1a8,4);
    wr(h,K(8031770),thread+0x1a8,4,depth+1u);
    U interlock=rd(h,K(8031774),gate,4);
    if(interlock&1)boundary(h,K(80317f8));
    interlock=rd(h,K(8031780),gate,4);
    wr(h,K(8031780),gate,4,interlock|1);
    if(interlock&1)boundary(h,K(80317fc));
    owner=rd(h,K(8031788),gate,8);
    if(owner&~UINT64_C(3))boundary(h,K(8031824));
    if(owner&2)boundary(h,K(803182c));
    flags=rd(h,K(8031798),gate+0x10,4);
    wr(h,K(80317a4),gate+0x10,2,(flags-1)&0xffff);
    wr(h,K(80317b8),gate,8,UINT64_C(0xdeadbeefdeadbeed));
    interlock=rd(h,K(80317c0),gate,4);
    wr(h,K(80317c0),gate,4,interlock&~UINT64_C(1));
    depth=rd(h,K(80317c4),thread+0x1a8,4);
    if(!depth)boundary(h,K(8031818));
    wr(h,K(80317d0),thread+0x1a8,4,depth-1u);
    if(depth==1){
        U processor=rd(h,K(80317d8),thread+0x1a0,8);
        if(rd(h,K(80317dc),processor+0x44,1)&4)boundary(h,K(815e44c));
    }
}

/* 81A9290 takes the vnode interlock to clear the filesystem hash flag. */
static void reclaim_unhash(Host *h,U vnode) {
    U thread=current_thread(h,K(81a92ac),0xd538d093);
    U token=rd(h,K(81a92b0),thread+0x4a0,4);
    U depth=rd(h,K(81a92b4),thread+0x1a8,4);
    wr(h,K(81a92bc),thread+0x1a8,4,depth+1);
    U owner=rd(h,K(81a92c8),vnode+8,8);
    wr(h,K(81a92c8),vnode+8,8,owner?owner:token|0x30000000);
    if(owner)boundary(h,K(81a9310));
    U flags=rd(h,K(81a92d4),vnode+0x58,2);
    if(!(flags&0x8000))boundary(h,K(81a9328));
    wr(h,K(81a92e0),vnode+0x58,2,flags&0x7fff);
    token=rd(h,K(81a92e4),thread+0x4a0,4);
    owner=rd(h,K(81a92f0),vnode+8,4);
    wr(h,K(81a92f0),vnode+8,4,owner==token?0:owner);
    if(owner!=token){
        vm_page_release_result child;
        vm_page_release_unlock_reference(h->bus,vnode,thread,owner,K(81a9350),
                                         1,NULL,NULL,&child);
        h->out->reads+=child.reads;
        h->out->writes+=child.writes;
        h->out->actions+=child.actions;
        if(child.status || !child.returned){
            h->out->pending=child.pending;
            stop(h,child.status?child.status:4,child.stop,child.missing,child.width);
        }
    }
}

static void reclaim_detach(Host *h,U volume,U node,U args,U release_volume) {
    U vp=rd(h,K(a746f28),args+8,8);
    reclaim_unhash(h,vp);
    if(rd(h,K(a746f30),node+0x98,8)&0x1000000)boundary(h,K(a746f38));
    vp=rd(h,K(a746f48),args+8,8);
    wr(h,K(81d10c0),vp+0xe0,8,0);
    if((uint32_t)release_volume){
        U owner=rd(h,K(a746f54),volume+0x2030,8);
        if(owner!=current_thread(h,K(815b5a4),0xd538d080))
            unlock_bucket(h,volume+0x2010,0);
    }
    h->out->pending=(service_table_call){.pc=K(a746f88),.target=K(a79dab8),
        .arguments={node},.defined_argument_mask=1,.return_pc=K(a746f8c)};
    boundary(h,K(a79dab8));
}

/* Return from A79C178, whose final branch releases the bucket lock after
 * restoring the APFS caller's registers. SP here is the unlink frame. */
static void source_unlink_return(Host *h,U sp,U index,U active23) {
    U lock=vector_lock(h,index,K(a79c2e8));
    U parent_fp=rd(h,K(a79c2f0),sp+0x40,8);
    U ret=rd(h,K(a79c2f0),sp+0x48,8);
    U saved20=rd(h,K(a79c2f4),sp+0x30,8);
    U name=rd(h,K(a79c2f4),sp+0x38,8);
    U saved22=rd(h,K(a79c2f8),sp+0x20,8);
    U inode=rd(h,K(a79c2f8),sp+0x28,8);
    unlock_exclusive(h,lock);
    if(ret==K(a746e98))reclaim_detach(h,saved22,saved20,inode,active23);
    if(ret!=K(a742cc4))boundary(h,ret);
    if(inode)boundary(h,K(a742cc8));
    U source_sp=sp+0x50;
    if((uint32_t)active23)boundary(h,K(a742cdc));
    if(name==source_sp+0xa0 && rd(h,K(a742e0c),source_sp+0xb8,8))
        boundary(h,K(a742e14));
    source_return(h,source_sp,rd(h,K(a742e2c),parent_fp-0xe4,4));
}

static void source_unlink_after_free(Host *h,const U x[31],U sp) {
    U used=rd(h,K(a79c2e0),K(ae14de0),8);
    wr(h,K(a79c2e0),K(ae14de0),8,used-32);
    wr(h,K(a79c2e4),x[19]+0x30,8,0);
    source_unlink_return(h,sp,x[21],x[23]);
}

/* A79C178 removes both lookup placeholders and published fsnodes. */
static void source_unlink(Host *h,const U x[31],U source_sp,U node,U ret) {
    U sp=source_sp-0x50;
    pair_store(h,K(a79c180),sp+0x20,x[22],x[21]);
    pair_store(h,K(a79c184),sp+0x30,x[20],x[19]);
    pair_store(h,K(a79c188),sp+0x40,x[29],ret);
    U id=rd(h,K(a79c194),node+8,8);
    U flags=rd(h,K(a79c198),node+0x2c,1);
    if(!(flags&0x20) && rd(h,K(a79c1a0),node,1)==3 &&
       (rd(h,K(a79c1ac),node+0x98,4)&0x01000001) &&
       !rd(h,K(a79c1c0),node+0x18,8))boundary(h,K(a79c314));
    uint32_t device=rd(h,K(a79c1c8),node+0x28,4);
    uint32_t sum=(uint32_t)id+device;
    U hash=sum&rd(h,K(a79c1d4),K(ae14d44),4);
    U count=(U)(int64_t)(int32_t)rd(h,K(a79c1e0),K(ae14d08),4);
    U index=(U)(int64_t)(int32_t)(count?hash%count:hash);
    U vector=rd(h,K(a79c1f0),K(ae14d00),8);
    lock_bucket(h,rd(h,K(a79c1f8),vector+8*index,8),K(a79c200));
    if(!rd(h,K(a79c200),node+0x28,4))boundary(h,K(a79c368));
    U next=rd(h,K(a79c20c),node+0x10,8),prev;
    if(next){
        if(rd(h,K(a79c214),next+0x18,8)!=node+0x10)boundary(h,K(a79c348));
        prev=rd(h,K(a79c220),node+0x18,8);
        if(rd(h,K(a79c224),prev,8)!=node)boundary(h,K(a79c328));
        wr(h,K(a79c230),next+0x18,8,prev);
        prev=rd(h,K(a79c234),node+0x18,8);
    }else{
        prev=rd(h,K(a79c23c),node+0x18,8);
        if(rd(h,K(a79c240),prev,8)!=node)boundary(h,K(a79c328));
    }
    wr(h,K(a79c24c),prev,8,next);
    wr(h,K(a79c250),node+0x18,8,0);
    flags=rd(h,K(a79c254),node+0x2c,4);
    if(flags&1){
        U old=rd(h,K(a79c264),node+0x2c,4);
        wr(h,K(a79c264),node+0x2c,4,old&~UINT64_C(1));
        flags=rd(h,K(a79c268),node+0x2c,4);
    }
    if(rd(h,K(a79c26c),node,1)==3){
        flags&=~UINT64_C(0x18);
        wr(h,K(a79c27c),node+0x2c,4,flags);
    }
    if(flags&2){
        (void)vector_lock(h,index,K(a79c288));
        change_owner(h,rd(h,K(a79c290),node+0x30,8),0);
    }
    U gate=rd(h,K(a79c298),node+0x30,8);
    if(rd(h,K(a79c29c),gate+0x18,4))boundary(h,K(a79c2a4));
    (void)vector_lock(h,index,K(a79c2b0));
    destroy_source_gate(h,gate);
    gate=rd(h,K(a79c2bc),node+0x30,8);
    if(!gate){
        wr(h,K(a79c2e4),node+0x30,8,0);
        source_unlink_return(h,sp,index,x[23]);
        return;
    }
    wr(h,K(a79c2c4),node+0x30,8,0);
    h->out->pending=(service_table_call){.pc=K(a79c2d0),.target=K(85eced0),
        .arguments={K(7f6d9b0),gate},.defined_argument_mask=3,.return_pc=K(a79c2d4)};
    boundary(h,K(85eced0));
}

/* A7436D0 -> cluster_push_ext. This path has no pending cluster state,
 * so the error output is cleared without starting a writeback. */
static void push_empty(Host *h,U vp,U flags,U error) {
    wr(h,K(8197a18),error,4,0);
    if(!vp || rd(h,K(8197a20),vp+0x70,2)!=1)return;
    U ubc=rd(h,K(8197a30),vp+0x78,8);
    if(!ubc)return;
    U mp=rd(h,K(8197a50),vp+0xd8,8);
    if((flags&0x2000) && (rd(h,K(8197a64),mp+0x70,4)&0x2000000))return;
    if(rd(h,K(8197a6c),ubc+0x38,8))boundary(h,K(8197a74));
}

static U sync_inode(Host *h,U volume,U vp,U waitfor,U sp) {
    U node=rd(h,K(81d10b4),vp+0xe0,8);
    U error=sp+0x30;
    wr(h,K(a74370c),error,4,0);
    U flags=rd(h,K(a743710),node+0x98,8);
    if(flags&1)return 0;
    if(rd(h,K(a743718),volume+0x354,4) || (flags&UINT64_C(0xc00000000000)))return 0;
    if(flags&0x1000000)boundary(h,K(a743804));
    if(rd(h,K(81d10a8),vp+0x70,2)!=1)boundary(h,K(a743c2c));
    flags=rd(h,K(a743748),node+0x98,8);
    if(flags&0x10)boundary(h,K(a743c2c));
    if(flags&8)boundary(h,K(a743754));
    if(rd(h,K(a743760),node+0x7c,1)&0x20)boundary(h,K(a743c2c));
    U owner=rd(h,K(a743768),node+0x190,8);
    U thread=current_thread(h,K(815b5a4),0xd538d080);
    if(owner!=thread)shared_lock(h,node+0x170,sp,sp+0x80,K(a743794));
    push_empty(h,vp,(waitfor&5)?4:0,error);
    if(rd(h,K(a7437b0),error,4))boundary(h,K(a743a44));
    if(!(rd(h,K(81d1108),vp+0x54,4)&0x10000) &&
       !(rd(h,K(a7437c4),node+0x9c,1)&4) &&
       rd(h,K(a7437cc),node+0x11c,4))boundary(h,K(a7437d4));
    flags=rd(h,K(a743b4c),node+0x98,8);
    if(flags&(UINT64_C(1)<<42))boundary(h,K(a743b54));
    if(flags&0x100)boundary(h,K(a743b94));
    if(owner!=thread && rd(h,K(a743c14),node+0x190,8)!=thread)
        unlock_bucket(h,node+0x170,0);
    flags=rd(h,K(a743c2c),node+0x98,8);
    if((flags&0x40010)==0x40000)boundary(h,K(a743c40));
    if(flags&(UINT64_C(1)<<35))boundary(h,K(a743cc0));
    return rd(h,K(a743ce0),error,4);
}

int apfs_fsync_reference(const mapper_bus *bus,U args,U sp,U ret,
                         unsigned profile,apfs_hash_lookup_result *out) {
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    Host host={.bus=bus,.out=out};
    Host *h=&host;
    if(setjmp(h->escape))return (int)out->status;
    if(profile!=7)stop(h,3,K(a74df50),profile,0);
    U vp=rd(h,K(a74df68),args+8,8);
    U mount=rd(h,K(81d0fb4),vp+0xd8,8);
    if(!mount)boundary(h,K(81d0fd0));
    U volume=rd(h,K(81cff50),mount+0x8f8,8);
    U service=rd(h,K(a74df78),volume+0x2170,8);
    if(service && rd(h,K(a74df80),service+0x1b0,8))boundary(h,K(a74df88));
    U owner=rd(h,K(a74dfb0),volume+0x2030,8);
    U thread=current_thread(h,K(815b5a4),0xd538d080);
    if(owner!=thread)shared_lock(h,volume+0x2010,sp-0x30,sp-0x10,K(a74dfd0));
    vp=rd(h,K(a74dfd0),args+8,8);
    U waitfor=rd(h,K(a74dfd4),args+0x10,4);
    U result=sync_inode(h,volume,vp,waitfor,sp-0xc0);
    if(rd(h,K(a74dfe4),volume+0x2030,8)!=thread)
        unlock_bucket(h,volume+0x2010,0);
    out->value=result;
    out->stop=ret;
    out->returned=1;
    return 0;
}

int apfs_reclaim_reference(const mapper_bus *bus,U vnode,U context,U sp,
                           unsigned profile,apfs_hash_lookup_result *out) {
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    Host host={.bus=bus,.out=out};
    Host *h=&host;
    if(setjmp(h->escape))return (int)out->status;
    if(profile!=7)stop(h,3,K(819fc04),profile,0);
    if(rd(h,K(819fc04),vnode+0xf0,8))boundary(h,K(819fc0c));
    if(rd(h,K(819fd10),vnode+0xf8,8))boundary(h,K(819fd18));
    U args=sp+0x20;
    wr(h,K(819fd28),args,8,K(ab37c70));
    wr(h,K(819fd28),args+8,8,vnode);
    wr(h,K(819fd2c),args+16,8,context);
    U ops=rd(h,K(819fd30),vnode+0xd0,8);
    int64_t ordinal=(int32_t)rd(h,K(819fd38),K(ab37c70),4);
    U target=rd(h,K(819fd3c),ops+(U)(ordinal*8),8);
    if(target!=K(a746534)){
        out->pending=(service_table_call){.pc=K(819fd48),.target=target,
            .arguments={args},.defined_argument_mask=1,.return_pc=K(819fd4c)};
        boundary(h,target);
    }
    U frame=sp-0xf0;
    U guard=rd(h,K(a746560),K(7f64ef8),8);
    wr(h,K(a746568),frame+0x88,8,rd(h,K(a746564),guard,8));
    U vp=rd(h,K(a74656c),args+8,8);
    U mount=rd(h,K(81d0fb4),vp+0xd8,8);
    if(!mount)boundary(h,K(81d0fd0));
    U volume=rd(h,K(81cff50),mount+0x8f8,8);
    vp=rd(h,K(a74657c),args+8,8);
    U inode=rd(h,K(81d10b4),vp+0xe0,8);
    wr(h,K(a746588),frame+0x77,1,0);
    U service=rd(h,K(a74658c),volume+0x2170,8);
    if(service && rd(h,K(a746594),service+0x1f0,8))boundary(h,K(a74659c));
    vp=rd(h,K(a7465c4),args+8,8);
    if(vp==rd(h,K(a7465c8),volume+0x810,8))boundary(h,K(a7465d4));
    if(!rd(h,K(a7465e8),inode+0x20,8))boundary(h,K(a7466f0));
    if(rd(h,K(a7465f4),inode+0x9d,1)&0x40)boundary(h,K(a746720));
    if(!rd(h,K(a746600),volume+0x354,4)){
        U owner=rd(h,K(a746610),volume+0x2030,8);
        U thread=current_thread(h,K(815b5a4),0xd538d080);
        if(owner!=thread)shared_lock(h,volume+0x2010,frame,frame+0xe0,K(a74662c));
    }
    U mode=rd(h,K(a74662c),inode+0x88,2);
    wr(h,K(a746638),frame+0x68,8,inode+0x98);
    if((mode&0xf000)==0x4000)boundary(h,K(a746640));
    wr(h,K(a746684),frame+0x58,4,1);
    wr(h,K(a746688),frame+0x4c,4,0);
    wr(h,K(a74668c),frame+0x50,8,0);
    out->pending=(service_table_call){.pc=K(a746694),.target=K(a79c3a8),
        .arguments={inode},.defined_argument_mask=1,.return_pc=K(a746698)};
    boundary(h,K(a79c3a8));
}

static void reclaim_gate(Host *h,U node) {
    uint32_t id=rd(h,K(a79c3c0),node+8,4);
    uint32_t device=rd(h,K(a79c3c4),node+0x28,4);
    U hash=(id+device)&rd(h,K(a79c3d0),K(ae14d44),4);
    U count=(U)(int64_t)(int32_t)rd(h,K(a79c3dc),K(ae14d08),4);
    U index=(U)(int64_t)(int32_t)(count?hash%count:hash);
    U vector=rd(h,K(a79c3ec),K(ae14d00),8);
    lock_bucket(h,rd(h,K(a79c3f8),vector+index*8,8),K(a79c400));
    if(!(rd(h,K(a79c400),node+0x2c,1)&2)){
        U flags=rd(h,K(a79c410),node+0x2c,4);
        wr(h,K(a79c410),node+0x2c,4,flags|2);
        U gate=rd(h,K(a79c414),node+0x30,8);
        if(gate){
            (void)vector_lock(h,index,K(a79c41c));
            change_owner(h,gate,1);
        }
    }
    unlock_exclusive(h,vector_lock(h,index,K(a79c428)));
}

static U volume_kind(Host *h,U volume) {
    U parent=rd(h,K(a7cc3cc),volume+0x138,8);
    U info=rd(h,K(a7cc3d8),(parent?parent:volume)+0xc0,8);
    switch(rd(h,K(a7cc3dc),info+0x108,8)&0x109){
        case 0: return 1;
        case 8: return 2;
        case 0x100: return 3;
        default: return 0;
    }
}

static void reclaim_volume(Host *h,U volume,U node) {
    if(!(rd(h,K(a7467d4),node+0x2c,1)&2))boundary(h,K(a7471ec));
    U kind=volume_kind(h,volume);
    if(kind==1){
        U parent=rd(h,K(a74685c),volume+0x138,8);
        U info=rd(h,K(a746868),(parent?parent:volume)+0xc0,8);
        if(rd(h,K(a74686c),info+0x108,1)&9)boundary(h,K(a747240));
        if(!(rd(h,K(a74687c),node+0x98,8)&0x1000040)){
            h->out->pending=(service_table_call){.pc=K(a74689c),.target=K(a7ac5c8),
                .arguments={volume,node,K(796b46b)},.defined_argument_mask=7,
                .return_pc=K(a7468a0)};
            boundary(h,K(a7ac5c8));
        }
    }else if(kind==3){
        if(volume_kind(h,volume)!=3)boundary(h,K(a747228));
        if(!(rd(h,K(a74680c),node+0x98,8)&0x1000001)){
            lock_bucket(h,node+0xa0,K(a746824));
            h->out->pending=(service_table_call){.pc=K(a746838),.target=K(a7e5b0c),
                .arguments={volume,node,0,K(796b460)},.defined_argument_mask=15,
                .return_pc=K(a74683c)};
            boundary(h,K(a7e5b0c));
        }
    }
}

static void reclaim_file(Host *h,const U x[31],U sp) {
    U node=x[20],volume=x[22],args=x[21];
    reclaim_gate(h,x[0]);
    if(x[30]!=K(a746698))boundary(h,x[30]);
    if((rd(h,K(a746698),node+0x88,2)&0xf000)!=0x8000)boundary(h,K(a7466a8));
    if(rd(h,K(a746764),x[25]+5,1)&4)boundary(h,K(a74676c));
    if(rd(h,K(a746788),node+0xf8,8))boundary(h,K(a746790));
    reclaim_volume(h,volume,node);
    wr(h,K(a7468d8),sp+0x5c,4,(uint32_t)x[24]);
    wr(h,K(a7468e0),sp+0x60,8,node+0xa0);
    lock_bucket(h,node+0xa0,K(a7468e8));
    if((rd(h,K(a7468e8),node+0x88,2)&0xf000)==0x8000 &&
       rd(h,K(a7468f8),node+0x11c,4))boundary(h,K(a746900));
    U state=rd(h,K(a746a88),sp+0x68,8);
    U flags=rd(h,K(a746a8c),state,8);
    wr(h,K(a746a94),state,8,flags&~UINT64_C(0x20));
    if((flags&0x1000008)==8)boundary(h,K(a746ab0));
    U vp=rd(h,K(a746b38),args+8,8);
    if(rd(h,K(81d10a8),vp+0x70,2)!=1)boundary(h,K(a746bb8));
    if(rd(h,K(a746b48),state+3,1)&1)boundary(h,K(a746b50));
    if(!rd(h,K(a746ca4),node+8,8) || (rd(h,K(a746cac),state,1)&1))
        boundary(h,K(a746cb4));
    U backing=rd(h,K(a746ccc),volume+0x380,8);
    if(!backing)backing=rd(h,K(a746cd4),volume+0xd0,8)+0xc8;
    U device=rd(h,K(a746cdc),backing,8);
    (void)rd(h,K(a746ce0),device+0x4f4,4);
    wr(h,K(a746ce4),sp+0x78,8,0);
    if(rd(h,K(a7ac27c),node+0x148,2))boundary(h,K(a7ac284));
    wr(h,K(a746cf0),sp+0x78,8,0);
    (void)rd(h,K(a746cf4),volume+0x354,4);
    if(rd(h,K(a746d24),node+0x118,4))boundary(h,K(a746d2c));
    U single=0;
    if(rd(h,K(a746dd4),node+0x6a,1)&0x10)
        single=rd(h,K(a746de4),node+0x70,4)==1;
    flags=rd(h,K(a746df0),state,8);
    if(!(flags&0x19) && (single || (flags&0x40100) ||
        (rd(h,K(a746e10),node+0x2c,1)&0x84)) &&
        !rd(h,K(a746e20),volume+0x354,4))boundary(h,K(a746e9c));
    unlock_exclusive(h,rd(h,K(a746e28),sp+0x60,8));
    if(rd(h,K(a746e30),node+8,8)==2)wr(h,K(a746e3c),volume+0x128,8,0);
    vp=rd(h,K(a746e40),args+8,8);
    U special=rd(h,K(a746e44),volume+0x810,8);
    U drop=rd(h,K(a746e4c),sp+0x5c,4);
    if(vp==special)wr(h,K(a746e54),volume+0x810,8,0);
    if(node==rd(h,K(a746e58),volume+0x130,8))wr(h,K(a746e64),volume+0x130,8,0);
    if(rd(h,K(a746e68),state,1)&0x40)boundary(h,K(a746f30));
    vp=rd(h,K(a746e70),args+8,8);
    if(rd(h,K(81d10f8),vp+0x54,4)&4)boundary(h,K(a746f30));
    if(rd(h,K(a746e7c),state,1)&1)boundary(h,K(a746e84));
    U saved[31]={[19]=x[19],[20]=node,[21]=args,[22]=volume,[23]=drop,[29]=x[29]};
    source_unlink(h,saved,sp,node,K(a746e98));
}

int apfs_source_lookup_reference(const mapper_bus *bus,U entry,const U x[31],
    U sp,unsigned profile,apfs_hash_lookup_result *out) {
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    Host h={.bus=bus,.out=out};
    if(setjmp(h.escape))return (int)out->status;
    if(!x)boundary(&h,entry);
    if(profile!=7)stop(&h,3,entry,profile,0);
    if(entry==K(a7425cc))source_lookup(&h,x,sp-0x1e0);
    else if(entry==K(a742774))source_after_read(&h,x,sp);
    else if(entry==K(a742d58))source_replace(&h,x,sp);
    else if(entry==K(a742cbc))source_unlink(&h,x,sp,sp+0x68,K(a742cc4));
    else if(entry==K(a79c3a8))reclaim_file(&h,x,sp);
    else if(entry==K(a79c2d4))source_unlink_after_free(&h,x,sp);
    else if(entry==K(81a1b24))vnode_put_begin(&h,x[0]);
    else boundary(&h,entry);
    return 0;
}
