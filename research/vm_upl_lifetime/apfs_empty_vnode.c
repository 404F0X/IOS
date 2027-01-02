/* 21G93 vnode_create_empty; nearby XNU vfs_subr.c vnode_create_internal.
 * The empty-pool/under-capacity branch uses the existing context and
 * zalloc implementations on the caller's own Bus. */
#include "apfs_empty_vnode.h"
#include "vnode_getwithvid.h"
#include "vnode_wakeup.h"
#include "vnode_reference.h"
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

static _Noreturn void stop(Host *h,unsigned status,U pc,U address,U width) {
    h->out->status=status;
    h->out->stop=pc;
    h->out->missing=address;
    h->out->width=width;
    longjmp(h->escape,1);
}
static _Noreturn void boundary(Host *h,U pc) {stop(h,4,pc,pc,0);}
static U read_word(Host *h,U pc,U address,unsigned width) {
    U value=0;
    if(!h->bus || !h->bus->read ||
       !h->bus->read(h->bus->opaque,pc,address,width,&value))
        stop(h,1,pc,address,width);
    h->out->reads++;
    return width==8 ? value : value&((UINT64_C(1)<<(8*width))-1);
}
static void write_word(Host *h,U pc,U address,unsigned width,U value) {
    if(width<8)value&=(UINT64_C(1)<<(8*width))-1;
    if(!h->bus || !h->bus->write ||
       !h->bus->write(h->bus->opaque,pc,address,width,value))
        stop(h,2,pc,address,width);
    h->out->writes++;
}
static U mrs(Host *h,U pc,U word) {
    U value=0;
    if(!h->bus || !h->bus->action ||
       !h->bus->action(h->bus->opaque,8,pc,word,&value))
        stop(h,3,pc,word,0);
    h->out->actions++;
    return value;
}
static void pending(Host *h,U pc,U target,U ret,U mask,const U args[8]) {
    service_table_call *call=&h->out->pending;
    *call=(service_table_call){.pc=pc,.target=target,.return_pc=ret,
                              .defined_argument_mask=mask};
    memcpy(call->arguments,args,sizeof(call->arguments));
}
static U vnode_call(Host *h,U pc,U target,U vnode) {
    vfs_vnode_reference_result child;
    U args[8]={vnode,1};
    pending(h,pc,target,pc+4,target==K(819e1b4)?3:0,args);
    vfs_vnode_reference(h->bus,target,vnode,pc+4,1,NULL,NULL,&child);
    h->out->reads+=child.reads;
    h->out->writes+=child.writes;
    h->out->actions+=child.actions;
    if(child.status || !child.returned) {
        if(child.pending.target)h->out->pending=child.pending;
        stop(h,child.status ? child.status : 4,child.stop,child.missing,child.width);
    }
    memset(&h->out->pending,0,sizeof(h->out->pending));
    return child.value;
}
static void list_lock(Host *h,U th,U depth_pc,U load_pc,U wait_pc) {
    U depth=read_word(h,depth_pc,th+0x1a8,4);
    write_word(h,depth_pc+8,th+0x1a8,4,(uint32_t)(depth+1));
    U lock=K(abec9f8);
    if(read_word(h,load_pc,lock,8)) {
        /* WFE is the first unsupported architectural operation. */
        stop(h,3,wait_pc,UINT64_C(0xd503205f),0);
    }
    U owner=read_word(h,load_pc+8,lock,8);
    write_word(h,load_pc+8,lock,8,owner ? owner : th);
    if(owner) {
        U args[8]={lock,th,K(79d1d10)};
        pending(h,wait_pc+0x14,K(802f9cc),wait_pc+0x18,7,args);
        boundary(h,K(802f9cc));
    }
}
static void list_unlock(Host *h,U ret) {
    write_word(h,K(802fb90),K(abec9f8),8,0);
    U th=mrs(h,K(802fb94),UINT64_C(0xd538d088));
    U depth=read_word(h,K(802fb98),th+0x1a8,4);
    if(!depth) {
        U args[8]={0};
        pending(h,K(802fbc0),K(8736d80),K(802fbc4),0,args);
        boundary(h,K(8736d80));
    }
    depth=(uint32_t)(depth-1);
    write_word(h,K(802fba4),th+0x1a8,4,depth);
    if(!depth) {
        U cpu=read_word(h,K(802fbac),th+0x1a0,8);
        if(read_word(h,K(802fbb0),cpu+0x44,1)&4) {
            U args[8]={0};
            pending(h,K(802fbcc),K(815e44c),ret,0,args);
            boundary(h,K(815e44c));
        }
    }
}
static U allocate(Host *h) {
    U handle=read_word(h,K(81a3dc4),K(7a67140),8);
    U zone=read_word(h,K(81a3dc8),handle,8);
    U stats=read_word(h,K(81a3dc8),handle+8,8);
    U args[8]={zone,stats,0x8004};
    pending(h,K(81a3dd0),K(8088eb0),K(81a3dd4),7,args);
    iomalloc_allocator_result child;
    iomalloc_zone_cache_reference(h->bus,K(8088eb0),args,K(81a3dd4),NULL,NULL,&child);
    h->out->reads+=child.reads;
    h->out->writes+=child.writes;
    h->out->actions+=child.actions;
    if(child.pending.target)h->out->pending=child.pending;
    if(child.status || !child.returned) {
        U missing=child.missing;
        if(child.status==4 && !missing && child.pending.target==child.stop)
            missing=child.stop;
        stop(h,child.status ? child.status : 4,child.stop,missing,child.width);
    }
    memset(&h->out->pending,0,sizeof(h->out->pending));
    return child.value;
}

/* nanouptime samples the per-CPU offset on both sides of CNTVCTSS_EL0. */
static U sample_ticks(Host *h,U th,U pc) {
    U cpu=read_word(h,pc,th+0x1a0,8);
    U offset=read_word(h,pc+4,cpu+0x50,8);
    U ticks;
    for(;;){
        ticks=mrs(h,pc+12,UINT64_C(0xd53be0c9));
        cpu=read_word(h,pc+16,th+0x1a0,8);
        U next=read_word(h,pc+20,cpu+0x50,8);
        if(next==offset)break;
        offset=next;
    }
    return ticks+offset;
}
static U nanoseconds(Host *h,U th) {
    U ticks=sample_ticks(h,th,K(81a3e3c));
    U hz=read_word(h,K(81a3e68),K(ab28000),4);
    return hz ? (ticks%hz)*UINT64_C(1000000000)/hz : 0;
}

static void publish_empty(Host *h,U vp,U th,U slot);
static void initialize_empty(Host *h,U vp,U th,U slot) {
    write_word(h,K(81a3de0),vp+0x10,8,0);
    write_word(h,K(81a3de0),vp+0x18,8,0xdeadb);
    U group=read_word(h,K(81a3dec),K(ab41c30),4);
    write_word(h,K(81a3df4),vp,4,0x22000000);
    write_word(h,K(81a3df4),vp+4,4,group);
    write_word(h,K(81a3df8),vp+8,8,0);
    U locks=read_word(h,K(81a3e04),K(ab41c3c),4);
    write_word(h,K(81a3e04),K(ab41c3c),4,locks+1);
    if(read_word(h,K(81a3e08),K(ab41c30),4)&0x80000000)boundary(h,K(81a3e10));
    write_word(h,K(81a3e30),vp+0x30,8,0);
    write_word(h,K(81a3e34),vp+0x38,8,vp+0x30);
    write_word(h,K(81a3e38),vp+0x90,8,0);
    write_word(h,K(81a3e84),vp+0x74,4,nanoseconds(h,th));
    write_word(h,K(81a3e88),vp+0x54,4,0x800);
    if(read_word(h,K(81a3eb8),K(aba4794),4))boundary(h,K(81a3ec0));
    write_word(h,K(81a3eec),vp+0x64,4,1);
    publish_empty(h,vp,th,slot);
}

static void publish_empty(Host *h,U vp,U th,U slot) {
    U token=read_word(h,K(81a3efc),th+0x4a0,4);
    U owner=read_word(h,K(81a3f04),vp+8,8);
    write_word(h,K(81a3f04),vp+8,8,owner?owner:token);
    if(owner)boundary(h,K(81a4ac4));
    write_word(h,K(81a3f10),vp+0xd8,8,0);
    write_word(h,K(81a3f10),vp+0xe0,8,0);
    U ops=read_word(h,K(81a3f18),K(ab86b70),8);
    write_word(h,K(81a3f1c),vp+0xd0,8,ops);
    write_word(h,K(81a3f24),vp+0x70,4,8);
    U flags=read_word(h,K(81a3f28),vp+0x58,2);
    write_word(h,K(81a3f30),vp+0x58,2,flags|0x10);
    token=read_word(h,K(81a3f34),th+0x4a0,4);
    owner=read_word(h,K(81a3f3c),vp+8,4);
    write_word(h,K(81a3f3c),vp+8,4,owner==token?0:owner);
    if(owner!=token)boundary(h,K(81a4ad8));
    write_word(h,K(81a3f4c),slot,8,vp);
    h->out->returned=1;
    h->out->stop=K(a708e00);
}
static void convert_lock(Host *h,U vp);

static void remove_candidate(Host *h,U vp,U ret) {
    apfs_hash_lookup_result child;
    vnode_remove_free_reference(h->bus,vp,ret,&child);
    h->out->reads+=child.reads;
    h->out->writes+=child.writes;
    if(child.status || !child.returned)
        stop(h,child.status?child.status:4,child.stop,child.missing,child.width);
}

/* vfs_subr.c process_vp. List membership is sampled independently of
 * current use. Save the ID and take a hold before dropping the list lock. */
enum decision { RETRY, DEFER, RECLAIM, ALREADY_DEAD };
static enum decision claim_candidate(Host *h,U vp,U deferred) {
    write_word(h,K(81a0f10),deferred,4,0);
    U vid=read_word(h,K(81a0f14),vp+0x74,4);
    remove_candidate(h,vp,K(81a0f1c));
    U holds=read_word(h,K(81a0f24),vp+0xb4,4);
    write_word(h,K(81a0f24),vp+0xb4,4,holds+1);
    if(holds==INT32_MAX)boundary(h,K(81a1104));
    list_unlock(h,K(81a0f40));

    U th=mrs(h,K(81a0f44),UINT64_C(0xd538d081));
    U token=read_word(h,K(81a0f48),th+0x4a0,4);
    U depth=read_word(h,K(81a0f4c),th+0x1a8,4);
    write_word(h,K(81a0f54),th+0x1a8,4,depth+1);
    U owner=read_word(h,K(81a0f60),vp+8,8);
    write_word(h,K(81a0f60),vp+8,8,owner?owner:token|0x30000000);
    if(owner)boundary(h,K(81a10f4));
    if(read_word(h,K(81a0f6c),vp+0x74,4)!=vid ||
       read_word(h,K(81a0f78),vp+0x60,4) ||
       read_word(h,K(81a0f80),vp+0x64,4) ||
       read_word(h,K(81a0f90),vp+0x18,8)!=0xdeadb)return RETRY;
    U flags=read_word(h,K(81a0f9c),vp+0x58,2);
    if(flags&4)return RETRY;
    if((flags&0xa0)==0x80)boundary(h,K(81a0fb4));
    if(read_word(h,K(81a0ff4),vp+0x70,2)==8)return ALREADY_DEAD;
    U mount=read_word(h,K(81a100c),vp+0xd8,8);
    if(mount && ((read_word(h,K(81a1024),mount+0x76,1)&0x20) ||
                 !(read_word(h,K(81a102c),mount+0x71,1)&0x10)))return DEFER;
    if(read_word(h,K(81a1034),vp+0x57,1)&4)return DEFER;
    if(flags&0x10)boundary(h,K(81a1164));
    convert_lock(h,vp);
    return RECLAIM;
}

static void wake_event(Host *h,U event,U ret) {
    apfs_release_result wake;
    vnode_wakeup_reference(h->bus,event,ret,&wake);
    h->out->reads+=wake.reads;
    h->out->writes+=wake.writes;
    h->out->actions+=wake.actions;
    if(wake.status || !wake.returned) {
        h->out->pending=wake.pending;
        stop(h,wake.status?wake.status:4,wake.stop,wake.missing,wake.width);
    }
}

/* vnode_reclaim_internal after vclean. The list lock protects the VID
 * change. The vnode lock stays with the caller requesting reuse. */
static void retire_identity(Host *h,const U x[31]) {
    U vp=x[19];
    if((uint32_t)read_word(h,K(819edf0),vp+0x70,2)-3u<=1)boundary(h,K(819ee00));
    U th=mrs(h,K(819f05c),UINT64_C(0xd538d097));
    list_lock(h,th,K(819f060),K(819f074),K(819f1c8));
    remove_candidate(h,vp,K(819f090));
    U vid=read_word(h,K(819f090),vp+0x74,4);
    write_word(h,K(819f098),vp+0x74,4,(uint32_t)(vid+1));
    list_unlock(h,K(819f0a8));
    if((uint32_t)x[24]==7)boundary(h,K(819f0b0));
    write_word(h,K(819f0e8),vp+0x70,2,8);
    if(read_word(h,K(819f0ec),vp+0xe0,8))boundary(h,K(819f24c));
    if(read_word(h,K(819f0f4),vp+0xac,4))boundary(h,K(819f268));
    if(read_word(h,K(819f100),vp+0xc0,8))boundary(h,K(819f108));
    if(read_word(h,K(819f118),vp+0xb8,8))boundary(h,K(819f284));
    write_word(h,K(819f120),vp+0x78,8,0);
    U flags=read_word(h,K(819f124),vp+0x58,2)&~4u;
    write_word(h,K(819f12c),vp+0x58,2,flags);
    write_word(h,K(819f130),vp+0x68,8,0);
    if(read_word(h,K(819f134),vp+0x90,8))boundary(h,K(819f13c));
    write_word(h,K(819f154),vp+0x90,8,0);
    if(flags&8) {
        write_word(h,K(819f16c),x[22],2,flags&~8u);
        wake_event(h,x[22],K(819f180));
    }
    if(!(uint32_t)x[26])boundary(h,K(819f184));
    if(!(uint32_t)x[20])boundary(h,K(819f190));
}

static U reclaimed_candidate(Host *h,U sp,U *can_free) {
    U ret=read_word(h,K(819f1a8),sp+0xa8,8);
    U want=read_word(h,K(819f1ac),sp+0x90,8);
    U vp=read_word(h,K(819f1ac),sp+0x98,8);
    U sentinel=read_word(h,K(819f1b4),sp+0x78,8);
    *can_free=read_word(h,K(819f1bc),sp+0x58,8);
    if(ret!=K(81a105c))boundary(h,ret);
    if(!(uint32_t)want)boundary(h,K(81a0fc8));
    if(read_word(h,K(81a1060),vp+0x18,8)!=sentinel)boundary(h,K(81a1184));
    if(read_word(h,K(81a106c),vp+0x60,4) || read_word(h,K(81a1074),vp+0x64,4) ||
       read_word(h,K(81a107c),vp+0x5c,4) || read_word(h,K(81a1084),vp+0x58,2)>=0x2000)
        boundary(h,K(81a1144));
    if(read_word(h,K(81a1090),vp+0x28,8) && read_word(h,K(81a1098),vp+0x20,8))
        boundary(h,K(81a11a4));
    if(read_word(h,K(81a10a0),vp+0x40,8) || read_word(h,K(81a10a8),vp+0x30,8))
        boundary(h,K(81a10b0));
    return vp;
}

static void reuse_empty(Host *h,U vp,U th,U sp,U can_free) {
    U count=read_word(h,K(81a3cd0),K(ab86af0),8);
    write_word(h,K(81a3cd0),K(ab86af0),8,count+1);
    if(read_word(h,K(81a3cd4),vp+0x58,2)&0x400)boundary(h,K(81a3cec));
    if(read_word(h,K(8707f00),vp+0xe8,8))boundary(h,K(8707f08));
    U enabled=read_word(h,K(81a4874),K(aba4794),4);
    U slot=read_word(h,K(81a4878),sp+0x68,8);
    (void)read_word(h,K(81a487c),sp+0x50,8);
    if(enabled)boundary(h,K(81a4884));
    write_word(h,K(81a3d08),vp+0x64,4,1);
    write_word(h,K(81a3d0c),vp+0x58,4,0);
    write_word(h,K(81a3d10),vp+0xb0,4,0);
    U flags=0x800;
    if((uint32_t)can_free && (read_word(h,K(81a3d18),vp+0x57,1)&1))flags|=0x1000000;
    write_word(h,K(81a3f5c),vp+0x54,4,flags);
    write_word(h,K(81a3f60),vp+0xd8,8,0);
    write_word(h,K(81a3f64),vp+0x48,8,0);
    vnode_call(h,K(81a3f70),K(819e1b4),vp);
    if(!(read_word(h,K(81a3f74),sp+0x4c,4)&1))boundary(h,K(81a3f7c));
    publish_empty(h,vp,th,slot);
}

int apfs_vnode_recycle_reference(const mapper_bus *bus,const U x[31],U sp,
                                 unsigned profile,apfs_release_result *out) {
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    Host h={.bus=bus,.out=out};
    if(setjmp(h.escape))return (int)out->status;
    if(!x)boundary(&h,K(819edf0));
    if(profile!=7)stop(&h,3,K(819edf0),profile,0);
    retire_identity(&h,x);
    U can_free;
    U vp=reclaimed_candidate(&h,sp,&can_free);
    U ret=read_word(&h,K(81a0fdc),sp+0xb0+0x78,8);
    U th=read_word(&h,K(81a0fe8),sp+0xb0+0x40,8);
    if(ret!=K(81a3a28))boundary(&h,ret);
    reuse_empty(&h,vp,th,sp+0x130,can_free);
    return (int)out->status;
}

/* Ordinary mounted vnode, no competing drain, DOCLOSE, want_vp=1. */
static _Noreturn void reclaim_local(Host *h,U vp,U sp) {
    U local=read_word(h,K(819ec9c),vp+0x58,2);
    if(local&4)boundary(h,K(819f230));
    U flags=read_word(h,K(819ecac),vp+0x54,4);
    write_word(h,K(819ecb0),vp+0x58,2,local|4);
    if(flags&0x200000)boundary(h,K(819ecb8));

    local=read_word(h,K(819f834),vp+0x58,2);
    if(local&2)boundary(h,K(819f950));
    write_word(h,K(819f844),vp+0x58,2,local|2);
    U th=mrs(h,K(819f848),UINT64_C(0xd538d091));
    U io=read_word(h,K(819f860),vp+0x64,4);
    write_word(h,K(819f864),vp+0x68,8,th);
    if((int32_t)io>=2)boundary(h,K(819f870));
    local=read_word(h,K(819f928),vp+0x58,2);
    write_word(h,K(819f930),vp+0x58,2,local&~UINT64_C(2));
    if(read_word(h,K(819edd8),vp+0x70,2)==8)boundary(h,K(819f05c));

    U ctx=vnode_call(h,K(819f998),K(8090af4),0);
    local=read_word(h,K(819f9a4),vp+0x58,2);
    U active=read_word(h,K(819f9a8),vp+0x60,4);
    /* vclean consumes this saved VL_NEEDINACTIVE after VNOP_FSYNC. */
    write_word(h,K(819f9ac),sp-0x2c0+0x1c,4,local);
    write_word(h,K(819f9b8),vp+0x58,2,(local&~UINT64_C(0x80))|4);
    (void)read_word(h,K(819f9bc),vp+0x54,4);
    th=mrs(h,K(819f9c0),UINT64_C(0xd538d095));
    U token=read_word(h,K(819f9c8),th+0x4a0,4);
    U owner=read_word(h,K(819f9d0),vp+8,4);
    write_word(h,K(819f9d0),vp+8,4,owner==token?0:owner);
    if(owner!=token)boundary(h,K(819fc7c));
    U count=read_word(h,K(819f9e8),K(ab9a3f8),8);
    write_word(h,K(819f9e8),K(ab9a3f8),8,count+1);
    if(!read_word(h,K(819f9f4),vp+0xd8,8))boundary(h,K(819fa14));
    /* MAC notification with explicitly empty static and dynamic lists. */
    if(read_word(h,K(87195d4),K(7ad6114),4))boundary(h,K(87195dc));
    U registered=read_word(h,K(8704a00),K(7ad6108),4);
    if(registered>read_word(h,K(8704a04),K(7ad6114),4))boundary(h,K(8704a10));
    if(active)boundary(h,K(819fa20));
    if(read_word(h,K(819fa60),vp+0x72,2)==2)boundary(h,K(819fa6c));

    /* vclean's VNOP_FSYNC(vp, MNT_WAIT, ctx) on the registered vector. */
    U args_block=sp-0xf0-0x80-0xb0-0xa0+0x20;
    U desc=K(ab37db0);
    write_word(h,K(819faa0),args_block,8,desc);
    write_word(h,K(819faa0),args_block+8,8,vp);
    write_word(h,K(819faa4),args_block+16,8,1);
    write_word(h,K(819faa4),args_block+24,8,ctx);
    U ops=read_word(h,K(819faa8),vp+0xd0,8);
    int64_t index=(int32_t)read_word(h,K(819fab0),desc,4);
    U fsync=read_word(h,K(819fab4),ops+index*8,8);
    U args[8]={args_block};
    pending(h,K(819fac0),fsync,K(819fac4),1,args);
    boundary(h,fsync);
}

static void defer_vnode(Host *h,U vp) {
    U th=mrs(h,K(81a11d8),UINT64_C(0xd538d081));
    list_lock(h,th,K(81a11dc),K(81a11f0),K(81a1258));
    if(read_word(h,K(81a1204),vp+0x18,8)!=0xdeadb)boundary(h,K(81a1214));
    if(read_word(h,K(819eb58),vp+0x18,8)!=0xdeadb ||
       (read_word(h,K(819eb68),vp+0x58,2)&0x14))boundary(h,K(819ec24));
    U queue=K(ab86a68);
    U first=read_word(h,K(819eb84),queue,8);
    if(first && read_word(h,K(819eb90),first+0x18,8)!=queue)boundary(h,K(819ec04));
    write_word(h,K(819eba0),vp+0x10,8,first);
    write_word(h,K(819eba4),first?first+0x18:queue+8,8,vp+0x10);
    write_word(h,K(819eba8),queue,8,vp);
    write_word(h,K(819ebac),vp+0x18,8,queue);
    U flags=read_word(h,K(819ebb0),vp+0x50,4);
    write_word(h,K(819ebb8),vp+0x50,4,flags|4);
    U count=read_word(h,K(819ebc0),K(ab86b08),8);
    write_word(h,K(819ebc8),K(ab86b08),8,count+1);
    if(!(flags&8)) {
        U reusable=read_word(h,K(819ebd4),K(ab86a10),8);
        write_word(h,K(819ebdc),K(ab86a10),8,reusable+1);
    }
    if(read_word(h,K(819ebe0),vp+0x57,1)&1)boundary(h,K(819ebe8));
    list_unlock(h,K(81a1238));
    wake_event(h,queue,K(81a10d8));
}

/* First deferral initializes initial_tv before taking vnode_list_mtx.
 * The wait registration consumes a relative interval, in microseconds. */
static _Noreturn void request_dead_vnode(Host *h,U sp,U th) {
    U ticks=sample_ticks(h,th,K(81a3a3c));
    U hz=read_word(h,K(81a3a68),K(ab28000),4);
    U per_us=read_word(h,K(81a3a68),K(ab28004),4);
    U seconds=hz?ticks/hz:0;
    U remainder=ticks-seconds*hz;
    write_word(h,K(81a3a78),sp-0x80,8,seconds);
    write_word(h,K(81a3a7c),sp-0x78,4,per_us?remainder/per_us:0);
    list_lock(h,th,K(81a3a80),K(81a3a8c),K(81a3ca4));
    U waited=read_word(h,K(81a3aa4),K(ab86ad4),4);
    write_word(h,K(81a3aac),K(ab86ad4),4,waited+1);
    U wanted=read_word(h,K(81a3ab8),K(ab86ad0),4);
    write_word(h,K(81a3ac0),K(ab86ad0),4,wanted+1);
    U args[8]={K(ab86ad0),1,10000,1000};
    pending(h,K(81a3ad0),K(80442f0),K(81a3ad4),15,args);
    boundary(h,K(80442f0));
}

/* A nonempty RAGE list needs its age/limit decision before this scan. */
static U next_candidate(Host *h,U process,U th,int can_free) {
    (void)sample_ticks(h,th,K(81a37c8));
    if(read_word(h,K(81a37ec),K(ab86a48),8))boundary(h,K(81a37f4));
    U vp=read_word(h,K(81a38e8),K(ab86a38),8);
    if(vp) {
        U proc_flags=read_word(h,K(81a38f4),process+0x454,4);
        for(unsigned walked=0;vp;walked++) {
            if(proc_flags&0x100000)boundary(h,K(81a38fc));
            U flags=read_word(h,K(81a3920),vp+0x50,1);
            if(!(flags&8) && (can_free || !(read_word(h,K(81a392c),vp+0x57,1)&1))) {
                U attempts=read_word(h,K(81a3a0c),K(ab86a30),8);
                write_word(h,K(81a3a14),K(ab86a30),8,attempts+1);
                return vp;
            }
            if(walked==1001)boundary(h,K(81a39d0));
            vp=read_word(h,K(81a3970),vp+0x10,8);
        }
    }
    if(read_word(h,K(81a3990),K(abed448),4) && can_free)boundary(h,K(81a39a8));
    list_unlock(h,K(81a3bc8));
    U args[8]={1,1000000};
    pending(h,K(81a3c58),K(7ff83d8),K(81a3c5c),3,args);
    boundary(h,K(7ff83d8));
}

static U dead_candidate(Host *h,U count,U can_free) {
    U vp=read_word(h,K(81a3b64),K(ab86a58),8);
    if(!vp)return 0;
    int32_t minimum=(int32_t)read_word(h,K(81a3b70),K(ab86a20),4);
    if((int64_t)count<=minimum)return vp;
    if(can_free)boundary(h,K(81a3b88));
    if(read_word(h,K(81a3bb4),vp+0x57,1)&1)return 0;
    return vp;
}

static void run(Host *h,U sp) {
    U slot=sp+0x38;
    U vnode=read_word(h,K(81a353c),slot,8);
    if(vnode)boundary(h,K(81a3544));
    U frame=sp-0xf0;
    write_word(h,K(81a3664),frame+0x50,8,0);
    write_word(h,K(81a3668),frame+0x60,8,0);
    write_word(h,K(81a3668),frame+0x68,8,slot);
    U ctx=vnode_call(h,K(81a3670),K(8090af4),0);
    U process=read_word(h,K(81a3674),ctx+0x18,8);
    if(!process)process=read_word(h,K(81a4a14),K(7ad6100),8);
    U disabled=read_word(h,K(81a3694),K(abed448),4);
    write_word(h,K(81a3698),frame+0x48,4,disabled);
    write_word(h,K(81a3698),frame+0x4c,4,1);
    U th=mrs(h,K(81a36a8),UINT64_C(0xd538d098));
    U count;
    for(;;) {
        list_lock(h,th,K(81a36bc),K(81a36c8),K(81a39e8));
        U calls=read_word(h,K(81a36e0),K(ab86a28),8);
        write_word(h,K(81a36e8),K(ab86a28),8,calls+1);
        int32_t desired=(int32_t)read_word(h,K(81a3708),K(aba0e84),4);
        (void)read_word(h,K(81a3710),K(ab86a20),4);
        int32_t maximum=(int32_t)read_word(h,K(81a3750),K(ab86a24),4);
        if(maximum>desired) {
            U count=read_word(h,K(81a375c),K(ab9a3f0),8);
            int32_t threshold=(int32_t)((uint32_t)maximum-100u);
            if((int64_t)count>threshold) {
                write_word(h,K(81a3774),K(ab86af8),1,1);
                U args[8]={K(ab86a38),0,0};
                pending(h,K(81a3788),K(8047c54),K(81a378c),7,args);
                boundary(h,K(8047c54));
            }
        }
        count=read_word(h,K(81a3794),K(ab9a3f0),8);
        U dead=read_word(h,K(81a379c),K(ab86b00),8);
        U nonreusable=read_word(h,K(81a37a4),K(ab86aa8),8);
        U vp;
        if((int64_t)(count-dead+nonreusable)<desired) {
            vp=dead_candidate(h,count,disabled!=0);
            if(!vp)break;
        }else{
            vp=next_candidate(h,process,th,disabled!=0);
        }
        U deferred=sp-0x64;
        enum decision choice=claim_candidate(h,vp,deferred);
        if(choice==ALREADY_DEAD) {
            reuse_empty(h,vp,th,frame,disabled!=0);
            return;
        }
        if(choice==RECLAIM)reclaim_local(h,vp,sp);
        if(choice==DEFER) {
            defer_vnode(h,vp);
            (void)vnode_call(h,K(81a10e4),K(819e1b4),vp);
            write_word(h,K(81a10ec),deferred,4,1);
        }else{
            (void)vnode_call(h,K(81a0fd0),K(819e1b4),vp);
        }
        if(read_word(h,K(81a3a2c),deferred,4))request_dead_vnode(h,sp,th);
    }
    write_word(h,K(81a3d2c),K(ab9a3f0),8,count+1);
    /* W26 is zero on the initial pass and VC_OPTIONS is exactly 1. */
    if(disabled) {
        int64_t desired_target=(int32_t)read_word(h,K(81a3d78),K(ab86a20),4);
        if((int64_t)count>=desired_target)boundary(h,K(81a3d84));
    }
    list_unlock(h,K(81a3dc0));
    U vp=allocate(h);
    initialize_empty(h,vp,th,slot);
}
/* vnode_lock_convert changes the spin owner to an ordinary mutex owner
 * before the final iocount is dropped. The pending-work list is empty. */
static void convert_lock(Host *h,U vp) {
    U lock=read_word(h,K(802cc24),vp+8,8);
    U th=mrs(h,K(802cc28),UINT64_C(0xd538d081));
    U token=read_word(h,K(802cc2c),th+0x4a0,4);
    if((lock&0xfffffff)!=token)boundary(h,K(802cc88));
    if(!(lock&0x20000000))return;
    write_word(h,K(802cc4c),vp+8,4,lock&0xcfffffff);
    U depth=read_word(h,K(802cc50),th+0x1a8,4);
    if(!depth)boundary(h,K(802cc7c));
    write_word(h,K(802cc5c),th+0x1a8,4,depth-1);
    if(depth==1) {
        U cpu=read_word(h,K(802cc64),th+0x1a0,8);
        if(read_word(h,K(802cc68),cpu+0x44,1)&4)boundary(h,K(802cc80));
    }
    th=mrs(h,K(807f06c),UINT64_C(0xd538d088));
    U work=read_word(h,K(807f070),th+0x38,8);
    (void)read_word(h,K(807f074),th+0x514,1);
    write_word(h,K(807f078),th+0x38,8,0);
    write_word(h,K(807f07c),th+0x514,1,0);
    if(work)boundary(h,K(807f084));
}

/* vfs_subr.c vnode_list_add and wakeup_laundry_thread. A mounted,
 * non-aged regular vnode is appended to the ordinary free queue. */
static void enqueue_free(Host *h,U vp) {
    if(read_word(h,K(819f448),vp+0x50,4)&8)boundary(h,K(819f474));
    U flags=read_word(h,K(819f450),vp+0x54,4);
    if(flags&0x10)boundary(h,K(819f4a4));
    if(flags&0x1000)boundary(h,K(819f4c0));
    U tail=read_word(h,K(819f460),K(ab86a40),8);
    write_word(h,K(819f464),vp+0x10,8,0);
    write_word(h,K(819f464),vp+0x18,8,tail);
    write_word(h,K(819f468),tail,8,vp);
    write_word(h,K(819f46c),K(ab86a40),8,vp+0x10);
    U free_count=read_word(h,K(819f5fc),K(ab9a400),8);
    write_word(h,K(819f604),K(ab9a400),8,free_count+1);
    U reusable=read_word(h,K(819f60c),K(ab86a10),8);
    write_word(h,K(819f614),K(ab86a10),8,reusable+1);
    if(read_word(h,K(819f61c),K(ab86aa8),8))boundary(h,K(819f624));
    int64_t count=(int64_t)read_word(h,K(819f640),K(ab9a3f0),8);
    int32_t minimum=(int32_t)read_word(h,K(819f648),K(ab86a20),4);
    if(count>=minimum) {
        int64_t dead=(int64_t)read_word(h,K(819f658),K(ab86b00),8);
        int32_t low=(int32_t)read_word(h,K(819f660),K(ab86a18),4);
        if(dead<low)boundary(h,K(819f66c));
    }
    if(read_word(h,K(819f780),vp+0x57,1)&1)boundary(h,K(819f758));
    list_unlock(h,K(819f794));
}

static void enqueue_idle(Host *h,U vp) {
    if(read_word(h,K(819f2fc),vp+0x18,8)!=0xdeadb)return;
    (void)mrs(h,K(819f32c),UINT64_C(0xd538d095));
    if(read_word(h,K(819f340),vp+0x60,4) || read_word(h,K(819f348),vp+0x64,4))return;
    U flags=read_word(h,K(819f350),vp+0x58,2);
    if(flags&4)return;
    if((flags&0x10) && (read_word(h,K(819f35c),vp+0x80,8) ||
                        read_word(h,K(819f364),vp+0x88,8)))boundary(h,K(819f36c));
    U th=mrs(h,K(819f414),UINT64_C(0xd538d081));
    list_lock(h,th,K(819f418),K(819f42c),K(819f690));
    if(!(read_word(h,K(819f440),vp+0x58,2)&0x10)) {
        enqueue_free(h,vp);
        return;
    }
    if(read_word(h,K(819f6b0),vp+0x57,1)&1)boundary(h,K(819f6f4));
    U head=K(ab86a58);
    U first=read_word(h,K(819f6c4),head,8);
    U backlink=first?first+0x18:head+8;
    if(first && read_word(h,K(819f6d0),backlink,8)!=head)boundary(h,K(819f7c4));
    write_word(h,K(819f6dc),vp+0x10,8,first);
    write_word(h,K(819f6e0),backlink,8,vp+0x10);
    write_word(h,K(819f6e4),head,8,vp);
    write_word(h,K(819f6e8),vp+0x18,8,head);
    U list_flags=read_word(h,K(819f6ec),vp+0x50,4);
    write_word(h,K(819f724),vp+0x50,4,list_flags|2);
    U count=read_word(h,K(819f72c),K(ab86b00),8);
    write_word(h,K(819f734),K(ab86b00),8,count+1);
    U wanted=read_word(h,K(819f73c),K(ab86ad0),4);
    if(wanted)write_word(h,K(819f748),K(ab86ad0),4,wanted-1);
    if(read_word(h,wanted?K(819f750):K(819f780),vp+0x57,1)&1)boundary(h,K(819f758));
    list_unlock(h,K(819f794));
    if(wanted) {
        U args[8]={K(ab86ad0),1,0};
        pending(h,K(819f7c0),K(8047c54),K(81a1b8c),7,args);
        boundary(h,K(8047c54));
    }
}

static void last_put(Host *host,U vp) {
    U flags=read_word(host,K(819e5b0),vp+0x58,2);
    write_word(host,K(819e5bc),vp+0x58,2,flags&~UINT64_C(0x80));
    if((flags&0x90)==0x80)boundary(host,K(819e5c8));
    convert_lock(host,vp);
    if((read_word(host,K(819e6b8),vp+0x58,2)&0x34)==0x20)boundary(host,K(819e774));
    U count=read_word(host,K(819e788),vp+0x64,4);
    if((int32_t)count<=0)boundary(host,K(819e820));
    write_word(host,K(819e798),vp+0x64,4,count-1);
    if((read_word(host,K(819e79c),vp+0x58,2)&3) && count<=2)boundary(host,K(819e7b0));
    enqueue_idle(host,vp);
}

int apfs_vnode_put_locked_reference(const mapper_bus *bus,const U x[31],U caller_return,
                                    unsigned profile,apfs_release_result *out) {
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    Host h={.bus=bus,.out=out};
    if(setjmp(h.escape))return (int)out->status;
    if(!x || x[1] || x[30]!=K(81a1b8c))boundary(&h,K(819e554));
    if(profile!=7)stop(&h,3,K(819e554),profile,0);
    U vp=x[0];
    (void)vnode_call(&h,K(819e57c),K(8090af4),0);
    U count=read_word(&h,K(819e584),vp+0x64,4);
    if((int32_t)count<1)boundary(&h,K(819e800));
    (void)mrs(&h,K(819e59c),UINT64_C(0xd538d097));
    U use=read_word(&h,K(819e5a0),vp+0x60,4);
    if((int32_t)use>0 || count>1) {
        write_word(&h,K(819e67c),vp+0x64,4,count-1);
        if((read_word(&h,K(819e680),vp+0x58,2)&3) && count<=2)boundary(&h,K(819e748));
    }else{
        last_put(&h,vp);
    }
    (void)vnode_call(&h,K(81a1b94),K(819e1b4),vp);
    out->returned=1;
    out->stop=caller_return;
    return 0;
}

int apfs_empty_put_reference(const mapper_bus *bus,const U x[31],unsigned profile,
                             apfs_release_result *out) {
    return apfs_vnode_put_locked_reference(bus,x,K(a742cbc),profile,out);
}

int apfs_empty_vnode_reference(const mapper_bus *bus,const U x[31],U sp,
                               unsigned profile,apfs_release_result *out) {
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    Host h={.bus=bus,.out=out};
    if(setjmp(h.escape))return (int)out->status;
    if(!x)boundary(&h,K(a708df4));
    if(profile!=7)stop(&h,3,K(a708df4),profile,0);
    write_word(&h,K(81a9140),sp+0x38,8,0);
    run(&h,sp);
    return (int)out->status;
}

int apfs_empty_vnode_live_reference(const mapper_bus *bus,U x[31],U sp,apfs_release_result *out){
    if(!out || !x)return 4;
    memset(out,0,sizeof(*out));
    Host h={.bus=bus,.out=out};
    if(setjmp(h.escape))return (int)out->status;
    write_word(&h,K(81a9140),sp+0x38,8,0);
    /* vnode_create_empty tail-branches into the same VFS prologue later
     * used by vnode_initialize, but with the outer APFS frame still live. */
    for(unsigned i=0;i<5;i++){
        U pc=K(81a3514)+i*4,base=sp-0x60+i*16;
        write_word(&h,pc,base,8,x[28-2*i]);
        write_word(&h,pc,base+8,8,x[27-2*i]);
    }
    write_word(&h,K(81a3528),sp-0x10,8,x[29]);
    write_word(&h,K(81a3528),sp-8,8,K(a708dfc));
    run(&h,sp);
    out->returned=0;
    x[29]=read_word(&h,K(81a4a90),sp-0x10,8);
    x[30]=read_word(&h,K(81a4a90),sp-8,8);
    for(unsigned i=0;i<5;i++){
        U pc=K(81a4a94)+i*4,base=sp-0x20-i*16;
        x[20+2*i]=read_word(&h,pc,base,8);
        x[19+2*i]=read_word(&h,pc,base+8,8);
    }
    if(x[30]!=K(a708dfc))boundary(&h,x[30]);
    x[0]=0;
    out->returned=1;
    return 0;
}
