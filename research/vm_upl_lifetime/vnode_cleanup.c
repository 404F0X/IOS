/* vclean after VNOP_FSYNC, XNU 10063.142.1~1. The software CPU serializes
 * lock operations. Each VM object and pager is read from its actual owner. */
#include "vnode_cleanup.h"
#include "vnode_mount_associate.h"
#include "object_lock.h"
#include "object_unlock.h"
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

static _Noreturn void boundary(Host *h,U pc) {
    stop(h,4,pc,pc,0);
}

static _Noreturn void call(Host *h,U pc,U target,U ret,U mask,const U args[8]) {
    service_table_call *p=&h->out->pending;
    *p=(service_table_call){.pc=pc,.target=target,.return_pc=ret,.defined_argument_mask=mask};
    memcpy(p->arguments,args,sizeof(p->arguments));
    boundary(h,target);
}

static U rd(Host *h,U pc,U addr,unsigned n) {
    U v=0;
    if(!h->bus || !h->bus->read || !h->bus->read(h->bus->opaque,pc,addr,n,&v))
        stop(h,1,pc,addr,n);
    h->out->reads++;
    return n==8?v:v&((UINT64_C(1)<<(8*n))-1);
}

static void wr(Host *h,U pc,U addr,unsigned n,U v) {
    if(n<8)v&=(UINT64_C(1)<<(8*n))-1;
    if(!h->bus || !h->bus->write || !h->bus->write(h->bus->opaque,pc,addr,n,v))
        stop(h,2,pc,addr,n);
    h->out->writes++;
}

static void absorb(Host *h,const apfs_release_result *r) {
    h->out->reads+=r->reads;
    h->out->writes+=r->writes;
    h->out->actions+=r->actions;
    if(r->status || !r->returned) {
        h->out->pending=r->pending;
        stop(h,r->status?r->status:4,r->stop,r->missing,r->width);
    }
}

static void lock_object(Host *h,U entry,U argument,U ret) {
    upl_object_lock_result r;
    upl_object_lock_reference(h->bus,entry,argument,ret,UPL_LOCK_SERIAL_SINGLE_PE,NULL,NULL,&r);
    h->out->reads+=r.reads;
    h->out->writes+=r.writes;
    h->out->actions+=r.actions;
    if(r.status || !r.returned) {
        h->out->pending=r.pending;
        stop(h,r.status?r.status:4,r.stop,r.missing,r.width);
    }
}

static void unlock_object(Host *h,U object,U ret) {
    upl_object_unlock_result r;
    upl_object_unlock_reference(h->bus,object+8,ret,UPL_UNLOCK_SERIAL_SINGLE_PE,NULL,NULL,&r);
    h->out->reads+=r.reads;
    h->out->writes+=r.writes;
    h->out->actions+=r.actions;
    if(r.status || !r.returned) {
        h->out->pending=r.pending;
        stop(h,r.status?r.status:4,r.stop,r.missing,r.width);
    }
}

/* memory_object_lock_request and the small-resident-set path of
 * memory_object_update for UBC_PUSHALL|UBC_INVALIDATE|UBC_SYNC. */
static void sync_range(Host *h,U object,U length) {
    lock_object(h,K(80e9f58),object,K(80bbb28));
    U paging=rd(h,K(80bbb28),object+0x74,2);
    wr(h,K(80bbb30),object+0x74,2,paging+1);
    if(paging==UINT16_MAX)boundary(h,K(80bbc4c));
    (void)rd(h,K(80bbb5c),object+0x60,8);
    U guard=rd(h,K(80bbcd4),K(ab4d000),8);
    U resident=rd(h,K(80bc26c),object+0x2c,4);
    if(resident>=0x8000 || (length>>14)<=(resident>>6))boundary(h,K(80bc2a8));
    U packed=rd(h,K(80bc284),object,4);
    if(packed&0x80000000)boundary(h,K(80bc84c));
    U first=packed?K(0)|(packed<<6):0;
    if(first!=object)boundary(h,K(80bc868));
    if(rd(h,K(80bc204),K(ab4d000),8)!=guard)boundary(h,K(80bcb98));

    paging=rd(h,K(80bbb90),object+0x74,2);
    if(!paging)boundary(h,K(80bbc6c));
    wr(h,K(80bbb9c),object+0x74,2,paging-1);
    if(paging==1) {
        U flags=rd(h,K(80bbba8),object+0x7c,4);
        if(flags&0x20)call(h,K(80bbbbc),K(8047c54),K(80bbbc0),7,(U[8]){object+5});
        flags&=~UINT64_C(0x20);
        wr(h,K(80bbbc8),object+0x7c,4,flags);
        if(!rd(h,K(80bbbcc),object+0x78,4)) {
            if(flags&4)call(h,K(80bbbe4),K(8047c54),K(80bbbe8),7,(U[8]){object+2});
            wr(h,K(80bbbf0),object+0x7c,4,flags&~UINT64_C(4));
        }
    }
    unlock_object(h,object,K(80bbbfc));
}

/* The caller passes [0, size), no residual pointer and flags 0xe.
 * A zero-length interval returns before looking up the control object. */
static U msync_file(Host *h,U vp,U size,U sp) {
    wr(h,K(84afb44),sp-0x14,4,0);
    if(!vp || rd(h,K(84afb54),vp+0x70,2)!=1)return 22;
    U ubc=rd(h,K(84afb60),vp+0x78,8);
    if(!ubc)return 22;
    if((int64_t)size<=0)return 0;
    U bytes=(size+0x3fff)&~UINT64_C(0x3fff);
    U control=rd(h,K(84afbc8),ubc+8,8);
    if(control)sync_range(h,control,bytes);
    U error=rd(h,K(84afbe0),sp-0x14,4);
    return !control && !error?22:error;
}

static void destroy_named(Host *h,U object,U reason,U sp) {
    if(rd(h,K(80ebc2c),K(ab5d048),8)==object)boundary(h,K(80ebc38));
    lock_object(h,K(802dc10),object+8,K(80ebc98));
    U flags=rd(h,reason?K(80ebc9c):K(80ebca8),object+0x7c,4);
    if(reason)flags=(flags&~UINT64_C(0x18000000))|((reason&3)<<27);
    wr(h,K(80ebcb8),object+0x7c,4,flags&0xffbffbff);
    U pager=rd(h,K(80ebcbc),object+0x50,8);
    wr(h,K(80ebcc0),object+0x50,8,0);
    if(pager)wr(h,K(80ebcc8),object+0x68,8,0);
    if(rd(h,K(80ebcf4),object+0x74,2) || rd(h,K(80ebcfc),object+0x78,4)) {
        flags=rd(h,K(80ebcd4),object+0x7c,4);
        wr(h,K(80ebcdc),object+0x7c,4,flags|4);
        call(h,K(80ebcf0),K(802ede0),K(80ebcf4),15,(U[8]){object+8,16,object+2,0});
    }
    unlock_object(h,object,K(80ebd0c));
    if(!pager)return;
    U ops=rd(h,K(80ebd10),pager+8,8);
    U terminate=rd(h,K(80ebd14),ops+0x18,8);
    /* The registered vnode_pager_terminate at 80AAC88 returns zero. */
    if(terminate!=K(80aac88))
        call(h,K(80ebd20),terminate,K(80ebd24),1,(U[8]){pager});
    ops=rd(h,K(80ebd24),pager+8,8);
    U drop=rd(h,K(80ebd28),ops+8,8);
    if(drop!=K(80aacfc))call(h,K(80ebd34),drop,K(80ebd38),1,(U[8]){pager});
    apfs_release_result r;
    vnode_pager_drop_reference(h->bus,pager,sp-0x30,K(80ebd38),&r);
    absorb(h,&r);
    call(h,K(80ebd3c),K(80e7f84),K(80ebd40),1,(U[8]){object});
}

/* lck_rw_destroy and the non-dynamic VM object lock group. */
static void destroy_lock(Host *h,U lock) {
    U tag=rd(h,K(802d4a0),lock,4);
    if((tag>>24)!=0x33)boundary(h,K(802d500));
    U state=rd(h,K(802d4b8),lock+8,4);
    if(state==0xdddddead)boundary(h,K(802d500));
    if((state&0xcffff) || rd(h,K(802d4d0),lock+12,4))boundary(h,K(802d520));
    wr(h,K(802d4dc),lock,4,tag&0xffffff);
    wr(h,K(802d4e0),lock+8,4,0xdddddead);
    U count=rd(h,K(802b80c),K(ab410e8),4);
    wr(h,K(802b80c),K(ab410e8),4,count-1);
    if(rd(h,K(802b810),K(ab410d8),4)&0x80000000)boundary(h,K(802b818));
}

static void reap_external(Host *h,U object,const upl_context_free_cpu *cpu) {
    U reaps=rd(h,K(80e7c18),K(ab5cfbc),4);
    wr(h,K(80e7c20),K(ab5cfbc),4,reaps+1);
    if(rd(h,K(80e7c24),object+0x7c,4)&0x800)boundary(h,K(80e7c2c));
    U pager=rd(h,K(80e7c60),object+0x50,8);
    wr(h,K(80e7c64),object+0x50,8,0);
    if(pager)boundary(h,K(80e7c6c));
    U refs=rd(h,K(80e7c70),object+0x28,4);
    wr(h,K(80e7c78),object+0x28,4,refs-1);
    U flags=rd(h,K(80e7c7c),object+0x7c,4);
    if(flags&0x800)boundary(h,K(80e7c84));
    if(flags&0x2000)boundary(h,K(80e7da0));
    if(rd(h,K(80e7cf8),object+0x2c,4))
        call(h,K(80e7d08),K(80e9118),K(80e7d0c),3,(U[8]){object,0});
    flags=rd(h,K(80e7e4c),object+0x7c,4)&~UINT64_C(0x200000);
    wr(h,K(80e7e54),object+0x7c,4,flags);
    U paging=rd(h,K(80e7e58),object+0x74,2);
    wr(h,K(80e7e60),object+0x74,2,paging+1);
    if(paging==UINT16_MAX)boundary(h,K(80e7f54));
    wr(h,K(80e7e68),object+0x74,2,paging);
    if(!paging) {
        if(flags&0x20)call(h,K(80e7e80),K(8047c54),K(80e7e84),7,(U[8]){object+5});
        flags&=~UINT64_C(0x20);
        wr(h,K(80e7e8c),object+0x7c,4,flags);
        if(!rd(h,K(80e7e90),object+0x78,4)) {
            if(flags&4)call(h,K(80e7ea8),K(8047c54),K(80e7eac),7,(U[8]){object+2});
            wr(h,K(80e7eb4),object+0x7c,4,flags&~UINT64_C(4));
        }
    }
    unlock_object(h,object,K(80e7ec4));
    wr(h,K(80e7ec4),object+0x48,8,0);
    destroy_lock(h,object+8);
    U saved[31]={[19]=object,[30]=K(80e90a8)};
    apfs_release_result release;
    apfs_release_reference(h->bus,K(80e7ed8),saved,0,7,cpu,&release);
    absorb(h,&release);
}

/* vm_object_deallocate -> vm_object_terminate, last external reference.
 * The refcount stays at one until the reaper owns the object. */
static void last_reference(Host *h,U object,const upl_context_free_cpu *cpu) {
    if(!object) return;
    if(object==K(abe9b40)||object==K(abe9940)||object==K(abe9a40))
        boundary(h,K(80e7fd4));
    U refs=rd(h,K(80e8080),object+0x28,4);
    if(refs==2)boundary(h,K(80e8098));
    if((int32_t)refs>2)boundary(h,K(80e80b8));
    if(rd(h,K(80e81bc),K(ab5d048),8)==object)boundary(h,K(80e81c8));
    lock_object(h,K(802dc10),object+8,K(80e8218));
    refs=rd(h,K(80e8218),object+0x28,4);
    if(refs==2)boundary(h,K(80e8224));
    if((int32_t)refs>1)boundary(h,K(80e8398));
    U flags=rd(h,K(80e8320),object+0x7c,4);
    if(flags&0x200000)boundary(h,K(80e83c0));
    if((flags&0xc0)==0x40)boundary(h,K(80e8334));
    U shadow=(flags&0x2000)?0:rd(h,K(80e8368),object+0x48,8);
    flags=rd(h,K(80e8e38),object+0x7c,4);
    if((flags&0x2c00)==0x400)boundary(h,K(80e8e4c));
    refs=rd(h,K(80e8e78),object+0x28,4);
    if(flags&0x200000)boundary(h,K(80e9074));
    if(refs!=1)boundary(h,K(80e9080));
    wr(h,K(80e8e90),object+0x7c,4,(flags&~UINT64_C(0x4000))|0x200000);
    if(!(flags&0x800) && rd(h,K(80e8e98),object+0x80,8) &&
       rd(h,K(80e8ea0),object+0x88,8))boundary(h,K(80e8ea8));
    if(rd(h,K(80e8f3c),object+0x48,8))boundary(h,K(80e8f44));
    if(rd(h,K(80e8fd4),object+0x74,2) || rd(h,K(80e8fdc),object+0x78,4))
        boundary(h,K(80e8fe4));
    reap_external(h,object,cpu);
    if(shadow)boundary(h,K(80e81b4));
}

int vnode_object_deallocate_reference(const mapper_bus *bus,U object,U sp,U ret,
                                      const upl_context_free_cpu *cpu,apfs_release_result *out) {
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    Host h={.bus=bus,.out=out};
    if(setjmp(h.escape))return (int)out->status;
    last_reference(&h,object,cpu);
    if(ret!=K(80ebd40))boundary(&h,ret);
    out->stop=rd(&h,K(80ebd44),sp+0x28,8);
    out->returned=1;
    return 0;
}

static void clean(Host *h,const U x[31],U sp) {
    U vp=x[20];
    apfs_release_result invalidated;
    vnode_invalidate_reference(h->bus,vp,(uint32_t)x[28]?1:5,sp,K(819fae0),&invalidated);
    absorb(h,&invalidated);
    if(rd(h,K(819fae0),vp+0x70,2)==1) {
        U ubc=rd(h,K(819faf0),vp+0x78,8);
        if(ubc) {
            U size=rd(h,K(819fb08),ubc+0x20,8);
            (void)msync_file(h,vp,size,sp);
        }
    }
    U local=rd(h,K(819fb20),sp+0x1c,4);
    if((local&0x80) || (uint32_t)x[28])
        call(h,K(819fb38),K(81d4224),K(819fb3c),3,(U[8]){vp,x[22]});
    if(x[27]&0x400000)boundary(h,K(819fb40));
    U mount=rd(h,K(819fbd8),x[26],8);
    U reason=mount && (rd(h,K(819fbf0),mount+0x7c,1)&4)?1:(uint32_t)x[24]<<1;
    if(rd(h,K(84afeb8),vp+0x70,2)==1) {
        U ubc=rd(h,K(84afec4),vp+0x78,8);
        if(ubc) {
            U control=rd(h,K(84afedc),ubc+8,8);
            if(control)destroy_named(h,control,reason,sp);
        }
    }
    boundary(h,K(819fc04));
}

/* insmntque removes the mount's reference with W1=0. vclean still
 * holds the vnode interlock when it installs dead_vnodeops. */
static void finish_clean(Host *h,const U x[31],U sp) {
    U vp=x[20];
    U thread=x[21];
    U token=rd(h,K(819fd70),thread+0x4a0,4);
    U old=rd(h,K(819fd78),vp+8,8);
    wr(h,K(819fd78),vp+8,8,old?old:token);
    if(old)boundary(h,K(819fe3c));
    U args[31]={[0]=vp,[19]=x[19],[20]=vp,[21]=thread,[22]=x[22],
                [29]=x[29],[30]=K(819fd90)};
    vfs_vnode_mount_associate_result mount;
    vfs_vnode_mount_associate_reference(h->bus,args,sp,K(819fd90),7,NULL,NULL,&mount);
    h->out->reads+=mount.reads;
    h->out->writes+=mount.writes;
    h->out->actions+=mount.actions;
    if(mount.status==4 && mount.pending.target==K(819e1b4) &&
       mount.pending.pc==K(81a0578) && mount.pending.arguments[1]==0){
        vfs_vnode_reference_result drop;
        vfs_vnode_drop_locked(h->bus,mount.pending.arguments[0],mount.pending.return_pc,&drop);
        h->out->reads+=drop.reads;
        h->out->writes+=drop.writes;
        h->out->actions+=drop.actions;
        if(drop.status || !drop.returned){
            h->out->pending=drop.pending;
            stop(h,drop.status?drop.status:4,drop.stop,drop.missing,drop.width);
        }
    }else if(mount.status || !mount.returned){
        h->out->pending=mount.pending;
        stop(h,mount.status?mount.status:4,mount.stop,mount.missing,mount.width);
    }
    U local=rd(h,K(819fd90),vp+0x58,2);
    wr(h,K(819fd98),vp+0x58,2,local|0x10);
    U dead_ops=rd(h,K(819fdb4),K(ab86b70),8);
    wr(h,K(819fdb8),vp+0xd0,8,dead_ops);
    wr(h,K(819fdb8),vp+0xd8,8,K(abeca18));
    wr(h,K(819fdbc),vp+0x72,2,0);
    wr(h,K(819fdc0),vp+0xe0,8,0);
    U flags=rd(h,K(819fdc4),vp+0x54,4);
    wr(h,K(819fdcc),vp+0x54,4,flags&0xfbffffff);
    if(!(rd(h,K(819fdd0),sp+0x1c,4)&4)){
        wr(h,K(819fddc),x[19],2,(local|0x10)&~UINT64_C(4));
        if(local&8)boundary(h,K(819fe04));
    }
    h->out->stop=rd(h,K(819fde4),sp+0x98,8);
    h->out->returned=1;
}

int vnode_cleanup_reference(const mapper_bus *bus,U entry,const U x[31],U sp,
                            unsigned profile,apfs_release_result *out) {
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    Host h={.bus=bus,.out=out};
    if(setjmp(h.escape))return (int)out->status;
    if(!x)boundary(&h,entry);
    if(profile!=7)stop(&h,3,entry,profile,0);
    if(entry==K(819fac4))clean(&h,x,sp);
    else if(entry==K(819fd6c))finish_clean(&h,x,sp);
    else if(entry==K(84afb34)) {
        if(x[1] || x[3] || x[4]!=14)boundary(&h,entry);
        out->value=msync_file(&h,x[0],x[2],sp);
        out->stop=x[30];
        out->returned=1;
    }else boundary(&h,entry);
    return (int)out->status;
}
