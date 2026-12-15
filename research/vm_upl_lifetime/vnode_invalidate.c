/* 21G93 buf_invalidateblks (818523C), ordinary VFS buffer lists.
 * The caller passes entry SP; X2/X3 are zero. Private saved registers and
 * PAC are omitted. The iteration head is materialized because b_vnbufs
 * briefly points into it. buf_brelse and other VNOP_BWRITE targets remain
 * pending; the actual 81C5FE8 EOPNOTSUPP stub returns and scanning continues. */
#include "vnode_cleanup.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct { const mapper_bus *bus; apfs_release_result *out; jmp_buf escape; } Host;

static _Noreturn void stop(Host *h,unsigned status,U pc,U address,U width) {
    h->out->status=status; h->out->stop=pc;
    h->out->missing=address; h->out->width=width;
    longjmp(h->escape,1);
}
static U rd(Host *h,U pc,U a,unsigned n) {
    U v=0;
    if(!h->bus || !h->bus->read || !h->bus->read(h->bus->opaque,pc,a,n,&v))
        stop(h,1,pc,a,n);
    h->out->reads++;
    return n==8?v:v&((UINT64_C(1)<<(n*8))-1);
}
static void wr(Host *h,U pc,U a,unsigned n,U v) {
    if(n<8)v&=(UINT64_C(1)<<(n*8))-1;
    if(!h->bus || !h->bus->write || !h->bus->write(h->bus->opaque,pc,a,n,v))
        stop(h,2,pc,a,n);
    h->out->writes++;
}
static U thread(Host *h) {
    U v=0;
    if(!h->bus || !h->bus->action ||
       !h->bus->action(h->bus->opaque,8,K(818528c),UINT64_C(0xd538d094),&v))
        stop(h,3,K(818528c),UINT64_C(0xd538d094),0);
    h->out->actions++; return v;
}
static _Noreturn void call(Host *h,U pc,U target,U ret,U mask,
                           U a0,U a1,U a2,U a3,U a4,U a5) {
    h->out->pending=(service_table_call){.pc=pc,.target=target,.return_pc=ret,
        .defined_argument_mask=mask,.arguments={a0,a1,a2,a3,a4,a5,0,0}};
    stop(h,4,target,target,0);
}
static void remfree(Host *h,U bp) {
    int32_t q=(int32_t)rd(h,K(8182e60),bp+0x48,4);
    if(q==-1) {
        if(rd(h,K(8182ea0),bp+0xe0,4))return;
        call(h,K(8182ec4),K(872d078),K(8182ec8),1,K(7061555),0,0,0,0,0);
    }
    U next=rd(h,K(8182e70),bp+0x20,8),prev;
    if(next) {
        if(rd(h,K(8182e78),next+0x28,8)!=bp+0x20)
            stop(h,4,K(8182f58),K(8182f58),0);
        prev=rd(h,K(8182e88),bp+0x28,8);
        if(rd(h,K(8182e8c),prev,8)!=bp)
            stop(h,4,K(8182f38),K(8182f38),0);
        wr(h,K(8182e98),next+0x28,8,prev);
    } else {
        U tail=K(abec330)+(U)((int64_t)q*16)+8;
        if(rd(h,K(8182ed4),tail,8)!=bp+0x20)
            stop(h,4,K(8182f78),K(8182f78),0);
        prev=rd(h,K(8182ee4),bp+0x28,8);
        if(rd(h,K(8182ee8),prev,8)!=bp)
            stop(h,4,K(8182f38),K(8182f38),0);
        wr(h,K(8182ef4),tail,8,prev);
    }
    next=rd(h,K(8182ef8),bp+0x20,8);
    prev=rd(h,K(8182efc),bp+0x28,8);
    wr(h,K(8182f00),prev,8,next);
    if(q==5) {
        U n=rd(h,K(8182f10),K(ab825c8),4);
        wr(h,K(8182f18),K(ab825c8),4,n-1);
    }
    wr(h,K(8182f20),bp+0x48,4,UINT32_MAX);
    wr(h,K(8182f24),bp+0x30,4,0);
    wr(h,K(8182f28),bp+0x20,8,0);
}
static U acquire(Host *h,U bp,U flags,U frame) {
    U f=rd(h,K(818581c),bp+0x4c,4);
    if((f&0x10)?!(flags&8):!(flags&4)) {
        U local=rd(h,K(8185834),bp+0x50,4);
        if(local&1) {
            local=rd(h,K(8185870),bp+0x50,4);
            wr(h,K(8185878),bp+0x50,4,local|2);
            /* slptimeo=0 produces an explicit {0,0} timespec. */
            U ts=frame-0x30;
            wr(h,K(81858b0),ts,8,0); wr(h,K(81858b0),ts+8,8,0);
            call(h,K(81858d4),K(847121c),K(81858d8),31,
                 bp,K(abec310),0x11,K(70615f4),ts,0);
        }
        if(flags&2)remfree(h,bp);
        local=rd(h,K(818584c),bp+0x50,4);
        wr(h,K(8185854),bp+0x50,4,local|1);
        U n=rd(h,K(818585c),K(abec390),4);
        wr(h,K(8185864),K(abec390),4,n+1);
        return 0;
    }
    return 11;
}
/* Detach the first buffer from the temporary list and reinsert it at
 * the vnode head. The PC sequence differs between clean and dirty scans. */
static void reinsert(Host *h,U bp,U head,int dirty) {
    U p=dirty?K(818554c):K(818535c);
    U next=rd(h,p,bp+0x10,8),prev;
    if(next) {
        if(rd(h,p+8,next+0x18,8)!=bp+0x10)stop(h,4,p+0x30,p+0x30,0);
        prev=rd(h,p+0x14,bp+0x18,8);
        if(rd(h,p+0x18,prev,8)!=bp)stop(h,4,p+0x1c,p+0x1c,0);
        wr(h,p+0x24,next+0x18,8,prev);
        next=rd(h,p+0x28,bp+0x10,8); prev=rd(h,p+0x28,bp+0x18,8);
    } else {
        prev=rd(h,p+0x30,bp+0x18,8);
        if(rd(h,p+0x34,prev,8)!=bp)stop(h,4,p+0x38,p+0x38,0);
    }
    U q=dirty?K(8185590):K(81853a0);
    wr(h,q,prev,8,next);
    next=rd(h,q+4,head,8);
    if(next) {
        if(rd(h,q+12,next+0x18,8)!=head)stop(h,4,q+20,q+20,0);
        wr(h,q+24,bp+0x10,8,next);
        next=rd(h,q+28,head,8);
        wr(h,q+32,next+0x18,8,bp+0x10);
    } else wr(h,q+40,bp+0x10,8,0);
    wr(h,q+44,head,8,bp); wr(h,q+48,bp+0x18,8,head);
}
/* buf_itercomplete restores any unconsumed local buffers before releasing
 * the vnode iterator bit. The ordinary single-buffer path has an empty head. */
static void itercomplete(Host *h,U vp,U slot,int dirty,U ret) {
    U head=vp+(dirty?0x88:0x80);
    for(;;) {
        U bp=rd(h,K(8185128),slot,8);
        if(!bp)break;
        U next=rd(h,K(8185134),bp+0x10,8),prev;
        if(next) {
            if(rd(h,K(818513c),next+0x18,8)!=bp+0x10)
                stop(h,4,K(81851fc),K(81851fc),0);
            prev=rd(h,K(8185148),bp+0x18,8);
            if(rd(h,K(818514c),prev,8)!=bp)
                stop(h,4,K(81851dc),K(81851dc),0);
            wr(h,K(8185158),next+0x18,8,prev);
            next=rd(h,K(818515c),bp+0x10,8);
            prev=rd(h,K(818515c),bp+0x18,8);
        } else {
            prev=rd(h,K(8185164),bp+0x18,8);
            if(rd(h,K(8185168),prev,8)!=bp)
                stop(h,4,K(81851dc),K(81851dc),0);
        }
        wr(h,K(8185178),prev,8,next);
        next=rd(h,K(818517c),head,8);
        if(next) {
            if(rd(h,K(8185184),next+0x18,8)!=head)
                stop(h,4,K(818521c),K(818521c),0);
            wr(h,K(8185190),bp+0x10,8,next);
            next=rd(h,K(8185194),head,8);
            wr(h,K(8185198),next+0x18,8,bp+0x10);
        } else wr(h,K(818511c),bp+0x10,8,0);
        wr(h,K(8185120),head,8,bp);
        wr(h,K(8185124),bp+0x18,8,head);
    }
    U flags=rd(h,K(81851a0),vp+0x5a,1);
    wr(h,K(81851a8),vp+0x5a,1,flags&~UINT64_C(1));
    if(flags&2) {
        wr(h,K(81851c0),vp+0x5a,1,flags&~UINT64_C(3));
        call(h,K(81851d8),K(8047c54),ret,7,vp+0x5a,0,0,0,0,0);
    }
}
static void run(Host *h,U vp,U flags,U sp,U ret) {
    U frame=sp-0xb0,slot=frame+0x38;
    wr(h,K(8185270),slot,8,0);
    U bp=rd(h,K(8185278),vp+0x80,8);
    if(!bp && !rd(h,K(8185280),vp+0x88,8)) {
        h->out->returned=1; h->out->stop=ret; return;
    }
    U th=thread(h),token=rd(h,K(8185290),th+0x4a0,4);
    U owner=rd(h,K(818529c),K(abec318),8);
    wr(h,K(818529c),K(abec318),8,owner?owner:token);
    if(owner)call(h,K(81857ec),K(802bd98),K(81857f0),7,K(abec310),th,0,0,0,0);
scan:
    bp=rd(h,K(81852cc),vp+0x80,8);
    if(!bp && !rd(h,K(81852d4),vp+0x88,8))goto unlock;
    U iter=rd(h,K(81852dc),vp+0x5a,1);
    if(iter&1) {
        wr(h,K(81852f8),vp+0x5a,1,iter|2);
        call(h,K(8185314),K(8470b88),K(8185318),63,
             vp+0x5a,0,K(70613b0),0,0,K(abec310));
    }
    int dirty=0;
    if(!bp) {
        wr(h,K(81854bc),slot,8,0);
        bp=rd(h,K(8185500),vp+0x88,8);
        if(!bp) { wr(h,K(81856e0),slot,8,0); goto unlock; }
        dirty=1;
    }
    U head=vp+(dirty?0x88:0x80);
    wr(h,dirty?K(818550c):K(8185330),vp+0x5a,1,iter|1);
    wr(h,dirty?K(8185510):K(8185334),slot,8,bp);
    wr(h,dirty?K(8185518):K(818533c),bp+0x18,8,slot);
    wr(h,dirty?K(818551c):K(8185340),head,8,0);
process:
    reinsert(h,bp,head,dirty);
    if(flags&2) {
        U logical=rd(h,dirty?K(81855c8):K(81853d8),bp+0x70,8);
        if((int64_t)logical<0)stop(h,4,dirty?K(8185540):K(8185350),0,0);
        if(rd(h,dirty?K(81855d0):K(81853e0),bp+0x4c,4)&0x100)
            stop(h,4,dirty?K(8185540):K(8185350),0,0);
    }
    U a=acquire(h,bp,(flags&4)?2:10,frame);
    if(a)stop(h,4,dirty?K(8185540):K(8185350),0,0);
    token=rd(h,dirty?K(81855f4):K(8185420),th+0x4a0,4);
    U pc=dirty?K(8185604):K(8185430);
    owner=rd(h,pc,K(abec318),4);
    wr(h,pc,K(abec318),4,owner==token?0:owner);
    if(owner!=token)call(h,dirty?K(81856a4):K(8185498),K(802ca00),
                         dirty?K(81856a8):K(818549c),3,K(abec310),th,0,0,0,0);
    (void)rd(h,dirty?K(8185610):K(818543c),bp+0x4c,4);
    U f=rd(h,dirty?K(8185614):K(8185440),bp+0x4c,4);
    wr(h,dirty?K(818561c):K(8185448),bp+0x4c,4,f&~UINT64_C(0x10));
    f=rd(h,dirty?K(8185620):K(818544c),bp+0x4c,4);
    wr(h,dirty?K(8185628):K(8185454),bp+0x4c,4,f|0x40000);
    if(dirty) {
        f=rd(h,K(818562c),bp+0x4c,4);
        if((flags&1) && (f&8)) {
            U bvp=rd(h,K(8185638),bp+0x88,8),args=frame+0x40;
            wr(h,K(8185644),args,8,K(ab316a8)); wr(h,K(8185644),args+8,8,bp);
            U ops=rd(h,K(8185648),bvp+0xd0,8);
            int64_t ordinal=(int32_t)rd(h,K(8185650),K(ab316a8),4);
            U target=rd(h,K(8185654),ops+(U)(ordinal*8),8);
            if(target!=K(81c5fe8))
                call(h,K(8185660),target,K(8185664),1,args,0,0,0,0,0);
            /* 81C5FE8: BTI C; MOV W0,#45; RET. vclean ignores this error. */
            goto bwrite_return;
        }
    }
    call(h,dirty?K(818566c):K(818545c),K(818418c),
         dirty?K(8185670):K(8185460),1,bp,0,0,0,0,0);
bwrite_return:
    token=rd(h,K(8185678),th+0x4a0,4);
    owner=rd(h,K(8185684),K(abec318),8);
    wr(h,K(8185684),K(abec318),8,owner?owner:token);
    if(owner)call(h,K(81856bc),K(802bd98),K(81856c0),7,K(abec310),th,0,0,0,0);
    /* must_rescan is incremented at 8185690 after dropping buf_mtx. */
    bp=rd(h,K(8185540),slot,8);
    if(bp)goto process;
    itercomplete(h,vp,slot,1,K(81856d8));
    goto scan;
unlock:
    token=rd(h,K(8185714),th+0x4a0,4);
    owner=rd(h,K(818571c),K(abec318),4);
    wr(h,K(818571c),K(abec318),4,owner==token?0:owner);
    if(owner!=token)call(h,K(81857fc),K(802ca00),K(8185800),3,K(abec310),th,0,0,0,0);
    h->out->returned=1; h->out->stop=ret;
}
int vnode_invalidate_reference(const mapper_bus *bus,U vnode,U flags,U sp,U ret,
                               apfs_release_result *out) {
    if(!out)return 4;
    memset(out,0,sizeof(*out)); Host h={.bus=bus,.out=out};
    if(setjmp(h.escape))return (int)out->status;
    run(&h,vnode,flags,sp,ret); return (int)out->status;
}
