/* Readable insmntque semantics for the target's serial, uncontended mount ABI.
 * Queue corruption/contention stops retain preceding writes. Pointer tags use
 * a caller-declared sign/auth service; this file implements no hardware key.
 */
#include <stdint.h>
#include <string.h>
typedef uint64_t u64;
struct services {
    void *context;
    int (*read)(void *,u64,void *,u64);
    int (*write)(void *,u64,const void *,u64);
    int (*pointer)(void *,u64,u64,int,u64 *);
};
struct result {u64 stop_pc,mount,queue;};
struct state {struct services *s;u64 base,thread;struct result *r;};
#define TRY(op) do{int rc_=(op);if(rc_)return rc_;}while(0)
static int rd(struct state *s,u64 p,unsigned n,u64 *v) {
    uint8_t bytes[8];*v=0;TRY(s->s->read(s->s->context,p,bytes,n));
    for(unsigned i=0;i<n;i++)*v|=(u64)bytes[i]<<(i*8);
    return 0;
}
static int wr(struct state *s,u64 p,unsigned n,u64 v) {
    uint8_t bytes[8];for(unsigned i=0;i<n;i++)bytes[i]=(uint8_t)(v>>(i*8));
    return s->s->write(s->s->context,p,bytes,n);
}
static int stop(struct state *s,u64 pc) {s->r->stop_pc=s->base+pc;return 1;}
static int lock_mount(struct state *s,u64 mp,int removing) {
    u64 tid,preempt,owner;
    TRY(rd(s,s->thread+0x4a0,4,&tid));TRY(rd(s,s->thread+0x1a8,4,&preempt));
    TRY(wr(s,s->thread+0x1a8,4,(uint32_t)(preempt+1)));
    TRY(rd(s,mp+0x20,8,&owner));
    if(owner)return stop(s,removing?0x81a06b0:0x81a06d4);
    return wr(s,mp+0x20,8,tid|UINT64_C(0x30000000));
}
static int unlock_mount(struct state *s,u64 mp) {
    u64 tid,owner,preempt;
    TRY(rd(s,s->thread+0x4a0,4,&tid));TRY(rd(s,mp+0x20,8,&owner));
    if(owner!=(tid|UINT64_C(0x30000000)))return stop(s,0x802ca00);
    /* Actual spin-held uncontended mutex unlock uses a 32-bit owner store. */
    TRY(wr(s,mp+0x20,4,0));TRY(rd(s,s->thread+0x1a8,4,&preempt));
    if(!preempt)return stop(s,0x802ca88);
    TRY(wr(s,s->thread+0x1a8,4,(uint32_t)(preempt-1)));
    return preempt==1?stop(s,0x802ca8c):0;
}
static int remove_old(struct state *s,u64 vp,u64 mp) {
    u64 flags,count,next,previous=0;
    TRY(rd(s,vp+0x58,2,&flags));if(!(flags&0x4000))return stop(s,0x81a0768);
    TRY(wr(s,vp+0x58,2,flags&~UINT64_C(0x4000)));
    TRY(lock_mount(s,mp,1));TRY(rd(s,mp+0x10,4,&count));
    count=(uint32_t)(count-1);TRY(wr(s,mp+0x10,4,count));
    if(!count){u64 lf;TRY(rd(s,mp+0x7c,1,&lf));if(lf&8)return stop(s,0x8047c54);}
    TRY(rd(s,vp+0x20,8,&next));
    if(next){TRY(rd(s,vp+0x28,8,&previous));TRY(wr(s,next+0x28,8,previous));}
    else {
        /* TAILQ_LAST follows the last link's previous pointer. The target
         * checks ordinary/new/worker lists in this exact order. */
        const unsigned heads[]={0x40,0x60,0x50};
        for(unsigned i=0;i<3;i++){
            u64 tail,last;TRY(rd(s,mp+heads[i]+8,8,&tail));
            TRY(rd(s,tail+8,8,&last));TRY(rd(s,last,8,&last));
            if(last!=vp)continue;
            TRY(rd(s,vp+0x28,8,&previous));TRY(rd(s,previous,8,&last));
            if(last!=vp)return stop(s,i==0?0x81a0738:i==1?0x81a0740:0x81a0748);
            TRY(wr(s,mp+heads[i]+8,8,previous));break;
        }
    }
    if(next){TRY(rd(s,vp+0x20,8,&next));}
    /* When no list claims a null-next vnode, the target clears its links
     * without dereferencing tqe_prev. */
    if(next||previous){TRY(rd(s,vp+0x28,8,&previous));TRY(wr(s,previous,8,next));}
    TRY(wr(s,vp+0x20,8,0));TRY(wr(s,vp+0x28,8,0));TRY(unlock_mount(s,mp));
    TRY(rd(s,vp+0xb4,4,&count));TRY(wr(s,vp+0xb4,4,(uint32_t)(count-1)));
    return count?0:stop(s,0x819e1b4);
}
int vfs_insmntque(struct services *services,u64 base,u64 thread,u64 vp,u64 requested,
                 struct result *result) {
    memset(result,0,sizeof(*result));struct state s={services,base,thread,result};
    u64 old,mp=0,modifier=((vp+0xd8)&UINT64_C(0xffffffffffff))|UINT64_C(0xd6ef000000000000);
    TRY(rd(&s,vp+0xd8,8,&old));
    if(old){
        TRY(services->pointer(services->context,old,modifier,1,&mp));
        if(mp&&mp!=base+0xabeca18){result->mount=mp;return remove_old(&s,vp,mp);}
    }
    if(!requested)return wr(&s,vp+0xd8,8,0);
    u64 signed_pointer;TRY(services->pointer(services->context,requested,modifier,0,&signed_pointer));
    TRY(wr(&s,vp+0xd8,8,signed_pointer));result->mount=requested;
    if(!signed_pointer)return 0;
    TRY(lock_mount(&s,requested,0));u64 next,previous,flags,lf,head,count;
    TRY(rd(&s,vp+0x20,8,&next));
    if(next){TRY(rd(&s,vp+0x28,8,&previous));if(previous)return stop(&s,0x81a07e0);}
    TRY(rd(&s,requested+0x7c,1,&lf));head=requested+((lf&0x10)?0x60:0x40);result->queue=head;
    TRY(rd(&s,head,8,&next));
    if(next){
        TRY(rd(&s,next+0x28,8,&previous));
        if(previous!=head)return stop(&s,(lf&0x10)?0x81a0718:0x81a04b4);
        TRY(wr(&s,vp+0x20,8,next));TRY(wr(&s,next+0x28,8,vp+0x20));
    } else {TRY(wr(&s,vp+0x20,8,0));TRY(wr(&s,head+8,8,vp+0x20));}
    TRY(wr(&s,head,8,vp));TRY(wr(&s,vp+0x28,8,head));
    TRY(rd(&s,vp+0x58,2,&flags));if(flags&0x4000)return stop(&s,0x81a0784);
    TRY(rd(&s,vp+0xb4,4,&count));TRY(wr(&s,vp+0xb4,4,(uint32_t)(count+1)));
    if(count==INT32_MAX)return stop(&s,0x81a07a0);
    TRY(wr(&s,vp+0x58,2,flags|0x4000));TRY(rd(&s,requested+0x10,4,&count));
    TRY(wr(&s,requested+0x10,4,(uint32_t)(count+1)));return unlock_mount(&s,requested);
}
