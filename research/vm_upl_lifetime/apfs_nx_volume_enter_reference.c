/* Hand-written normal cached-volume apfs_mount, 21G93 A7C7E84..A7C8468.
 * The upstream VFS mode-2 choice is already represented by the entry ABI.
 * This finite model has no optional arguments, an uncontended volume mutex,
 * APSB fs_flags bit 0 set with no root tree, and no queued notices.  It stops
 * after the successful return and an immediate EBUSY return on the same state.
 * Calendar policy: zero epoch/offset, no adjustment; clock.c:243-247,
 * 509-558,1109-1120. CNTVCTSS, CPU offset and frequency are input state.
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <limits.h>

typedef int (*read_memory)(void *,uint64_t,void *,size_t);
typedef int (*write_memory)(void *,uint64_t,const void *,size_t);
typedef void (*phase_event)(void *,unsigned,const uint64_t *);

struct volume_enter_input {
    uint64_t nx,oid,options,output,sp,thread,counter,frequency_address;
};
struct volume_enter_output {
    uint64_t volume,apsb,reference_word,reference_before,reference_held;
    uint64_t ticks,seconds,nanoseconds,stamp,first_errno,retry_errno;
};
struct model {
    const struct volume_enter_input *in;
    struct volume_enter_output *out;
    read_memory read; write_memory write; phase_event event; void *context;
};
static int get(struct model *m,uint64_t a,size_t n,uint64_t *v)
{
    unsigned char b[8];
    if(n>8 || !m->read(m->context,a,b,n))return 14;
    *v=0;for(size_t j=0;j<n;++j)*v|=(uint64_t)b[j]<<(8*j);
    return 0;
}
static int put(struct model *m,uint64_t a,size_t n,uint64_t v)
{
    unsigned char b[8];for(size_t j=0;j<n;++j)b[j]=(unsigned char)(v>>(8*j));
    return m->write(m->context,a,b,n)?0:14;
}
#define GET(a,n,v) do{int e=get(m,(a),(n),&(v));if(e)return e;}while(0)
#define PUT(a,n,v) do{int e=put(m,(a),(n),(v));if(e)return e;}while(0)
#define REQUIRE(c) do{if(!(c))return 95;}while(0)

static void emit(struct model *m,unsigned phase,uint64_t result,uint64_t sp)
{
    const uint64_t args[4]={result,sp,m->out->volume,m->in->output};
    m->event(m->context,phase,args);
}
static int mutex(struct model *m,uint64_t address,int acquire)
{
    uint64_t owner,tid;
    GET(m->in->thread+0x4a0,4,tid);GET(address+8,8,owner);
    REQUIRE(tid && owner==(acquire?0:tid));
    /* lck_mtx_lock's uncontended 64-bit owner CAS; unlock clears low 32 bits. */
    PUT(address+8,acquire?8:4,acquire?tid:0);
    return 0;
}
static int clock_ns(struct model *m)
{
    uint64_t cpu,offset,hz,remainder,scale,fraction,seconds=0;
    GET(m->in->thread+0x1a0,8,cpu);GET(cpu+0x50,8,offset);
    GET(m->in->frequency_address,4,hz);REQUIRE(hz==24000000);
    m->out->ticks=m->in->counter+offset;remainder=m->out->ticks;
    /* Keep scale_delta's strict > at exactly one second. */
    if(remainder>hz){seconds=remainder/hz;remainder%=hz;}
    scale=((UINT64_C(1)<<63)/hz)*2;
    fraction=remainder*scale;
    m->out->seconds=seconds;
    m->out->nanoseconds=((fraction>>32)*UINT64_C(1000000000))>>32;
    REQUIRE(seconds<=(INT64_MAX-m->out->nanoseconds)/UINT64_C(1000000000));
    m->out->stamp=seconds*UINT64_C(1000000000)+m->out->nanoseconds;
    REQUIRE(m->out->stamp); /* otherwise the immediate-repeat branch differs */
    return 0;
}
static int cache_hit(struct model *m,uint64_t cache)
{
    uint64_t count;
    /* A7F74B0..74D0: ordinary successful lookup and cached-hit counters. */
    GET(cache+0x428,8,count);PUT(cache+0x428,8,count+1);
    GET(cache+0x430,8,count);PUT(cache+0x430,8,count+1);
    return 0;
}
static int execute(struct model *m)
{
    const struct volume_enter_input *in=m->in;
    struct volume_enter_output *out=m->out;
    const uint64_t hold=UINT64_C(1)<<40;
    uint64_t nxheader,cache,table,mask,volume,oid,header,ref,v,flags,fsflags;
    REQUIRE(!in->options && in->sp>=0x90);
    GET(in->nx+0xc0,8,nxheader);GET(nxheader+0xb8,8,oid);
    REQUIRE(in->oid==oid && oid==1026);
    GET(in->nx+0xd0,8,cache);GET(cache+0x2b8,8,table);GET(cache+0x2b4,4,mask);
    GET(table+(oid&mask)*8,8,volume);
    for(unsigned n=0;;++n){
        REQUIRE(volume && n<1024);GET(volume+0x70,8,v);
        if(v==oid)break;
        GET(volume+0x48,8,volume); /* cached hash-chain next */
    }
    GET(volume+0x80,8,v);REQUIRE(v==65537);
    GET(volume+0xc0,8,header);GET(header+8,8,v);REQUIRE(v==oid);
    GET(volume+0x18,8,ref);GET(ref,8,out->reference_before);
    out->volume=volume;out->apsb=header;out->reference_word=ref;
    REQUIRE(out->reference_before<=UINT64_MAX-hold);
    GET(volume+0x148,8,v);REQUIRE(!v);GET(volume+0x21c0,8,v);REQUIRE(!v);
    GET(volume+0x138,8,v);REQUIRE(!v); /* no parent/snapshot volume */
    GET(volume+0x120,8,flags);REQUIRE(!(flags&UINT64_C(0x100200004820)));
    GET(volume+0x35c,4,v);REQUIRE(!v);
    GET(header+0x108,8,fsflags);REQUIRE((fsflags&0x109)==1);
    GET(header+0x38,8,v);REQUIRE(!(v&(UINT64_C(0x10)|UINT64_C(0x100))));
    GET(header+0x3d0,8,v);REQUIRE(!v);
    GET(volume+0x2260,1,v);REQUIRE(!v); /* notice queue is empty */

    PUT(in->output,8,0);
    out->reference_held=out->reference_before+hold;
    PUT(ref,8,out->reference_held);
    {int e=cache_hit(m,cache);if(e)return e;}
    emit(m,1,0,in->sp-0x90); /* A7C7EF4: cached lookup returned */
    {int e=mutex(m,volume+0x1f58,1);if(e)return e;}
    {int e=clock_ns(m);if(e)return e;}
    emit(m,2,out->stamp,in->sp-0x90); /* A7C8024: X0 not stored yet */
    PUT(volume+0x148,8,out->stamp);
    PUT(volume+0x120,8,flags|0x20);
    {int e=mutex(m,volume+0x1f58,0);if(e)return e;}
    /* A6F8178 takes/releases +2248 and returns zero for the empty queue.
     * A7CC41C derives mode zero from APSB fs_flags&0x109 == 1.
     * A7CC5E4 returns false: header+39 bit0 is clear. */
    GET(header+0x100,8,v);PUT(volume+0x140,8,v);
    GET(header+0xb0,8,v);PUT(volume+0x150,8,v);
    PUT(volume+0xd8,8,header+0x2c0);
    GET(volume+0x18c,4,v);PUT(volume+0x18c,4,v|1);
    {int e=mutex(m,volume+0x1f58,1);if(e)return e;}
    GET(volume+0x120,8,flags);PUT(volume+0x120,8,flags&~UINT64_C(0x200));
    {int e=mutex(m,volume+0x1f58,0);if(e)return e;}
    PUT(in->output,8,volume);out->first_errno=0;
    emit(m,3,0,in->sp); /* A780BB0 */
    emit(m,4,0,in->sp); /* second A7C7E84, prior output still published */
    PUT(in->output,8,0);
    GET(ref,8,v);REQUIRE(v<=UINT64_MAX-hold);PUT(ref,8,v+hold);
    {int e=cache_hit(m,cache);if(e)return e;}
    {int e=mutex(m,volume+0x1f58,1);if(e)return e;}
    GET(volume+0x148,8,v);REQUIRE(v);GET(volume+0x21c0,8,v);REQUIRE(!v);
    {int e=mutex(m,volume+0x1f58,0);if(e)return e;}
    GET(ref,8,v);PUT(ref,8,v-hold); /* release just the second lookup ref */
    out->retry_errno=16;emit(m,5,16,in->sp);
    return 0;
}
int apfs_nx_volume_enter_reference(const struct volume_enter_input *in,
    read_memory read,write_memory write,phase_event event,void *context,
    struct volume_enter_output *out)
{
    if(!in||!read||!write||!event||!out)return 22;
    memset(out,0,sizeof(*out));
    struct model m={in,out,read,write,event,context};return execute(&m);
}
