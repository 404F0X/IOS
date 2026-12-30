/* Handwritten ordinary APFS asynchronous-error completion, 21G93 layouts.
 * The caller supplies all storage and symbol identities.  This data model
 * consumes one completed metadata buf and proceeds to the existing second
 * window's send entry.  It does not perform device I/O or execute KC words.
 * XNU semantics: vfs_bio.c buf_biodone(), buf_brelse(), buf_free_meta_store().
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef int (*read_memory)(void *, uint64_t, void *, size_t);
typedef int (*write_memory)(void *, uint64_t, const void *, size_t);
typedef void (*phase_event)(void *, unsigned, const uint64_t *);

struct biodone_input {
    uint64_t buffer, heap, zone_array, zone_metadata_pointer;
    uint64_t empty_queue, invalid_hash, busy_count, thread;
    uint64_t clock_counter, clock_divisors, cold_timing_policy;
};

struct biodone_output {
    uint64_t callback, device, vnode, data, block, next_block, next_source;
    uint64_t unit, zone, free_before, free_after, error, residual, transferred;
    uint64_t submission_return, phases;
};

struct model {
    const struct biodone_input *in;
    struct biodone_output out;
    read_memory read;
    write_memory write;
    phase_event event;
    void *context;
};

enum { CALLBACK=1, REMOVE=2, RELEASE=3, DETACH=4, DISK=5, WINDOW=6, SECOND=7 };
enum { B_ASYNC=2, B_NOCACHE=4, B_DELWRI=8, B_LOCKED=16, B_META=0x100,
    B_FUA=0x400, B_PASSIVE=0x800, B_DONE=0x20000, B_INVAL=0x40000,
    B_ERROR=0x80000, B_AGE=0x200000, B_FILTER=0x400000, B_CALL=0x800000,
    B_WASDIRTY=0x2000000, B_ZALLOC=0x8000000 };

static int get(struct model *m, uint64_t a, size_t n, uint64_t *v)
{
    unsigned char b[8]; size_t i;
    if (n>8 || !m->read(m->context,a,b,n)) return 14;
    *v=0; for (i=0;i<n;++i) *v|=(uint64_t)b[i]<<(8*i);
    return 0;
}
static int put(struct model *m, uint64_t a, size_t n, uint64_t v)
{
    unsigned char b[8]; size_t i;
    for (i=0;i<n;++i) b[i]=(unsigned char)(v>>(8*i));
    return m->write(m->context,a,b,n)?0:14;
}
#define GET(a,n,v) do { int e=get(m,(a),(n),&(v)); if(e)return e; } while(0)
#define PUT(a,n,v) do { int e=put(m,(a),(n),(v)); if(e)return e; } while(0)
#define REQUIRE(c) do { if(!(c))return 95; } while(0)
static void emit(struct model *m, unsigned phase, uint64_t a, uint64_t b,
    uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g)
{
    uint64_t args[8]={a,b,c,d,e,f,g,0};
    ++m->out.phases; m->event(m->context,phase,args);
}

static int return_storage(struct model *m)
{
    uint64_t table, meta, zone, size, cache, magazine, count, stats, freed;
    unsigned char zero[4096]={0};
    GET(m->in->zone_metadata_pointer,8,table);
    meta=table+((m->out.data>>14)&UINT32_MAX)*16;
    GET(meta,2,m->out.zone); m->out.zone&=0x3ff;
    zone=m->in->zone_array+192*m->out.zone;
    GET(zone+52,2,size); REQUIRE(size==m->out.unit && size==sizeof zero);
    GET(zone+0x40,8,cache); GET(cache+6,2,count); GET(cache+16,8,magazine);
    REQUIRE(count<8); /* declared software magazine inventory */
    GET(m->in->heap,8,stats); GET(stats+8,8,freed);
    if (!m->write(m->context,m->out.data,zero,sizeof zero)) return 14;
    PUT(stats+8,8,freed+size);
    PUT(cache+6,2,count+1); PUT(magazine+8*count,8,m->out.data);
    m->out.free_before=count; m->out.free_after=count+1;
    return 0;
}

static int release_header(struct model *m, uint64_t buf)
{
    uint64_t flags, next, previous, first, local_flags, busy;
    const struct biodone_input *in=m->in;
    GET(buf+0x4c,4,flags);
    flags&=~(uint64_t)(B_META|B_ZALLOC|B_DELWRI|B_LOCKED|B_AGE|B_ASYNC|B_NOCACHE|B_FUA);
    PUT(buf+0x4c,4,flags);
    /* This ordinary header is the sole clean vnode and hash member. */
    GET(buf+0x10,8,next); GET(buf+0x18,8,previous); GET(previous,8,first);
    REQUIRE(!next && first==buf);
    PUT(previous,8,next); PUT(buf+0x10,8,UINT64_C(0x87654321));
    PUT(buf+0x88,8,0);
    GET(buf,8,next); GET(buf+8,8,previous); GET(previous,8,first);
    REQUIRE(!next && first==buf);
    PUT(previous,8,next); PUT(buf,8,0);
    GET(in->invalid_hash,8,first); REQUIRE(!first);
    PUT(buf,8,first); PUT(in->invalid_hash,8,buf); PUT(buf+8,8,in->invalid_hash);
    GET(in->empty_queue,8,first); REQUIRE(!first);
    PUT(buf+0x48,4,3); /* BQ_EMPTY */
    PUT(buf+0x20,8,0); PUT(in->empty_queue+8,8,buf+0x20);
    PUT(in->empty_queue,8,buf); PUT(buf+0x28,8,in->empty_queue);
    GET(buf+0x50,4,local_flags); REQUIRE((local_flags&3)==1);
    PUT(buf+0x50,4,local_flags&~UINT64_C(3));
    GET(in->busy_count,4,busy); REQUIRE(busy);
    PUT(in->busy_count,4,busy-1);
    return 0;
}

/* Model the uncontended shared->exclusive upgrade and subsequent window
 * handoff.  Bit 22 tracks thread RW ownership; owner is the thread's ID. */
static int next_window(struct model *m)
{
    uint64_t dev=m->out.device, lock, owner, count, ro, offset, sec_div, usec_div;
    uint64_t ticks, bytes, blocks, context, source, start, pending;
    GET(m->in->thread+0x1a0,8,ro); GET(ro+0x50,8,offset);
    GET(m->in->clock_divisors,4,sec_div); GET(m->in->clock_divisors+4,4,usec_div);
    REQUIRE(sec_div && usec_div);
    ticks=m->in->clock_counter+offset;
    PUT(m->in->buffer+0x38,8,ticks/sec_div);
    PUT(m->in->buffer+0x40,4,(ticks%sec_div)/usec_div);
    GET(dev+0x40,4,lock); GET(m->in->thread+0x4a0,4,owner);
    REQUIRE((lock&0xffff)==1 && !(lock&0xc0000) && (lock&0x400000));
    lock=(lock-1)|0x40000;
    PUT(dev+0x40,4,lock); PUT(dev+0x44,4,owner);
    /* Successful asynchronous submission releases the first window even
     * though the completed buf retains errno and its full residual. */
    PUT(dev+0x70,8,0); PUT(dev+0x7c,4,0); PUT(dev+0x80,8,0); PUT(dev+0x88,1,0);
    emit(m,WINDOW,0,0,0,0,0,0,0);
    GET(m->in->thread+0x204,4,count); REQUIRE(count);
    PUT(dev+0x44,4,0); lock&=~UINT64_C(0x40000); PUT(dev+0x40,4,lock);
    PUT(m->in->thread+0x204,4,count-1);
    /* Acquire the same lock exclusively for the next existing window. */
    PUT(m->in->thread+0x204,4,count);
    lock|=0x80000; PUT(dev+0x40,4,lock); PUT(dev+0x44,4,owner);
    GET(dev+0xa4,4,bytes); GET(dev+0x98,8,start); GET(dev+0x90,8,source);
    GET(dev+0xa8,8,context); GET(dev+0x2c,4,pending);
    REQUIRE(bytes && bytes%m->out.unit==0 && !pending && source);
    blocks=bytes/m->out.unit;
    PUT(dev+0xb8,8,start); PUT(dev+0xc0,8,blocks); PUT(dev+0x2c,4,pending+1);
    PUT(dev+0xb0,1,1);
    PUT(dev+0x44,4,0); lock=(lock&~UINT64_C(0x80000))+1; PUT(dev+0x40,4,lock);
    m->out.next_block=start; m->out.next_source=source;
    emit(m,SECOND,dev,start,blocks,source,context,1,0);
    return 0;
}

static int run(struct model *m)
{
    uint64_t buf=m->in->buffer, flags, attr, outputs, local_flags, size, lbn;
    uint64_t sector, pending, pending_block, waiters;
    int e;
    REQUIRE(!m->in->cold_timing_policy);
    GET(buf+0x4c,4,flags);
    REQUIRE((flags&(B_CALL|B_ASYNC|B_META|B_ERROR))==(B_CALL|B_ASYNC|B_META|B_ERROR));
    REQUIRE(!(flags&(B_DONE|1|0x200)));
    GET(buf+0x80,8,m->out.callback); GET(buf+0xd0,8,m->out.device);
    GET(buf+0x88,8,m->out.vnode); GET(buf+0x68,8,m->out.data);
    GET(buf+0x54,4,m->out.error); GET(buf+0x60,4,m->out.residual);
    GET(buf+0x58,4,size); GET(buf+0x5c,4,m->out.unit);
    REQUIRE(size==m->out.unit && size==4096 && m->out.residual==size);
    REQUIRE(m->out.callback && m->out.device && m->out.vnode && m->out.error);
    m->out.transferred=size-m->out.residual;
    flags&=~(uint64_t)(B_WASDIRTY|B_PASSIVE); PUT(buf+0x4c,4,flags);
    GET(buf+0x108,8,attr); PUT(buf+0x108,8,attr&~UINT64_C(0x4f1c));
    GET(m->out.vnode+0xac,4,outputs); REQUIRE(outputs);
    PUT(m->out.vnode+0xac,4,outputs-1);
    flags&=~(uint64_t)(B_CALL|B_FILTER); PUT(buf+0x4c,4,flags);
    PUT(buf+0x80,8,0); PUT(buf+0xd0,8,0);
    flags|=B_DONE; PUT(buf+0x4c,4,flags);
    emit(m,CALLBACK,buf,m->out.device,0,0,0,0,0);
    /* APFS callback removes its buffer-owned completion metadata once. */
    PUT(buf+0x100,8,0); PUT(buf+0xf8,8,0);
    flags|=B_INVAL; PUT(buf+0x4c,4,flags);
    GET(buf+0x78,8,lbn); GET(m->out.device+0x4f0,4,sector);
    GET(m->out.device+0x4f4,4,size); REQUIRE(sector && size==m->out.unit);
    REQUIRE(lbn<=INT64_MAX/sector);
    m->out.block=size>sector?lbn*sector/size:lbn;
    emit(m,REMOVE,m->out.device,m->out.block,0,0,0,0,0);
    GET(m->out.device+0x2c,4,pending); GET(m->out.device+0xb8,8,pending_block);
    GET(m->out.device+0x30,4,waiters);
    REQUIRE(pending==1 && pending_block==m->out.block && !waiters);
    PUT(m->out.device+0x2c,4,pending-1);
    emit(m,RELEASE,buf,0,0,0,0,0,0);
    GET(buf+0x48,4,local_flags); REQUIRE(local_flags==UINT32_MAX);
    GET(buf+0x50,4,local_flags); REQUIRE((local_flags&7)==1);
    REQUIRE(flags&B_ZALLOC);
    flags|=B_INVAL; PUT(buf+0x4c,4,flags);
    PUT(buf+0x68,8,0); PUT(buf+0x58,4,0);
    emit(m,DETACH,m->in->heap,m->out.data,m->out.unit,0,0,0,0);
    e=return_storage(m); if(e)return e;
    e=release_header(m,buf); if(e)return e;
    emit(m,DISK,0,0,0,0,0,0,0);
    m->out.submission_return=0; /* asynchronous strategy submission ABI */
    return next_window(m);
}

int apfs_nx_biodone_reference(const struct biodone_input *in, read_memory read,
    write_memory write, phase_event event, void *context, struct biodone_output *out)
{
    struct model m; int e;
    if(!in||!read||!write||!event||!out)return 95;
    memset(&m,0,sizeof m); m.in=in; m.read=read; m.write=write;
    m.event=event; m.context=context;
    e=run(&m); if(!e)*out=m.out; return e;
}
