/* Independent retained mapper and resource-list caller. Both callbacks operate
 * on initial RAM plus C writes. This covers block/page mapping and full table
 * allocation/split/publication, excluding the heap and software TLBI domain. */
#include <stdint.h>
#include <string.h>
typedef uint64_t U;
typedef U (*read_fn)(U,unsigned);
typedef void (*write_fn)(U,U,unsigned);
typedef struct {U descriptor_writes,bytes_mapped,first_va,end_va,first_slot,last_slot;} result;

int runtime_remaining_blocks(const U *registers,read_fn rd,write_fn wr,result *out)
{
    memset(out,0,sizeof(*out));
    U page=rd(0xb4080,4),stride=rd(0xb4088,4),pagesize=rd(0xb4084,4);
    if(page!=14||stride!=11||pagesize!=(UINT64_C(1)<<page))return 1;
    U shift=registers[20],table=registers[21],va=registers[14];
    U pa=registers[24],remaining=registers[25],step=registers[9];
    U origin=rd(registers[6]+16,8)<<page;
    U attrs=registers[3],mask=((UINT64_C(1)<<42)-1)&~(pagesize-1);
    if(shift!=25||step!=(UINT64_C(1)<<shift)||remaining<step)return 2;
    U first_index=((va-origin)>>shift)&((UINT64_C(1)<<stride)-1);
    U old=rd(table+first_index*8,8),expected=(pa&mask)|attrs;
    if(old!=expected||!(attrs&1)||(attrs&2))return 3;
    out->first_va=va;out->bytes_mapped=step;
    /* The initial target has already executed9663c for this first block. */
    remaining-=step;va+=step;pa+=step;
    while(remaining){
        if(remaining<step||(va&(step-1))||(pa&(step-1)))return 4;
        U index=((va-origin)>>shift)&((UINT64_C(1)<<stride)-1),slot=table+index*8;
        U descriptor=rd(slot,8);
        if(descriptor&2)return 5; /* a child table requires the recursive producer */
        wr(slot,(pa&mask)|attrs,8);
        if(!out->descriptor_writes)out->first_slot=slot;
        out->last_slot=slot;out->descriptor_writes++;
        out->bytes_mapped+=step;remaining-=step;va+=step;pa+=step;
    }
    out->end_va=va;
    return 0;
}

typedef struct {U requests,allocated,initialized,parent_slot,parent_descriptor,stop,vmalle;} lifecycle;
typedef struct {read_fn rd,phys;write_fn wr;U ttbr,stop,page,stride,mask,delta; lifecycle *out;} model;

static int allocated_pa(model*m,U va,U *pa)
{
    U base=m->ttbr&UINT64_C(0x0000ffffffffff80);
    const unsigned shifts[]={36,25,14};
    for(unsigned j=0;j<3;j++){
        U mask=j?2047:15,d=m->phys(base+8*((va>>shifts[j])&mask),8);
        if((d&3)!=3)return 30;
        base=d&m->mask;
    }
    *pa=base|(va&((UINT64_C(1)<<m->page)-1));return 0;
}

/* A split initializes every child before translating/publishing its new parent.
 * Return100 only for a specifically selected historical architectural boundary. */
static int range(model*m,U context,U table,U shift,U va,U pa,U length,U attrs)
{
    U origin=m->rd(context+16,8)<<m->page;
    while(length){
        U block=UINT64_C(1)<<shift,index=((va-origin)>>shift)&((UINT64_C(1)<<m->stride)-1);
        U slot=table+8*index,old=m->rd(slot,8),chunk=block-(va&(block-1));
        if(chunk>length)chunk=length;
        if(shift>m->page&&(old&2)){
            int error=range(m,context,(old&m->mask)-m->delta,shift-m->stride,va,pa,chunk,attrs);
            if(error)return error;
        }else if(shift>m->page&&((va&(block-1))||(pa&(block-1))||length<block)){
            U allocator=m->rd(0x50bf08,8),capacity=m->rd(0x50bf10,8),used=m->rd(0x50bf18,8);
            if(used>=capacity)return 20;
            U page=allocator+((used<<m->stride)<<3),next=shift-m->stride;
            m->wr(0x50bf18,used+1,8);m->out->allocated++;
            U childattrs=old&UINT64_C(0xfff0000000000ffd);
            if(next==m->page)childattrs|=2;
            U base=old&m->mask;
            for(U j=0;j<(UINT64_C(1)<<m->stride);j++){
                U address=base==m->mask?m->mask:base+(j<<next);
                m->wr(page+8*j,(address&m->mask)|childattrs,8);m->out->initialized++;
            }
            if(m->stop==0x967d0||m->stop==0x967e8){m->out->stop=m->stop;return 100;}
            U physical;int error=allocated_pa(m,page,&physical);if(error)return error;
            m->out->parent_slot=slot;m->out->parent_descriptor=physical|0x403;
            m->wr(slot,m->out->parent_descriptor,8);
            if(m->stop==0x96320){m->out->stop=0x96320;return 100;}
            m->out->requests++;m->out->vmalle++;
            error=range(m,context,physical-m->delta,next,va,pa,chunk,attrs);
            if(error)return error;
        }else{
            m->wr(slot,(pa&m->mask)|attrs|(shift==m->page?2:0),8);m->out->requests++;
        }
        va+=chunk;pa+=chunk;length-=chunk;
    }
    return 0;
}

int runtime_range_tail(const U *registers,U ttbr,U stop,read_fn rd,read_fn phys,
                      write_fn wr,result *first,lifecycle *out)
{
    memset(out,0,sizeof(*out));
    int error=runtime_remaining_blocks(registers,rd,wr,first);if(error)return error;
    out->requests=first->descriptor_writes+1; /* first TLBI has no new PTE write */
    wr(0x50a548,0,4);
    model m={rd,phys,wr,ttbr,stop,14,11,UINT64_C(0x3ffffffc000),rd(0x50bf80,8),out};
    U entries=rd(0xd9900,8),start=0;
    while(start<16&&(rd(entries+32*start,8)&~UINT64_C(16383))!=first->first_va)start++;
    if(start==16)return 10;
    for(U j=start+1;j<16;j++){
        U record=entries+32*j,va=rd(record,8);
        if(!va){wr(0x50aae0,2,4);out->stop=0;return 0;}
        U pa=rd(record+8,8),end=rd(record+16,8),flags=rd(record+24,4);
        U pages=(end-va+(pa&16383)+16383)>>14;
        va&=~UINT64_C(16383);pa&=~UINT64_C(16383);
        U attrs=flags==0x81b?UINT64_C(0x60000000000451):flags==0x21b?UINT64_C(0x60000000000445):0;
        if(!attrs)return 11;
        U context=0;
        for(unsigned c=0;c<2;c++){
            U candidate=0x50bf20+48*c,base=rd(candidate+16,8),size=rd(candidate+24,8),query=va>>14;
            if(query>=base&&query+pages<=base+size){context=candidate;break;}
        }
        if(!context)return 12;
        wr(0x50a548,1,4);
        error=range(&m,context,rd(context,8),rd(context+8,8),va,pa,pages<<14,attrs);
        if(error==100)return 0;
        if(error)return error;
        wr(0x50a548,0,4);
    }
    return 13;
}
