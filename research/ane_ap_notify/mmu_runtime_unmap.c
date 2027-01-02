/* Independent algorithms for the retained unmap -> lazy heap prefix.
 * Callbacks read initial RAM plus these writes. Stack/CPU are checked by the
 * unchanged-word Unicorn oracle; this model covers every non-stack RAM byte. */
#include <stdint.h>
#include <string.h>
typedef uint64_t U;
typedef U (*read_fn)(U,unsigned);
typedef void (*write_fn)(U,U,U,unsigned);
typedef int (*backing_fn)(U,unsigned);
typedef struct {U context,slot,old_descriptor,new_descriptor,requests,barriers;
    U guard_bytes,heap,extent_base,extent_size,block_start,block_size,missing,missing_size;} result;
typedef struct {read_fn rd;write_fn wr;U origin,delta,mask;result*out;} mapper;

static int unmap(mapper*m,U table,unsigned shift,U va,U length){
    while(length){
        U block=UINT64_C(1)<<shift,chunk=block-(va&(block-1));
        if(chunk>length)chunk=length;
        U index=((va-m->origin)>>shift)&2047,slot=table+8*index,old=m->rd(slot,8);
        if(shift>14&&(old&2)){
            int error=unmap(m,(old&m->mask)-m->delta,shift-11,va,chunk);if(error)return error;
        }else{
            /* The actual existing table path needs no split or allocation. */
            if(shift>14&&((va&(block-1))||chunk<block))return 3;
            U descriptor=(old&m->mask)|(shift==14?2:0);
            m->wr(slot,descriptor,0,8);
            m->out->slot=slot;m->out->old_descriptor=old;m->out->new_descriptor=descriptor;m->out->requests++;
        }
        va+=chunk;length-=chunk;
    }
    m->out->barriers++;return 0;
}

int runtime_unmap_reference(unsigned phase,const U*registers,U sp,read_fn rd,write_fn wr,
                            backing_fn backed,result*out){
    memset(out,0,sizeof(*out));
    if(phase==0){
        U query=registers[0],count=registers[1],page=rd(0xb4080,4),stride=rd(0xb4088,4);
        if(page!=14||stride!=11||rd(0x50a548,4))return 1;
        for(unsigned j=0;j<2;j++){
            U ctx=0x50bf20+j*48,base=rd(ctx+16,8),size=rd(ctx+24,8);
            if(query>=base&&query+count<=base+size){out->context=ctx;break;}
        }
        if(!out->context)return 2;
        wr(0x50a548,1,0,4);
        mapper m={rd,wr,rd(out->context+16,8)<<page,rd(0x50bf80,8),UINT64_C(0x3ffffffc000),out};
        int error=unmap(&m,rd(out->context,8),(unsigned)rd(out->context+8,8),query<<page,count<<page);
        if(error)return error;
        wr(0x50a548,0,0,4);return 0;
    }
    if(phase==1){
        /* a5038 restores the wrapper's saved registers, then95040 selects
         * boot context before the real93510 patchbay-to-guard copy. */
        U caller_sp=sp+0x30,context=rd(caller_sp+0x28,8),fallback=rd(sp+8,8);
        wr(0x50a580,(context?context:fallback)+0x204,0,8);
        U count=rd(0xda884,4);if(count!=8)return 4;
        wr(0xd9cb0,rd(0xda888,8),0,8);out->guard_bytes=count;return 0;
    }
    if(phase==2)return 0; /* both exact linker constructor ranges are empty */
    if(phase==3){
        wr(0x5085b4,1,0,4);
        if(rd(0x50a408,8)||rd(0x50ae20,8))return 5;
        U owner=rd(0xd9e28,8),old=rd(0x50ac70,8),expected=old&3;
        if(old!=expected)return 6; /* real serial CAS first acquisition */
        wr(0x50ac70,owner|expected,0,8);
        U heap=0x50ad40;out->heap=heap;
        for(U offset=0;offset<128;offset+=32){wr(heap+offset+16,0,0,16);wr(heap+offset,0,0,16);}
        wr(heap+0x80,0,0,16);wr(heap+0x90,0,0,8);wr(heap+0x98,1,0,1);
        wr(heap+0x9c,0,0,4);wr(heap+0xa0,0,0,8);wr(heap+0xa8,0,0,4);
        wr(heap+0xb0,0,0,16);wr(heap+0xc0,0,0,8);wr(0x50ae20,heap,0,8);
        return 0;
    }
    if(phase==4){
        /* First actual99f98 extent insertion. The recursive9f300 observes
         * the same owner and does not reacquire or reconstruct the heap. */
        U base=registers[0],length=registers[1],heap=rd(0x50ae20,8);
        if(!base||length<1024||!heap||rd(heap+0x80,8))return 7;
        out->heap=heap;out->extent_base=base;out->extent_size=length;
        U start=((base+15)&~UINT64_C(7))-8,end=((base+length-24)&~UINT64_C(7))-8;
        out->block_start=start;out->block_size=end-start;
        wr(heap,base,length,16);wr(heap+0x80,1,0,8);
        /* 99f98 must clear its end sentinel before forming free blocks.
         * Preserve the actual missing writable backing instead of supplying it. */
        if(!backed(end,8)){out->missing=end;out->missing_size=8;return 100;}
        return 8; /* beyond this saved strict prefix is intentionally unmodeled */
    }
    return 9;
}
