/* Target first-segment selector 0x1000001. The physical-range walk is gated
 * by the actual fMapped/IOMapper::gSystem inputs, never inferred ready.
 * Full target opcode coverage is supplied separately by the 549-word map.
 */
#include <stdint.h>
#define B UINT64_C(0xfffffe0000000000)
typedef int (*rd)(void *,uint64_t,uint64_t,unsigned,uint64_t *);
typedef int (*wr)(void *,uint64_t,uint64_t,unsigned,uint64_t);
typedef struct {void *ctx;rd read;wr write;} dma_bus;
typedef struct {uint64_t x0,stop_pc;} dma_result;
#define R(pc,a,n,v) do {if(!b->read(b->ctx,B+(pc),(a),(n),&(v)))return 0;}while(0)
#define W(pc,a,n,v) do {if(!b->write(b->ctx,B+(pc),(a),(n),(v)))return 0;}while(0)
#define TICK(pc) do {if(!fuel--){out->stop_pc=B+(pc);return -2;}}while(0)
int general_descriptor_dma_first(dma_bus *b,uint64_t object,uint32_t selector,
    uint64_t state,uint32_t data_size,uint64_t fuel,dma_result *out) {
    uint64_t offset,mapped,flags,system,length,ranges,count,index=0,off2index=0;
    uint64_t table_delta,range_length=0,address=0,range_address,temporary;
    if(selector!=0x1000001){out->stop_pc=B+0x86630f0;return -3;}
    R(0x866314c,B+0x8663984,4,table_delta);
    if(B+0x8663150+(int64_t)(int32_t)table_delta!=B+0x8663230)return -3;
    out->x0=0xe00002e7; /* actual initial underrun result */
    if(data_size<0x40)return 1;
    R(0x866323c,state,8,offset);
    R(0x8663240,state+0x18,1,mapped);
    if(mapped) {
        R(0x8663248,object+0x20,4,flags);
        if(flags&(1u<<18)){out->x0=0xe00002d9;return 1;}
        R(0x8663254,B+0xab3f2c0,8,system);
        if(system&&!(flags&(1u<<12))) {
            /* Next target load is _memoryEntries. The complete map can
             * continue its allocator/mapper path; this readable component
             * ends at that distinct preparation ABI without inventing it. */
            out->stop_pc=B+0x8663260;return -3;
        }
    }
    R(0x866363c,object+0x50,8,length);
    if(offset>=length){out->x0=offset==length?0xe00002e8:0xe00002c9;return 1;}
    /* params==1 forces the target's first-walk reset, index=off2index=0. */
    R(0x866368c,object+0x20,4,flags);
    if((flags&0xf0)!=0x20){out->stop_pc=B+0x86636dc;return -3;}
    R(0x866369c,object+0x60,8,ranges);
    while(off2index<=offset) {
        TICK(0x86636b0);
        R(0x86636b4,ranges+((uint64_t)(uint32_t)index<<4)+8,8,range_length);
        index=(uint32_t)(index+1);off2index+=range_length;
    }
    length=off2index-offset;
    R(0x866374c,ranges+((uint64_t)(uint32_t)(index-1)<<4),8,range_address);
    address=range_address+range_length-length;
    R(0x8663758,object+0x68,4,count);
    if(index<count) {
        R(0x8663768,ranges+((uint64_t)(uint32_t)index<<4),8,temporary);
        if(range_address+range_length==temporary) {
            uint64_t current=index;
            for(;;) {
                TICK(0x8663788);
                R(0x8663788,ranges+(current<<4)+8,8,range_length);
                length+=range_length;off2index+=range_length;
                if(current==count-1){index=count;break;}
                R(0x866379c,ranges+((current+1)<<4),8,temporary);
                current++;
                if(address+length!=temporary){index=current;break;}
            }
        }
    }
    index=(uint32_t)(index-1);off2index-=range_length;
    W(0x86638f0,state+8,8,address);W(0x86638f0,state+0x10,8,length);
    W(0x86638f4,state+0x38,4,index);
    R(0x86638f8,state,8,temporary);
    W(0x8663900,state+0x28,8,off2index);W(0x8663900,state+0x30,8,temporary+length);
    out->x0=0;out->stop_pc=0;return 1;
}
