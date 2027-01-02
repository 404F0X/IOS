/* Target 8662e10..86630f0, XNU10063.141.1 IOMemoryDescriptor.cpp:3347.
 * All memory, authentication and external-call results belong to the caller.
 * External callbacks fail before an unavailable operation is consumed.
 */
#include <stdint.h>
#define B UINT64_C(0xfffffe0000000000)
typedef int (*rd)(void *,uint64_t,uint64_t,unsigned,uint64_t *);
typedef int (*wr)(void *,uint64_t,uint64_t,unsigned,uint64_t);
typedef int (*au)(void *,uint64_t,unsigned,uint64_t,uint64_t,uint64_t *);
typedef int (*call)(void *,uint64_t,uint64_t,unsigned,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t *);
typedef struct {void *ctx;rd read;wr write;au auth;call service;} descriptor_bus;
typedef struct {uint64_t address,stop_pc;} descriptor_result;
#define R(pc,a,n,v) do {if(!b->read(b->ctx,B+(pc),(a),(n),&(v)))return 0;}while(0)
#define W(pc,a,n,v) do {if(!b->write(b->ctx,B+(pc),(a),(n),(v)))return 0;}while(0)
#define CALL(pc,t,a0,a1,a2,a3,v) do {if(!b->service(b->ctx,B+(pc),(t),4,(a0),(a1),(a2),(a3),&(v)))return 0;}while(0)
#define CALL2(pc,t,a0,a1,v) do {if(!b->service(b->ctx,B+(pc),(t),2,(a0),(a1),0,0,&(v)))return 0;}while(0)
#define TICK(pc) do {if(!fuel--){out->stop_pc=B+(pc);return -2;}}while(0)
static uint64_t blend(uint64_t address,unsigned discriminator) {
    return (address&UINT64_C(0xffffffffffff))|((uint64_t)discriminator<<48);
}
static int virtual_target(descriptor_bus *b,uint64_t object,uint64_t slot,
    unsigned discriminator,uint64_t load_pc,uint64_t auth_pc,uint64_t slot_pc,
    uint64_t branch_pc,uint64_t *target) {
    uint64_t raw,table;
    R(load_pc,object,8,raw);
    if(!b->auth(b->ctx,B+auth_pc,0,raw,blend(object,0xcda1),&table))return 0;
    R(slot_pc,table+slot,8,raw);
    return b->auth(b->ctx,B+branch_pc,1,raw,blend(table+slot,discriminator),target);
}
int general_descriptor_get_segment(descriptor_bus *b,uint64_t object,uint64_t offset,
    uint64_t length_pointer,uint32_t options,uint64_t incoming_sp,uint64_t fuel,
    descriptor_result *out) {
    uint64_t sp=incoming_sp-0xe0,guard,mapper,flags,total,remaining;
    uint64_t address=0,length=0,type,range_base,range_address,range_length;
    uint64_t target,ret,tmp,count,index,original_address,translated,page_size,walked;
    R(0x8662e48,B+0xab4d000,8,guard);
    W(0x8662e4c,sp+0x88,8,guard);
    R(0x8662e54,B+0xabf7e98,8,mapper);
    R(0x8662e58,object+0x20,4,flags);
    if(length_pointer)W(0x8662e60,length_pointer,8,0);
    R(0x8662e64,object+0x50,8,total);
    if(offset>=total)goto epilogue;
    remaining=total-offset;
    type=flags&0xf0;
    if((options&(1u<<13))&&type!=0x30) {
        R(0x8662e80,object+0x60,8,range_base);
        index=0;
        for(;;) {
            TICK(0x8662e88);
            if(type==0x50) {
                W(0x8662e94,sp,8,0);W(0x8662e94,sp+8,8,0);
                CALL(0x8662ea4,B+0x847049c,range_base,(uint32_t)index,sp,sp+8,ret);
                R(0x8662ea8,sp,8,range_address);R(0x8662ea8,sp+8,8,range_length);
            } else {
                R(0x8662ebc,range_base+((uint64_t)(uint32_t)index<<4),8,range_address);
                R(0x8662ebc,range_base+((uint64_t)(uint32_t)index<<4)+8,8,range_length);
            }
            if(offset<range_length)break;
            offset-=range_length;
            index=(uint32_t)(index+1);
        }
        address=range_address+offset;
        length=range_length-offset;
        R(0x8662f20,object+0x68,4,count);
        /* W24 is a one-based range index at this comparison. */
        index=(uint32_t)(index+1);
        if(index<count) {
            for(;;) {
                TICK(0x8662f38);
                if(type==0x50) {
                    W(0x8662f40,sp,8,0);W(0x8662f40,sp+8,8,0);
                    CALL(0x8662f54,B+0x847049c,range_base,index,sp,sp+8,ret);
                    R(0x8662f58,sp,8,range_address);R(0x8662f58,sp+8,8,range_length);
                } else {
                    R(0x8662f60,range_base+(index<<4),8,range_address);
                    R(0x8662f60,range_base+(index<<4)+8,8,range_length);
                }
                if(address+length!=range_address)break;
                length+=range_length;
                index++;
                R(0x8662f78,object+0x68,4,count);
                if(index>=count)break;
            }
        }
    } else {
        /* Actual zeroed IOMDDMAWalkSegmentState at SP+8, sizeof=0x80. */
        for(unsigned n=0;n<4;n++)W(0x8662ee0,sp+0x10+n*8,8,0);
        W(0x8662ee4,sp+0x80,8,0);
        for(unsigned n=0;n<4;n++)W(0x8662ee8,sp+0x60+n*8,8,0);
        for(unsigned n=0;n<4;n++)W(0x8662eec,sp+0x40+n*8,8,0);
        for(unsigned n=0;n<2;n++)W(0x8662ef0,sp+0x30+n*8,8,0);
        W(0x8662ef4,sp+8,8,offset);
        W(0x8662ef8,sp+0x18,8,remaining);
        tmp=0;
        if(!(options&(1u<<11))) {
            R(0x8662f00,object+0x20,4,flags);
            tmp=!(flags&0x41000);
        }
        W(0x8662f90,sp+0x20,1,tmp);
        if(!virtual_target(b,object,0x90,0xa8a7,0x8662f94,0x8662fa0,0x8662fa4,0x8662fc8,&target))return 0;
        CALL(0x8662fc8,target,object,0x1000001,sp+8,0x80,ret);
        R(0x8662fcc,sp+0x10,8,tmp);R(0x8662fcc,sp+0x18,8,length);
        if((uint32_t)ret==0)address=tmp;else address=length=0;
        if((options&(1u<<11))&&mapper&&type==0x20) {
            R(0x8662fec,object+0x21,1,flags);
            if(!(flags&8)) {
                original_address=address;
                if(!virtual_target(b,mapper,0x568,0x3387,0x8662ff4,0x8663000,0x866300c,0x8663024,&target))return 0;
                CALL2(0x8663024,target,mapper,original_address,translated);
                R(0x8663030,B+0xaba3a70,8,page_size);
                walked=page_size-(translated&(page_size-1));
                while(walked<length) {
                    TICK(0x8663048);
                    if(!virtual_target(b,mapper,0x568,0x3387,0x8663050,0x866305c,0x8663068,0x866307c,&target))return 0;
                    CALL2(0x866307c,target,mapper,original_address+walked,tmp);
                    if(translated+walked!=tmp)break;
                    R(0x8663088,B+0xaba3a70,8,page_size);
                    walked+=page_size;
                }
                if(walked<length)length=walked;
                address=translated;
            }
        }
    }
    if(length_pointer)W(0x86630b0,length_pointer,8,address?length:0);
epilogue:
    R(0x86630b4,sp+0x88,8,tmp);
    R(0x86630c0,B+0xab4d000,8,guard);
    if(guard!=tmp) {
        out->stop_pc=B+0x7fc826c;
        if(!b->service(b->ctx,B+0x86630ec,B+0x7fc826c,0,0,0,0,0,&ret))return 0;
        return -3; /* target noreturn call has no local success continuation */
    }
    out->address=address;out->stop_pc=0;
    return 1;
}
