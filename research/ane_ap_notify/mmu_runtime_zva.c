/* Independent 93588 memset resume and 95e8..9624 caller model.
 * DCZID is an explicit software input, not inferred from the memset stride. */
#include <stdint.h>
#include <string.h>

static int zero_block(uint8_t *data,uint64_t base,uint64_t size,
                      uint64_t address,uint64_t block)
{
    const uint64_t aligned=address&~(block-1);
    if(aligned<base || aligned-base>size || block>size-(aligned-base))return -1;
    memset(data+(aligned-base),0,(size_t)block);
    return 0;
}

static int zero_loop(uint8_t *data,uint64_t base,uint64_t size,
                     uint64_t cursor,uint64_t remaining,uint64_t block,
                     uint64_t *count)
{
    do {
        if(zero_block(data,base,size,cursor,block))return -1;
        ++*count;
        cursor+=64;
        const uint64_t old=remaining;
        remaining-=64;
        if(old<=64)break; /* unsigned B.HI after SUBS */
    } while(1);
    /* Original 93598..935a8 emits four final STNP pairs. */
    const uint64_t tail=cursor+remaining;
    if(tail<base || tail-base>size || 64>size-(tail-base))return -1;
    memset(data+(tail-base),0,64);
    return 0;
}

int rtkit_zva_reference(const uint8_t *before,uint8_t *after,uint64_t size,
    const uint64_t initial[31],uint64_t dczid,unsigned el1_allowed,
    uint64_t registers[31],uint64_t *nzcv,uint64_t *zva_count,
    uint64_t *saved_lr)
{
    if(!el1_allowed || (dczid&16) || (dczid&~UINT64_C(31)))return -1;
    const uint64_t block=UINT64_C(4)<<(dczid&15);
    const uint64_t start=initial[0];
    if(size<1024 || initial[1] || initial[3]!=(start+64) ||
       initial[2]!=size-128 || block!=64)return -2;
    memcpy(after,before,(size_t)size);
    *zva_count=0;
    if(zero_loop(after,start,size,initial[3],initial[2],block,zva_count))return -3;
    /* The original caller invokes the full memset a second time. */
    memset(after,0,64);
    const uint64_t cursor=(start+64)&~UINT64_C(63);
    const uint64_t remaining=start+size-(cursor+64);
    if(zero_loop(after,start,size,cursor,remaining,block,zva_count))return -4;
    memcpy(registers,initial,31*sizeof(uint64_t));
    /* The next original call requests _rtk_page_tables storage, then stops
     * before its first STNP because that physical backing is absent. */
    const uint64_t arena_begin=UINT64_C(0xf8000),arena_end=UINT64_C(0x4b8000);
    registers[0]=arena_begin;
    registers[1]=0;
    registers[2]=arena_end-arena_begin;
    registers[3]=arena_begin;
    registers[4]=cursor+64;
    registers[8]=arena_end;
    registers[19]=arena_begin;
    registers[20]=arena_end-arena_begin;
    registers[30]=UINT64_C(0x9628);
    *saved_lr=registers[30];
    *nzcv=2; /* CMP length,#0x400: positive, nonzero, no unsigned borrow. */
    return 0;
}
