/* Independent pending third memset plus its original 9628 caller.
 * The explicit parent profile is DCZID BS4/DZP0, permitting EL1 ZVA. */
#include <stdint.h>
#include <string.h>

int rtkit_arena_reference(const uint8_t *before,uint8_t *after,uint64_t size,
    const uint64_t initial[31],uint64_t saved_fp,uint64_t initial_sp,
    uint64_t registers[31],uint64_t output[4])
{
    const uint64_t start=initial[0],end=start+size;
    if(size<1024 || initial[1] || initial[2]!=size || (start&63))return -1;
    memcpy(after,before,(size_t)size);
    memset(after,0,64); /* original four STNP pairs */
    uint64_t cursor=(start+64)&~UINT64_C(63);
    const uint64_t first_end=cursor+64;
    uint64_t remaining=end-first_end,count=0;
    do {
        const uint64_t aligned=cursor&~UINT64_C(63);
        if(aligned<start || aligned-start>size-64)return -2;
        memset(after+(aligned-start),0,64);
        ++count;cursor+=64;
        const uint64_t old=remaining;
        remaining-=64;
        if(old<=64)break;
    } while(1);
    cursor+=remaining;
    if(cursor<start || cursor-start>size-64)return -3;
    memset(after+(cursor-start),0,64); /* final four STNP pairs */
    memcpy(registers,initial,31*sizeof(uint64_t));
    registers[0]=start;
    registers[1]=size; /* 962c MOV X1,X20 */
    registers[2]=remaining;
    registers[3]=cursor;
    registers[4]=first_end;
    registers[29]=saved_fp; /* actual memset epilogue pops original frame */
    registers[30]=UINT64_C(0x9634); /* 9630 BL95974 */
    output[0]=initial_sp+16;
    output[1]=6; /* final SUBS: exact zero, unsigned no borrow */
    output[2]=count;
    output[3]=UINT64_C(0x95978); /* next LDR reads unknown cache configuration */
    return 0;
}
