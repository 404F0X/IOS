/* Independent guard/caller and aligned forward memcpy state model.
 * CLIDR is deliberately not supplied or executed past its input boundary. */
#include <stdint.h>
#include <string.h>

static uint64_t load64(const unsigned char *p)
{
    uint64_t value=0;
    for(unsigned j=0;j<8;j++)value|=(uint64_t)p[j]<<(j*8);
    return value;
}

void rtkit_cold_guard(const uint64_t initial[31],const unsigned char stack[32],
    uint64_t sp,uint64_t nzcv,uint64_t registers[31],uint64_t output[3])
{
    memcpy(registers,initial,31*sizeof(uint64_t));
    registers[8]=0; /* actual cold LDR W8; CBZ returns at959a4 */
    registers[20]=load64(stack);
    registers[19]=load64(stack+8);
    registers[29]=load64(stack+16);
    registers[0]=initial[24];registers[1]=initial[23];
    registers[30]=UINT64_C(0x94abc);
    output[0]=sp+32;output[1]=nzcv;output[2]=UINT64_C(0x95a0);
}

void rtkit_data_copy_prefix(const uint64_t initial[31],const unsigned char *source,
    uint64_t sp,uint64_t registers[31],uint64_t output[3],unsigned char saved[16])
{
    memcpy(registers,initial,31*sizeof(uint64_t));
    memcpy(saved,&initial[29],8);memcpy(saved+8,&initial[30],8);
    registers[0]=UINT64_C(0xd9900);
    registers[1]=UINT64_C(0xa8040);
    registers[2]=UINT64_C(0xf40);
    registers[3]=UINT64_C(0xd9920);
    registers[5]=32;
    registers[29]=sp-16;
    for(unsigned j=0;j<4;j++){
        registers[12+j]=load64(source+j*8);
        registers[8+j]=load64(source+32+j*8);
    }
    output[0]=sp-16;output[1]=2;output[2]=UINT64_C(0x93720);
}

int rtkit_data_copy_finish(const uint64_t initial[31],const unsigned char *source,
    uint64_t size,const unsigned char saved[16],uint64_t sp,
    unsigned char *data,uint64_t registers[31],uint64_t output[3])
{
    const uint64_t base=UINT64_C(0xd9900),source_base=UINT64_C(0xa8000);
    if(size!=UINT64_C(0xf60) || initial[0]!=base || initial[1]!=source_base+64 ||
       initial[2]!=size-32 || initial[3]!=base+32)return -1;
    memcpy(registers,initial,31*sizeof(uint64_t));
    for(unsigned j=0;j<4;j++)memcpy(data+j*8,&registers[12+j],8);
    uint64_t remaining=initial[2]-64,cursor=initial[3],input=initial[1];
    while(remaining){
        for(unsigned j=0;j<4;j++)memcpy(data+cursor-base+j*8,&registers[8+j],8);
        cursor+=32;
        for(unsigned j=0;j<4;j++)registers[8+j]=load64(source+input-source_base+j*8);
        input+=32;remaining-=32;
    }
    input+=remaining;
    for(unsigned j=0;j<4;j++)registers[12+j]=load64(source+input-source_base+j*8);
    for(unsigned j=0;j<4;j++)memcpy(data+cursor-base+j*8,&registers[8+j],8);
    cursor+=remaining;
    for(unsigned j=0;j<4;j++)memcpy(data+cursor-base+32+j*8,&registers[12+j],8);
    registers[1]=input;registers[2]=remaining;registers[3]=cursor;
    registers[29]=load64(saved);registers[30]=load64(saved+8);
    output[0]=sp+16;output[1]=6;output[2]=UINT64_C(0x94ac0);
    return memcmp(data,source,(size_t)size)?-2:0;
}
