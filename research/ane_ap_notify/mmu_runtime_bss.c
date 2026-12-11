/* Independent original93560..93584 prefix. DC ZVA at93588 is a strict
 * implementation/architecture boundary, so it contributes no zero bytes. */
#include <stdint.h>
#include <string.h>

int rtkit_bss_prefix(const uint8_t *before,uint8_t *after,uint64_t size,
    const uint64_t initial[31],uint64_t registers[31],uint64_t *nzcv)
{
    const uint64_t start=initial[0];
    if(size<128 || initial[1]!=0 || initial[2]!=size)return -1;
    memcpy(after,before,(size_t)size);
    /* Four actual STNP pairs, independent of any cache-zero block size. */
    memset(after,0,64);
    memcpy(registers,initial,31*sizeof(uint64_t));
    registers[3]=(start+64)&~UINT64_C(63);
    registers[4]=registers[3]+64;
    const uint64_t end=size+start,remaining=end-registers[4];
    registers[2]=remaining;
    const uint64_t negative=remaining>>63,zero=remaining==0;
    const uint64_t carry=end>=registers[4];
    const uint64_t overflow=((end^registers[4])&(end^remaining))>>63;
    *nzcv=(negative<<3)|(zero<<2)|(carry<<1)|overflow;
    return 0;
}
