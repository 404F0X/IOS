#include <stdint.h>
#include <string.h>

/* Independent value models for the newly executed empty-property config
 * prefix, and the two target-created/released OSSymbols. No native services. */
void config_empty_property_prefix(void *out,const void *input,unsigned size) {
    unsigned char *p=out;
    memcpy(p,input,size);
    memset(p+0x15c,0,4);  /* 8eb193c */
    memset(p+0xe120,0,4); /* 8eb1944 */
    memset(p+0xe118,0,4); /* 8eb1948 */
    p[0xde]=0;           /* 8eb1984, getProperty returned NULL */
}

void config_retired_symbol(void *out,uint64_t vptr,uint64_t data,
                           unsigned length) {
    unsigned char *p=out;
    uint32_t count=0xffff,flags=length<<14;
    memset(p,0,32);
    memcpy(p,&vptr,8);memcpy(p+8,&count,4);
    memcpy(p+12,&flags,4);memcpy(p+16,&data,8);
}

uint32_t config_pool_clear_hashed(uint32_t flags) { return flags&~2u; }
