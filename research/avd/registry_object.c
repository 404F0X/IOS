/* Pinned IORegistryEntry.cpp setProperty/getProperty and OSDictionary.cpp
 * empty insert and same-value replacement, OSObject collection retains. */
#include <stdint.h>
int registry_model(uint64_t key,uint64_t value,uint32_t count,uint32_t stamp,
                   uint32_t array_refs,uint32_t symbol_refs)
{
    uint32_t a=1,s=1,n=0,u=0;
    uint64_t k=0,v=0;
    k=0x620000;v=0x5d0000;s+=0x10001;a+=0x10001;++n;++u;
    --a; /* original DT caller releases its reference after setProperty */
    a+=0x10001;a-=0x10001;++u; /* replacement retains before old release */
    return key==k&&value==v&&count==n&&stamp==u&&array_refs==a&&symbol_refs==s;
}
