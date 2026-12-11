/* Public IOService::nameMatching(char*,dict), OSDictionary and OSSymbol model.
 * XNU xnu-10063.141.1: IOService.cpp:6767..6811, OSSymbol.cpp:438..515. */
#include <stdint.h>
#include <string.h>

int matching_service_model(const char *key, const char *value,
    uint32_t count, uint32_t capacity, uint32_t increment, uint32_t stamp,
    uint32_t dict_refs, uint32_t key_refs, uint32_t value_refs,
    uint32_t key_packed, uint32_t value_packed)
{
    uint32_t k=1,v=1;
    /* Dictionary's collection ownership; factory releases its local value. */
    k+=0x10001;v+=0x10001;--v;
    /* Same-value setObject retains the replacement before releasing old. */
    v+=0x10001;v-=0x10001;
    return strcmp(key,"IONameMatch")==0 && strcmp(value,"AppleT8132ANEHAL")==0
        && count==1 && capacity==2 && increment==2 && stamp==2
        && dict_refs==1 && key_refs==k && value_refs==v
        && key_packed==((12u<<14)|3u)
        && value_packed==((17u<<14)|2u);
}
