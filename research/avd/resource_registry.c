/* Selected source semantics from pinned xnu-10063.141.1 OSSymbol.cpp:
 * constructor, withCStringNoCopy, and insertSymbol(nonpermanent).
 * PAC encodings are externally checked by actual target authentication.
 */
#include <stdint.h>
#include <string.h>
void symbol_model(uint8_t out[32],uint64_t vptr,uint64_t signed_string,uint32_t n)
{
    uint32_t ref=1,flags_length=((n+1)<<14)|3;
    memset(out,0,32);memcpy(out,&vptr,8);memcpy(out+8,&ref,4);
    memcpy(out+12,&flags_length,4);memcpy(out+16,&signed_string,8);
}
