/* Independent model of nonadjacent region registration and high-end split. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
typedef uint64_t U;
static void word(uint8_t *p,unsigned offset,U value) {memcpy(p+offset,&value,8);}
void runtime_heap_metadata(U region,uint8_t bytes[200],uint8_t mask[200]) {
 memset(bytes,0,200);memset(mask,1,200);
 word(bytes,0,0xd8900);word(bytes,8,0x1000);
 word(bytes,16,region);word(bytes,24,0x80000);
 word(bytes,0x80,2);word(bytes,0x88,0x81000);word(bytes,0x90,0xd8900);bytes[0x98]=1;
 /* Target stores leave these BSS padding bytes untouched. */
 memset(mask+0x99,0,3);memset(mask+0xac,0,4);
}
void runtime_heap_allocation(U region,U request,U result[7]) {
 U first=((region+15)&~UINT64_C(7))-8;
 U end=((region+0x80000-24)&~UINT64_C(7))-8;
 U free_size=end-first,needed=(request+15)&~UINT64_C(7);
 if(needed<32)needed=32;
 result[0]=needed;result[1]=free_size-needed;
 result[2]=first+result[1]+8; /* user pointer */
 result[3]=first;result[4]=result[1]|1; /* remaining free header */
 result[5]=needed|2; /* allocated header, preceding block is free */
 result[6]=(result[2]&~UINT64_C(63))+UINT64_C(0x280)+0x40; /* NID=1 */
}
