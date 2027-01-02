/* Readable complete STKG handler for explicit finite OSData/entropy ABIs. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
typedef struct {uint32_t kind;uint64_t a,b;} Call;
enum {WINDOW=1,CREATE=2,BYTES=3,LENGTH=4,RANDOM=5,RELEASE=6};
static void event(Call *calls,unsigned *count,unsigned kind,uint64_t a,uint64_t b) {
 calls[*count]=(Call){kind,a,b};++*count;
}
/* Event arguments are record-relative offsets/sizes, not native pointers. */
int patchbay_guard_reference(uint8_t record[16],const uint8_t entropy[8],
 uint8_t selector,Call calls[16],unsigned *count) {
 uint32_t tag,length;*count=0;
 event(calls,count,WINDOW,0,8);memcpy(&tag,record,4);memcpy(&length,record+4,4);
 if(tag!=UINT32_C(0x53544b47)||length!=8)return -1;
 event(calls,count,WINDOW,8,length);
 event(calls,count,CREATE,8,length);
 event(calls,count,BYTES,8,0);event(calls,count,LENGTH,length,0);
 event(calls,count,RANDOM,8,length);memcpy(record+8,entropy,length);
 event(calls,count,RANDOM,UINT64_MAX,1);
 event(calls,count,LENGTH,length,0);record[8+selector%length]=0;
 event(calls,count,RELEASE,0,0);return 1;
}
int patchbay_guard_copy(const uint8_t record[16],uint8_t guard[8]) {
 uint32_t length;memcpy(&length,record+4,4);if(length!=8)return -1;
 memcpy(guard,record+8,length);return 1;
}
