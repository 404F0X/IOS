#include <stdint.h>
#include <string.h>
#include "method_heap.c"
/* Spin constructor fills its ring once; it does not rotate mutex resources. */
void owner_native_spin_ring(uint32_t count,const uint64_t *ids,const uint8_t *before,uint8_t *out) {
    memcpy(out,before,(size_t)(count+1)*9);
    for(uint32_t j=0;j<=count;j++)out[j*9]=0;
    for(uint32_t j=0;j<count;j++) {
        out[j*9]=1;
        memcpy(out+j*9+1,&ids[j],8);
    }
}
void owner_native_indices(uint32_t count,uint64_t *out) {
    for(uint32_t j=1;j<count;j++)out[j-1]=j;
}
