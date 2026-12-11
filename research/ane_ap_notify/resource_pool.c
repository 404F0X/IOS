/* Independent ring/resource conservation model; count is read from target cfg. */
#include <stdint.h>
#include <string.h>

void resource_pool_model(uint32_t count,const uint64_t *ids,uint32_t removed,
                         uint8_t *cells,uint32_t *reader,uint32_t *writer)
{
    uint32_t capacity=count+1,r=0,w=0;
    memset(cells,0xcc,(size_t)capacity*9);
    for(uint32_t i=0;i<capacity;i++)cells[i*9]=0;
    for(uint32_t i=0;i<count;i++) {
        memcpy(cells+(w%capacity)*9+1,&ids[i],8);
        cells[(w++%capacity)*9]=1;
    }
    /* Original constructor rotates once per resource to initialize each one. */
    for(uint32_t i=0;i<count;i++) {
        uint64_t value;
        memcpy(&value,cells+(r%capacity)*9+1,8);
        cells[(r++%capacity)*9]=0;
        memcpy(cells+(w%capacity)*9+1,&value,8);
        cells[(w++%capacity)*9]=1;
    }
    for(uint32_t i=0;i<removed;i++)cells[(r++%capacity)*9]=0;
    *reader=r;*writer=w;
}
