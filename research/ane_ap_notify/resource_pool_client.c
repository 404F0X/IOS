/* Independent one-pop model for the NEW class-pool request. */
#include <stdint.h>
#include <string.h>

uint64_t resource_pool_client_pop(uint32_t capacity,uint32_t reader,
                                 uint32_t writer,const uint8_t *before,
                                 uint8_t *after,uint32_t *next_reader)
{
    uint64_t result=0;
    memcpy(after,before,(size_t)capacity*9);
    if(reader==writer) {*next_reader=reader;return 0;}
    uint32_t index=reader%capacity;
    if(!before[(size_t)index*9]) {*next_reader=reader;return 0;}
    memcpy(&result,before+(size_t)index*9+1,8);
    after[(size_t)index*9]=0;
    *next_reader=reader+1;
    return result;
}
