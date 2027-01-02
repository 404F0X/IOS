#include <stdint.h>
#include <stddef.h>
/* Readable meaning of8a09c..8a0d8, retaining the exact CCMP/HS boundary. */
int caller_prefix_io_check(const uint64_t *rows,size_t count,uint64_t physical_base,
                          uint64_t physical_end,size_t *bad_index)
{
    for(size_t i=0;i<count;i++) {
        uint64_t address=rows[i*3],length=rows[i*3+1],end=address+length;
        *bad_index=i;
        if(address&0x3fff) return 1;
        if(length&0x3fff) return 2;
        if(end<address) return 3;
        if(address<physical_end && end>=physical_base) return 4;
    }
    *bad_index=count;
    return 0;
}
