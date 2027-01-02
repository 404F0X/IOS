/* Finite ABI reference. These functions never manufacture an IOSurface,
 * IOMemoryDescriptor, IOMapper translation, or an ANEH program. */
#include <stdint.h>
#include <string.h>
typedef uint64_t U;
typedef struct { U driver, memory_descriptor, out_command, out_iova, mapper, one; } MapArguments;
U ane_program_memory_descriptor(const uint8_t *surface){U value;memcpy(&value,surface+0x30,8);return value;}
void ane_program_map_arguments(U driver,U memory_descriptor,U descriptor,U mapper,MapArguments *a){
    *a=(MapArguments){driver,memory_descriptor,descriptor+0x30,descriptor+0x10,mapper,1};
}
/* Actual stack locals before the trace call and first device-variant read. */
void ane_program_map_prefix(uint8_t frame[0xD0],U guard){
    U zero=0;uint32_t count=0;
    memcpy(frame+0x68,&guard,8);memcpy(frame+0x28,&zero,8);memcpy(frame+0x24,&count,4);
    memset(frame+0x58,0,16);memset(frame+0x30,0,32);
}
/* Target OutputHost32/64 receive an existing IOVM segment. The address has
 * already been chosen by the DMA/mapper service, not by these formatters. */
int ane_program_output32(U address,U length,uint8_t *segments,uint32_t index){
    uint32_t a=(uint32_t)address,n=(uint32_t)length,offset=index<<3;
    memcpy(segments+offset,&a,4);memcpy(segments+offset+4,&n,4);return 1;
}
int ane_program_output64(U address,U length,uint8_t *segments,uint32_t index){
    uint32_t offset=index<<4;
    memcpy(segments+offset,&address,8);memcpy(segments+offset+8,&length,8);return 1;
}
/* The actual mapper tail loads both scratch representations, selects by
 * driver+e118>0x6f, then writes IOVA before the DMA-command object pointer. */
void ane_program_map_output(uint32_t variant,const void *segment32,const void *segment64,
    U command,U *out_iova,U *out_command){
    uint32_t a32;U a64;
    memcpy(&a32,segment32,4);memcpy(&a64,segment64,8);
    *out_iova=variant>0x6f?a64:a32;*out_command=command;
}
