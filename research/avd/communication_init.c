/* Independent object/geometry semantics, not an A64 instruction interpreter. */
#include <stdint.h>
#include <string.h>
static void qword(void *p,unsigned offset,uint64_t v){memcpy((char *)p+offset,&v,8);}
static void dword(void *p,unsigned offset,uint32_t v){memcpy((char *)p+offset,&v,4);}
void communication_prefix(void *communication,uint64_t backing,uint64_t tracker){
    /* New buffer follows the inner register accessor. Readiness is cleared
       until all eight frame-allocation calls have been attempted. */
    qword(communication,0x120,backing);
    ((unsigned char *)communication)[0x8d8]=0;
    qword(communication,0x130+0x20,tracker);
}
uint64_t frame_capacity(uint64_t size,uint64_t alignment){
    return (size+alignment-1)&~(alignment-1);
}
void communication_failure_finish(void *communication){
    /* Each failed frame acquisition releases its tracker and clears the
       published reference. The ctor ignores these eight status returns. */
    for(unsigned i=0;i<8;i++)qword(communication,0x130+0x88*i+0x20,0);
    dword(communication,0x570,0xb88d8);
    ((unsigned char *)communication)[0x8d8]=1;
    dword(communication,0x5b8,4);
    ((unsigned char *)communication)[0x5cc]=1;
}
