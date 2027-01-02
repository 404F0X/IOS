#include "bootstrap_context.c"
#include "bootstrap_scheduler.c"

void bootstrap_adopt_complete_context(void *destination,uint64_t stack_top)
{
    uint8_t *p=destination;
    uint64_t pc=0x9c254;
    uint32_t mode=4;
    bootstrap_context_prefix(destination,0,1);
    stack_top&=~UINT64_C(15);
    memcpy(p+0xf8,&stack_top,8);
    memcpy(p+0x100,&pc,8);
    memcpy(p+0x108,&mode,4);
}

int bootstrap_adopt_ready(void *destination,void *node,uint64_t thread,
                         uint64_t *mask,uint32_t *count)
{
    uint8_t *heads=destination;
    for(unsigned i=0;i<64;++i){wr(heads+16*i,0);wr(heads+16*i+8,0x50a5b8+16*i);}
    *mask=0;*count=0;
    return bootstrap_scheduler_change(heads,node,thread,1,mask,count,1);
}
