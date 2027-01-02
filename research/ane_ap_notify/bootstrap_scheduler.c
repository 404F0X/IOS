/* Independent one-element priority-list insertion/removal invariant.
 * Other 63 heads must survive byte-for-byte. Target links end in the head
 * sentinel, while the forward end marker is NULL. */
#include <stdint.h>
#include <string.h>
static uint64_t rd(const void *p){uint64_t v;memcpy(&v,p,8);return v;}
static void wr(void *p,uint64_t v){memcpy(p,&v,8);}
int bootstrap_scheduler_change(unsigned char *heads,unsigned char *node,
    uint64_t thread,unsigned priority,uint64_t *mask,uint32_t *count,int insert)
{
    if(priority>=64)return 0;
    unsigned char *head=heads+16*priority;
    const uint64_t sentinel=0x50a5b8+16*priority;
    if(insert){
        if(rd(head)||rd(head+8)!=sentinel||rd(node)||rd(node+8))return 0;
        wr(head,thread);wr(head+8,thread);wr(node,0);wr(node+8,sentinel);
        *mask|=(uint64_t)1<<priority;++*count;
    }else{
        if(rd(head)!=thread||rd(head+8)!=thread||rd(node)||rd(node+8)!=sentinel||!*count)return 0;
        wr(head,0);wr(head+8,sentinel);*mask&=~((uint64_t)1<<priority);--*count;
        /* Actual unlink intentionally leaves removed node's old links. */
    }
    return 1;
}

uint64_t bootstrap_scheduler_pick(const unsigned char *heads,uint64_t mask)
{
    /* Priority ordering as a list invariant, independent of target CLZ. */
    for(int p=63;p>=0;--p)if(mask&((uint64_t)1<<p))return rd(heads+16*p);
    return 0;
}

void bootstrap_scheduler_context(const unsigned char *context,uint64_t *gpr,
    unsigned char *simd,uint64_t *system)
{
    /* Constructor/context ABI:31 GPR;SP/ELR/SPSR;CPACR;FPSR/FPCR;32 Q. */
    memcpy(gpr,context,31*8);memcpy(simd,context+0x128,32*16);
    const unsigned offsets[]={0xf8,0x100,0x108,0x110,0x118,0x120};
    for(unsigned i=0;i<6;++i)system[i]=rd(context+offsets[i]);
}
