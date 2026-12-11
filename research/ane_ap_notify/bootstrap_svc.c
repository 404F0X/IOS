#include "bootstrap_scheduler.c"
/* Independent same-EL A64 SVC0 state transition and context layout. */
void bootstrap_svc_reference(uint64_t nzcv,uint64_t daif,uint64_t pc,uint64_t sp,
    uint64_t handler_sp,uint64_t vector,uint64_t result[6])
{
    result[0]=pc+4;result[1]=((nzcv&15)<<28)|(daif&0x3c0)|4;
    result[2]=UINT64_C(0x56000000);result[3]=sp;result[4]=vector;result[5]=handler_sp;
}
void bootstrap_svc_context(unsigned char *context,const uint64_t *gpr,
    const unsigned char *q,uint64_t sp,uint64_t pc,uint64_t pstate,
    uint64_t cpacr,uint64_t fpsr,uint64_t fpcr)
{
    memcpy(context,gpr,31*8);wr(context+0xf8,sp);wr(context+0x100,pc);
    wr(context+0x108,pstate);wr(context+0x110,cpacr);
    wr(context+0x118,fpsr);wr(context+0x120,fpcr);memcpy(context+0x128,q,512);
}

/* Recompute list cardinality and priorities from all64 heads and all known
 * thread nodes. Uses traversal/backlinks rather than target CLZ selection. */
int bootstrap_svc_ready(const unsigned char *heads,const uint64_t *threads,
    const unsigned char *nodes,const unsigned char *priorities,
    const unsigned char *states,unsigned number,uint64_t mask,uint32_t count)
{
    uint64_t observed_mask=0;unsigned observed_count=0;
    if(number>64)return 0;
    uint64_t visited=0;
    for(unsigned p=0;p<64;++p){
        uint64_t previous=0x50a5b8+16*p,current=rd(heads+16*p);
        if(current)observed_mask|=UINT64_C(1)<<p;
        while(current){
            unsigned k=0;while(k<number&&threads[k]!=current)++k;
            if(k==number||(visited&(UINT64_C(1)<<k))||priorities[k]!=p||states[k])return 0;
            if(rd(nodes+16*k+8)!=previous)return 0;
            visited|=UINT64_C(1)<<k;++observed_count;
            previous=current;current=rd(nodes+16*k);
        }
        if(rd(heads+16*p+8)!=previous)return 0;
    }
    return observed_mask==mask&&observed_count==count;
}
