#include "bootstrap_svc.c"
int bootstrap_worker_eret(uint64_t saved,uint64_t pc,uint64_t sp,unsigned el,
    unsigned spsel,uint64_t result[4])
{
    if(el!=1||spsel!=1||(saved&~UINT64_C(0xf00003cf))||(saved&15)!=4||(pc&3)||!sp||(sp&15))return 0;
    result[0]=pc;result[1]=sp;result[2]=saved&0x3c0;result[3]=(saved>>28)&15;return 1;
}
static unsigned node_index(const uint64_t *threads,uint64_t address)
{unsigned k=0;while(k<3&&threads[k]!=address)++k;return k;}
/* A list/state model of wake and block, independent of CAS/CLZ/native callers. */
int bootstrap_worker_ready_change(unsigned char *heads,unsigned char *nodes,
    const uint64_t *threads,const unsigned char *priorities,unsigned char *states,
    unsigned index,int insert,uint64_t *mask,uint32_t *count)
{
    if(index>=3||priorities[index]>=64)return 0;
    unsigned p=priorities[index];uint64_t sentinel=0x50a5b8+16*p,thread=threads[index];
    unsigned char *head=heads+16*p,*node=nodes+16*index;
    if(insert){
        if(states[index]!=3)return 0;
        uint64_t tail=rd(head+8);wr(node,0);wr(node+8,tail);
        if(tail==sentinel)wr(head,thread);
        else{unsigned k=node_index(threads,tail);if(k==3)return 0;wr(nodes+16*k,thread);}
        wr(head+8,thread);*mask|=UINT64_C(1)<<p;++*count;states[index]=0;
    }else{
        if(states[index]||!*count)return 0;
        uint64_t next=rd(node),previous=rd(node+8);
        if(previous==sentinel)wr(head,next);
        else{unsigned k=node_index(threads,previous);if(k==3)return 0;wr(nodes+16*k,next);}
        if(next){unsigned k=node_index(threads,next);if(k==3)return 0;wr(nodes+16*k+8,previous);}
        else wr(head+8,previous);
        if(!rd(head))*mask&=~(UINT64_C(1)<<p);
        --*count;states[index]=3;
    }
    return 1;
}
