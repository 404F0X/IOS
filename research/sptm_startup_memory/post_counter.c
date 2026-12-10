#include <stdint.h>
/* Four distinct enumerated CTXR_EL1 shadows; ACC_EL2 controls are separate. */
struct post_bank { uint64_t ctxr[4]; unsigned writes; };
int post_counter_write(struct post_bank *b, uint64_t pc, uint32_t word, uint64_t val)
{
    static const uint32_t pcs[12]={0x768cc,0x768d0,0x768d4,0x768d8,
        0x768f8,0x76908,0x76918,0x76928,0x76948,0x76958,0x76968,0x76978};
    unsigned n=b->writes,slot=n%4;
    if(n>=12 || pc!=UINT64_C(0xfffffff027000000)+pcs[n] ||
       word!=0xd518b548+slot*0x20) return -1;
    b->ctxr[slot]=val; b->writes++;
    return 0;
}
