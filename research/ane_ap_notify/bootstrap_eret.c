/* Independent bounded EL1h -> EL1t return-state arithmetic. */
#include <stdint.h>
#include "bootstrap_scheduler.c"
int bootstrap_eret_reference(uint64_t saved,uint64_t pc,uint64_t sp,
    unsigned current_el,unsigned spsel,uint64_t output[4])
{
    if(current_el!=1||spsel!=1||(saved&~UINT64_C(0xf00003cf))||(saved&15)!=4)return 0;
    if((pc&3)||!sp||(sp&15))return 0;
    output[0]=pc;output[1]=sp;output[2]=saved&0x3c0;output[3]=(saved>>28)&15;
    return 1;
}
