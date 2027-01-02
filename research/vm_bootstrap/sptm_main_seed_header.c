/* Real post-DT caller; reuse the same reconstructed target memmove engine. */
#include "sptm_main_seed_header.h"
#include <string.h>

int vm_sptm_main_seed_header_reference(const mapper_bus*b,mapper_word entry,
 const mapper_word input[31],const mapper_word q[64],mapper_word sp,mapper_word nzcv,
 unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_main_bootargs_result*r){
 if(!r)return 4;
 mapper_word base=entry-0x73698,x[31]={0};if(input)memcpy(x,input,sizeof(x));
 x[19]=base+0xa5084;x[1]=base+0xfb70;x[0]=x[19];x[2]=8;x[3]=0x48;x[30]=base+0x736b8;
 int status=vm_sptm_memmove_at_reference(b,base,base+0x6dc30,x,q,sp,nzcv,x[30],profile,invoke,opaque,r);
 if(status)return status;
 r->x[2]=r->x[19]+8;r->x[0]=base+0x6920;r->x[1]=0x40;r->x[30]=base+0x736cc;
 r->pending=(service_table_call){.pc=base+0x736c8,.target=base+0x751f0,
  .return_pc=base+0x736cc,.defined_argument_mask=7};
 for(unsigned i=0;i<8;i++)r->pending.arguments[i]=r->x[i];
 service_table_callee_result child={.status=4,.stop=base+0x751f0,.missing=base+0x751f0};
 if(invoke)invoke(opaque,&r->pending,&child);
 r->status=child.status?child.status:4;r->pc=r->stop=child.stop?child.stop:base+0x751f0;
 r->missing=child.missing?child.missing:base+0x751f0;r->width=child.width;r->returned=0;r->value=r->x[0];
 return(int)r->status;
}
