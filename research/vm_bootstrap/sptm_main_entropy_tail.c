/* Real caller length publication and second chosen entropy extraction. */
#include "sptm_main_entropy_tail.h"
#include <string.h>
int vm_sptm_main_entropy_tail_reference(const mapper_bus*b,mapper_word entry,
 const mapper_word input[31],mapper_word sp,unsigned profile,
 service_table_invoke_fn invoke,void*opaque,sptm_main_entropy_tail_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));if(input)memcpy(r->x,input,sizeof(r->x));r->sp=sp;
 mapper_word base=entry-0x736cc,*x=r->x;
 r->defined_mask=UINT64_C(0x3ff80000)|1; /* X19..29 and returned X0 */
 if(profile!=8){r->status=3;r->stop=entry;r->missing=profile;return 3;}
 x[8]=x[0]+8;r->seed_total=x[8];
 if(!b||!b->write||!b->write(b->opaque,base+0x736d0,x[19]+0x4c,8,x[8])){
  r->status=2;r->stop=base+0x736d0;r->missing=x[19]+0x4c;r->width=8;return 2;
 }
 r->writes++;
 x[0]=base+0x692c;x[2]=base+0x581a0;x[1]=0x80;x[30]=base+0x736ec;
 vm_sptm_boot_entropy_reference(b,base+0x751f0,x,sp,x[30],profile,invoke,opaque,&r->cl4);
 r->reads+=r->cl4.reads;r->writes+=r->cl4.writes;r->actions+=r->cl4.actions;
 if(r->cl4.status||!r->cl4.returned){r->pending=r->cl4.pending;r->status=r->cl4.status?r->cl4.status:4;r->stop=r->cl4.stop;r->missing=r->cl4.missing;r->width=r->cl4.width;r->defined_mask=0;return(int)r->status;}
 x[0]=r->cl4.value;r->value=x[0];mapper_word difference=x[0]-0x80;
 r->nzcv=((difference>>63)<<3)|((difference==0)<<2)|((x[0]>=0x80)<<1)|((((x[0]^0x80)&(x[0]^difference))>>63)&1);
 if(difference){r->status=4;r->stop=r->missing=base+0x74b1c;r->pending=(service_table_call){.pc=base+0x736f0,.target=base+0x74b1c};return 4;}
 r->stop=base+0x736f4;return 0;
}
