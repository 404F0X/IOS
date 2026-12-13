/* Preserve the actual post-CTRR caller while entering its layout callee. */
#include "sptm_post_layout_state.h"
#include <string.h>
typedef mapper_word U;
typedef struct {U base;service_table_invoke_fn invoke;void*opaque;} Join;
static int defer(void*opaque,const service_table_call*c,service_table_callee_result*r){
 Join*j=opaque;
 if(c->pc==j->base+0x74f8c&&c->target==j->base+0x88770&&c->return_pc==j->base+0x74f90){
  memset(r,0,sizeof(*r));r->status=4;r->stop=c->target;r->missing=c->target;return 0;
 }
 return j->invoke?j->invoke(j->opaque,c,r):0;
}
int vm_sptm_post_layout_state_at_reference(const mapper_bus*b,U base,U entry,
 const sptm_boot_allocate_state*input,unsigned profile,service_table_invoke_fn invoke,
 void*opaque,sptm_post_layout_state_result*r,sptm_boot_allocate_state*out){
 if(!r)return 4;
 memset(r,0,sizeof(*r));if(out)memset(out,0,sizeof(*out));r->stage=1;
 const U consumed=(UINT64_C(1)<<21)|(UINT64_C(1)<<28);
 if(!input||!input->sp_known||(input->known_mask&consumed)!=consumed||entry!=base+0x74efc){r->status=4;r->stop=entry;r->missing=entry;return 4;}
 Join join={base,invoke,opaque};sptm_boot_post_ctrr_result*p=&r->post;
 vm_sptm_boot_post_ctrr_at_reference(b,base,entry,input->x,input->sp,base+0x74f90,profile,defer,&join,p);
 r->pending=p->pending;r->status=p->status;r->stop=p->stop;r->missing=p->missing;r->width=p->width;
 if(p->status!=4||p->pending.pc!=base+0x74f8c||p->pending.target!=base+0x88770||p->pending.return_pc!=base+0x74f90||p->pending.defined_argument_mask!=15)return(int)r->status;
 /* The completed real helpers preserve X19..29. The caller explicitly
  * defines X19/22/23, X0..4, X8 and LR. Other volatile values are unknown.
  * No helper RAM or completed CPU is imported to construct this state. */
 sptm_boot_allocate_state call=*input;
 call.known_mask=input->known_mask&(UINT64_C(0x3ffc0000));
 memcpy(call.x,p->layout_arguments,4*sizeof(U));call.x[4]=0;call.x[8]=p->old_phase;
 call.x[19]=base+0x58268;call.x[22]=base+0xa5000;call.x[23]=0x3fff;call.x[30]=base+0x74f90;
 call.known_mask|=UINT64_C(0x4000011f)|(UINT64_C(1)<<19)|(UINT64_C(3)<<22);
 call.nzcv_known=0;
 /* Layout's entry saves X19..29 before defining its own temporaries. */
 if((call.known_mask&UINT64_C(0x3ff8000f))!=UINT64_C(0x3ff8000f))return(int)r->status;
 r->stage=2;sptm_boot_layout_entry_state s;sptm_boot_layout_entry_result*l=&r->layout;
 vm_sptm_boot_layout_entry_state_at_reference(b,base,base+0x88770,call.x,call.sp,base+0x74f90,profile,invoke,opaque,l,&s);
 r->pending=l->pending;r->status=l->status;r->stop=l->stop;r->missing=l->missing;r->width=l->width;
 if(out&&!l->status){memcpy(out->x,s.x,sizeof(s.x));out->known_mask=s.known_mask;out->sp=s.sp;out->nzcv=s.nzcv;out->sp_known=s.sp_known;out->nzcv_known=s.nzcv_known;}
 if(!l->status&&l->stop==base+0x88a78)r->stage=3;
 return(int)r->status;
}
