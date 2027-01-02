/* Aggregate actual writer -> metadata-selected TLBI issue boundary.
 * All RAM, architecture policy and private frames remain owned by the Bus. */
#include "sptm_permissions_tlb.h"
#include <string.h>
typedef mapper_word U;
typedef struct {U base;service_table_invoke_fn invoke;void*opaque;} Join;
static int defer_dispatch(void*opaque,const service_table_call*call,service_table_callee_result*r){
 Join*j=opaque;
 if(call->pc==j->base+0x8783c&&call->target==j->base+0x86c4c&&call->return_pc==j->base+0x87840){
  memset(r,0,sizeof(*r));r->status=4;r->stop=call->target;r->missing=call->target;return 0;
 }
 return j->invoke?j->invoke(j->opaque,call,r):0;
}
static void writer_result(sptm_permissions_tlb_result*r){
 r->pending=r->writer.pending;r->value=r->writer.value;r->stop=r->writer.stop;r->missing=r->writer.missing;r->width=r->writer.width;r->reads=r->writer.reads;r->writes=r->writer.writes;r->actions=r->writer.actions;r->status=r->writer.status;
}
int vm_sptm_permissions_tlb_state_at_reference(const mapper_bus*b,U base,U entry,const sptm_permissions_tlb_state*input,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_permissions_tlb_result*r,sptm_permissions_tlb_state*out){
 if(!r)return 4;
 memset(r,0,sizeof(*r));if(out)memset(out,0,sizeof(*out));
 if(!input||entry!=base+0x877a8||!input->sp_known||(input->known_mask&3)!=3){r->status=4;r->stop=entry;r->missing=entry;return 4;}
 r->stage=1;Join join={base,invoke,opaque};sptm_page_permissions_state w;
 vm_sptm_page_permissions_state_at_reference(b,base,entry,input->x,input->sp,ret,profile,defer_dispatch,&join,&r->writer,&w);
 writer_result(r);
 /* The older writer receives a raw register array. Conservatively retain
  * caller unknown bits at a partial stop; the joined boundary below has
  * separately established X0..3 and the live frame/BL-produced registers. */
 w.known_mask&=input->known_mask;
 if(out){memcpy(out->x,w.x,sizeof(w.x));out->known_mask=w.known_mask;out->sp=w.sp;out->sp_known=w.sp_known;out->nzcv=w.nzcv;out->nzcv_known=w.nzcv_known;}
 service_table_call*p=&r->writer.pending;
 if(r->writer.status!=4||p->pc!=base+0x8783c||p->target!=base+0x86c4c||p->return_pc!=base+0x87840||r->writer.stop!=p->target)return(int)r->status;
 if(p->defined_argument_mask!=15||memcmp(p->arguments,w.x,sizeof(p->arguments))||w.x[30]!=p->return_pc)return(int)r->status;
 sptm_tlb_dispatch_state state={.known_mask=w.known_mask,.sp=w.sp,.nzcv=w.nzcv,.sp_known=w.sp_known,.nzcv_known=w.nzcv_known};memcpy(state.x,w.x,sizeof(state.x));
 /* At the actual8783C BL, these are produced by writer/leaf instructions.
  * Inherited X4..7,X13..18,X21..28 keep the original caller known mask. */
 const U produced=UINT64_C(15)|(UINT64_C(0x1f)<<8)|(UINT64_C(3)<<19)|(UINT64_C(3)<<29);
 state.known_mask|=produced;
 r->stage=2;r->callee_joined=1;memset(&r->pending,0,sizeof(r->pending));sptm_tlb_dispatch_state end;
 vm_sptm_tlb_dispatch_state_at_reference(b,base,p->target,&state,p->return_pc,profile,invoke,opaque,&r->dispatch,&end);
 r->pending=r->dispatch.pending;r->value=r->dispatch.value;r->stop=r->dispatch.stop;r->missing=r->dispatch.missing;r->width=r->dispatch.width;r->reads+=r->dispatch.reads;r->writes+=r->dispatch.writes;r->actions+=r->dispatch.actions;r->status=r->dispatch.status;
 if(out)*out=end;
 /* This component never fabricates the writer's post-call epilogue. */
 if(r->dispatch.returned){r->status=4;r->stop=p->return_pc;r->missing=p->return_pc;r->width=0;}
 return(int)r->status;
}
