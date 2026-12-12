#include "abort_context_cleanup.h"
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;upl_abort_context_cleanup_result*r;unsigned profile;
 service_table_invoke_fn next;void*opaque;} Bridge;
static int invoke_lock(void*opaque,const service_table_call*c,service_table_callee_result*out){
 Bridge*s=opaque;
 if(c->target==K(80e9f58)){
  upl_object_lock_result*r=&s->r->lock;
  upl_object_lock_reference(s->b,c->target,c->arguments[0],c->return_pc,s->profile,s->next,s->opaque,r);
  s->r->object_lock_calls++;s->r->reads+=r->reads;s->r->writes+=r->writes;s->r->actions+=r->actions;
  *out=(service_table_callee_result){.value=r->value,.stop=r->stop,.missing=r->missing,.width=r->width,.status=r->status,.returned=r->returned};
  return !r->status&&r->returned;
 }
 if(s->next)return s->next(s->opaque,c,out);
 *out=(service_table_callee_result){.status=4,.stop=c->target,.missing=c->target};return 0;
}
static int stop(upl_abort_context_cleanup_result*out,unsigned status,U pc,U missing,U width){
 out->status=status;out->stop=pc;out->missing=missing;out->width=width;return(int)status;
}
int upl_abort_context_cleanup_reference(const mapper_bus*b,const U x[31],U sp,unsigned profile,
 service_table_invoke_fn invoke,void*opaque,upl_abort_context_cleanup_result*out){
 if(!out)return 4;
 memset(out,0,sizeof(*out));Bridge bridge={b,out,profile,invoke,opaque};upl_abort_context_result*c=&out->context;
 int status=upl_abort_context_reference(b,K(80ffe00),x,sp,profile,invoke_lock,&bridge,c);
 out->reads+=c->reads;out->writes+=c->writes;out->actions+=c->actions;
 if(status||!c->reached_boundary)return stop(out,status,c->stop,c->missing,c->width);
 if(c->stop==K(810054c)||c->stop==K(81005d4)||c->stop==K(8100608)){
  U required=(UINT64_C(1)<<19)|(UINT64_C(1)<<21)|(UINT64_C(1)<<25);
  if((c->valid_register_mask&required)!=required)return stop(out,4,c->stop,required&~c->valid_register_mask,0);
  out->early_entered=1;upl_abort_return_result*f=&out->early;
  status=upl_abort_return_reference(b,c->stop,c->registers,c->sp,profile,invoke,opaque,f);
  out->reads+=f->reads;out->writes+=f->writes;out->value=f->value;out->returned=f->returned;
  return stop(out,status,f->stop,f->missing,f->width);
 }
 if(c->stop!=K(80fffa8)&&c->stop!=K(80fffec))return stop(out,4,c->stop,c->stop,0);
 out->page_setup_entered=1;upl_abort_page_setup_result*s=&out->setup;
 status=upl_abort_page_setup_reference(b,c->stop,c->registers,c->sp,invoke,opaque,s);
 out->reads+=s->reads;out->writes+=s->writes;
 if(status||!s->reached_boundary)return stop(out,status,s->stop,s->missing,s->width);
 if(s->stop!=K(81003bc)&&s->stop!=K(81000f0))return stop(out,4,s->stop,s->stop,0);
 out->finish_entered=1;upl_collapse_cleanup_result*f=&out->finish;
 status=upl_collapse_cleanup_reference(b,s->stop,s->registers,c->sp,profile,invoke,opaque,f);
 out->reads+=f->reads;out->writes+=f->writes;out->actions+=f->actions;
 out->value=f->caller.finish.value;out->returned=f->caller.finish.returned;
 return stop(out,status,f->stop,f->missing,f->width);
}
