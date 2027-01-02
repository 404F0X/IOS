#include "collapse_cleanup.h"
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;U sp;upl_collapse_cleanup_result*r;
 service_table_invoke_fn next;void*opaque;} Bridge;
static int invoke_collapse(void*opaque,const service_table_call*c,service_table_callee_result*out){
 Bridge*s=opaque;
 if(c->target==K(80e8418)){
  U x[31]={0};for(unsigned i=0;i<8;i++)x[i]=c->arguments[i];x[30]=c->return_pc;
  upl_object_collapse_result*r=&s->r->collapse;
  upl_object_collapse_reference(s->b,c->target,x,s->sp,s->next,s->opaque,r);
  s->r->collapse_calls++;s->r->reads+=r->reads;s->r->writes+=r->writes;
  *out=(service_table_callee_result){.value=r->value,.stop=r->stop,.missing=r->missing,.width=r->width,.status=r->status,.returned=r->returned};
  return !r->status&&r->returned;
 }
 if(s->next)return s->next(s->opaque,c,out);
 *out=(service_table_callee_result){.status=4,.stop=c->target,.missing=c->target};return 0;
}
int upl_collapse_cleanup_reference(const mapper_bus*b,U entry,const U x[31],U sp,unsigned profile,
 service_table_invoke_fn next,void*opaque,upl_collapse_cleanup_result*out){
 if(!out)return 4;
 memset(out,0,sizeof(*out));Bridge bridge={b,sp,out,next,opaque};
 out->status=upl_abort_cleanup_reference(b,entry,x,sp,profile,invoke_collapse,&bridge,&out->caller);
 out->reads+=out->caller.reads;out->writes+=out->caller.writes;out->actions=out->caller.actions;
 if(out->caller.finish_entered){out->stop=out->caller.finish.stop;out->missing=out->caller.finish.missing;out->width=out->caller.finish.width;}
 else{upl_abort_finish_result*r=&out->caller.objects.caller;out->stop=r->stop;out->missing=r->missing;out->width=r->width;}
 return out->status;
}
