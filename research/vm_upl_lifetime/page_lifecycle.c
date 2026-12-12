#include "page_lifecycle.h"
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;unsigned profile;service_table_invoke_fn next;void*opaque;vm_page_lifecycle_result*r;} Link;
static int dispatch(void*opaque,const service_table_call*c,service_table_callee_result*out){
 Link*l=opaque;
 if(c->target==K(810b0b0)&&l->r->lookup_calls<2){
  vm_page_lookup_result*v=&l->r->lookup[l->r->lookup_calls++];
  int s=vm_page_lookup_reference(l->b,c->arguments[0],c->arguments[1],c->return_pc,l->profile,dispatch,l,v);
  l->r->reads+=v->reads;l->r->writes+=v->writes;l->r->actions+=v->actions;
  *out=(service_table_callee_result){.value=v->value,.stop=v->stop,.missing=v->missing,.width=v->width,.status=v->status,.returned=v->returned};
  return !s&&v->returned;
 }
 l->r->pending=*c;
 if(l->next)return l->next(l->opaque,c,out);
 *out=(service_table_callee_result){.status=4,.stop=c->target,.missing=c->target};return 0;
}
#define TAKE(v) do{r->reads+=(v).reads;r->writes+=(v).writes;r->actions+=(v).actions; r->status=(v).status;r->stop=(v).stop;r->missing=(v).missing;r->width=(v).width;if(r->status)return(int)r->status;}while(0)
int vm_page_lifecycle_reference(const mapper_bus*b,const U ins[2][31],U isp,
 const U upl[31],U usp,U ret,unsigned profile,service_table_invoke_fn next,void*opaque,vm_page_lifecycle_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));Link l={b,profile,next,opaque,r};
 r->stage=1;upl_object_lock_reference(b,K(80e9f58),ins[0][1],ret,profile,dispatch,&l,&r->lock);TAKE(r->lock);
 for(unsigned i=0;i<2;i++){r->stage=2+i;vm_page_insert_reference(b,ins[i],isp,ret,profile,dispatch,&l,&r->insert[i]);TAKE(r->insert[i]);}
 r->stage=4;upl_object_unlock_reference(b,ins[0][1]+8,ret,profile,dispatch,&l,&r->unlock);TAKE(r->unlock);
 r->stage=5;upl_abort_context_pages_reference(b,upl,usp,profile,dispatch,&l,&r->abort);TAKE(r->abort);
 r->value=r->abort.value;r->returned=r->abort.returned;return 0;
}
