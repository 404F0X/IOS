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
static int lifecycle(const mapper_bus*b,const U ins[2][31],U isp,
 const U upl[31],U usp,U ret,unsigned profile,service_table_invoke_fn next,void*opaque,
 unsigned create_activity,vm_page_lifecycle_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));Link l={b,profile,next,opaque,r};
 r->stage=1;upl_object_lock_reference(b,K(80e9f58),ins[0][1],ret,profile,dispatch,&l,&r->lock);TAKE(r->lock);
 for(unsigned i=0;i<2;i++){r->stage=2+i;vm_page_insert_reference(b,ins[i],isp,ret,profile,dispatch,&l,&r->insert[i]);TAKE(r->insert[i]);}
 if(create_activity){
  /* Actual vm_object_upl_request post-lock slice80F9D18..80F9D24.
   * Creation retains the reference that abort must later release. */
  U activity=0,object=ins[0][1];r->stage=6;
  if(!b||!b->read||!b->read(b->opaque,K(80f9d18),object+0x78,4,&activity)){
   r->status=1;r->stop=K(80f9d18);r->missing=object+0x78;r->width=4;return 1;
  }
  r->reads++;
  if(!b->write||!b->write(b->opaque,K(80f9d20),object+0x78,4,(uint32_t)(activity+1))){
   r->status=2;r->stop=K(80f9d20);r->missing=object+0x78;r->width=4;return 2;
  }
  r->writes++;
  if((uint32_t)activity==UINT32_MAX){r->status=4;r->stop=K(80fab70);r->missing=r->stop;return 4;}
 }
 r->stage=4;upl_object_unlock_reference(b,ins[0][1]+8,ret,profile,dispatch,&l,&r->unlock);TAKE(r->unlock);
 r->stage=5;upl_abort_context_pages_reference(b,upl,usp,profile,dispatch,&l,&r->abort);TAKE(r->abort);
 r->value=r->abort.value;r->returned=r->abort.returned;return 0;
}
int vm_page_lifecycle_reference(const mapper_bus*b,const U ins[2][31],U isp,
 const U upl[31],U usp,U ret,unsigned profile,service_table_invoke_fn next,void*opaque,vm_page_lifecycle_result*r){
 return lifecycle(b,ins,isp,upl,usp,ret,profile,next,opaque,0,r);
}
int vm_page_lifecycle_creation_reference(const mapper_bus*b,const U ins[2][31],U isp,
 const U upl[31],U usp,U ret,unsigned profile,service_table_invoke_fn next,void*opaque,vm_page_lifecycle_result*r){
 return lifecycle(b,ins,isp,upl,usp,ret,profile,next,opaque,1,r);
}
