#include "abort_pages.h"
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
static int stop(upl_abort_pages_result*r,unsigned s,U pc,U a,U n){
 r->status=s;r->stop=pc;r->missing=a;r->width=n;return(int)s;
}
int upl_abort_context_pages_reference(const mapper_bus*b,const U input[31],U sp,unsigned profile,
 service_table_invoke_fn invoke,void*opaque,upl_abort_pages_result*out){
 if(!out)return 4;
 memset(out,0,sizeof(*out));upl_abort_context_cleanup_result*p=&out->prefix;
 int status=upl_abort_context_cleanup_reference(b,input,sp,profile,invoke,opaque,p);
 out->reads=p->reads;out->writes=p->writes;out->actions=p->actions;
 if(status!=4||p->stop!=K(8100048)){
  out->value=p->value;out->returned=p->returned;return stop(out,status,p->stop,p->missing,p->width);
 }
 upl_abort_range_result*first=&p->finish.caller.objects.caller.page;
 if(first->status||!first->reached_boundary)return stop(out,4,p->stop,p->stop,0);
 out->loop_entered=1;out->pages=1;U*x=out->registers;
 memcpy(x,p->setup.registers,sizeof(out->registers));
 x[19]=first->offset;x[20]=first->work;x[26]=first->work_count;x[24]+=0x4000;
 for(;;){
  upl_abort_page_setup_result*s=&out->setup;
  status=upl_abort_page_setup_reference(b,K(8100048),x,sp,invoke,opaque,s);
  out->reads+=s->reads;out->writes+=s->writes;
  if(status||!s->reached_boundary)return stop(out,status,s->stop,s->missing,s->width);
  if(s->stop!=K(81000f0))return stop(out,4,s->stop,s->stop,0);
  memcpy(x,s->registers,sizeof(out->registers));upl_abort_range_result*page=&out->page;
  status=upl_abort_range_reference(b,K(81000f0),x,sp,invoke,opaque,page);
  out->reads+=page->reads;out->writes+=page->writes;out->actions+=page->actions;
  if(status||!page->reached_boundary)return stop(out,status,page->stop,page->missing,page->width);
  out->pages++;x[19]=page->offset;x[20]=page->work;x[26]=page->work_count;x[24]+=0x4000;
  if(x[24]>=x[22])break;
 }
 if((uint32_t)x[26]){
  U work=0;
  if(!b||!b->read||!b->read(b->opaque,K(81003a4),sp+0x50,8,&work))return stop(out,1,K(81003a4),sp+0x50,8);
  out->reads++;x[20]=work;
  service_table_call*c=&out->pending;*c=(service_table_call){.pc=K(81003b0),.target=K(811097c),.return_pc=K(81003b4),.defined_argument_mask=15};
  c->arguments[0]=x[21];c->arguments[1]=0;c->arguments[2]=work;c->arguments[3]=(uint32_t)x[26];
  service_table_callee_result r={.status=4,.stop=c->target,.missing=c->target};
  if(invoke)invoke(opaque,c,&r);
  if(r.status||!r.returned)return stop(out,r.status?r.status:4,r.stop,r.missing,r.width);
  memset(c,0,sizeof(*c));
 }
 upl_collapse_cleanup_result*f=&out->finish;
 status=upl_collapse_cleanup_reference(b,K(81003bc),x,sp,profile,invoke,opaque,f);
 out->reads+=f->reads;out->writes+=f->writes;out->actions+=f->actions;
 out->value=f->caller.finish.value;out->returned=f->caller.finish.returned;
 return stop(out,status,f->stop,f->missing,f->width);
}
