#include "delayed_queue.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;upl_delayed_queue_result*r;
 service_table_invoke_fn next;void*opaque;jmp_buf escape;} Link;
static void halt(Link*l,unsigned s,U pc,U a,U n){l->r->status=s;l->r->stop=pc;l->r->missing=a;l->r->width=n;longjmp(l->escape,1);}
static U get(Link*l,U pc,U a,unsigned n){U v=0;if(!l->b||!l->b->read||!l->b->read(l->b->opaque,pc,a,n,&v))halt(l,1,pc,a,n);l->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;}
static void put(Link*l,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;if(!l->b||!l->b->write||!l->b->write(l->b->opaque,pc,a,n,v))halt(l,2,pc,a,n);l->r->writes++;}
static U call(Link*l,U pc,U target,const U a[8],U mask,U ret){
 service_table_call*c=&l->r->pending;*c=(service_table_call){.pc=pc,.target=target,.return_pc=ret,.defined_argument_mask=mask};memcpy(c->arguments,a,8*sizeof(U));
 service_table_callee_result v={.status=4,.stop=target,.missing=target};if(l->next)l->next(l->opaque,c,&v);
 if(v.status||!v.returned)halt(l,v.status?v.status:4,v.stop,v.missing,v.width);
 memset(c,0,sizeof(*c));return v.value;
}
/* Target pressure-update helper80F78BC. Its enabled==0 branch is complete;
 * enabled policies retain the first genuine policy/counter dependency. */
static void pressure(Link*l){
 U enabled=get(l,K(80f78dc),K(ab5d8d8),4);
 if(!enabled)return;
 U pages=get(l,K(80f78e8),K(ab35b60),4),maximum=get(l,K(80f78f0),K(aba2ac0),8)>>14;
 maximum=(uint32_t)(maximum-get(l,K(80f78fc),K(aba0bf0),4));
 U percent=maximum?pages*100/maximum:0;put(l,K(80f7914),K(ab9a8a8),4,percent);
 if(get(l,K(80f791c),K(ab9aa60),4))return;
 /* This branch next samples CPU time; do not invent its CPU/counter bank. */
 halt(l,4,K(80f793c),K(80f793c),0);
}
static U compressor_shortage(Link*l){
 if(!get(l,K(8489b90),K(ab35b5c),1))return 0;
 U available=get(l,K(8489b9c),K(ab35b60),4),threshold=get(l,K(8489ba4),K(ab9aba8),4);
 if(available>threshold)return 0;
 U value=get(l,K(8489bb4),K(ab9aaf8),8);put(l,K(8489bbc),K(ab9aaf8),8,value+1);
 U first=get(l,K(8489bc4),K(ab9ab88),4),limit=get(l,K(8489bcc),K(ab9ab8c),4);
 if(first>=limit){
  value=get(l,K(8489bdc),K(ab9ab00),8);put(l,K(8489be4),K(ab9ab00),8,value+1);
  first=get(l,K(8489bec),K(ab9aba0),4);limit=get(l,K(8489bf4),K(ab9aba4),4);
  if(first<limit)return 0;
 }
 halt(l,4,K(8489c08),K(8489c08),0);return 0;
}
static U footprint(Link*l,U total,U ret){
 l->r->footprint_entered=1;l->r->available=(uint32_t)total;
 put(l,K(8480034),K(ab35b60),4,total);pressure(l);
 U available=get(l,K(848003c),K(ab35b60),4),critical=get(l,K(8480044),K(ab9aa6c),4);
 if(available<=critical){
  U enabled=get(l,K(8480054),K(ab9aa34),4),pressure_limit=get(l,K(848005c),K(ab9a8c4),4);
  if(enabled||available<=pressure_limit){
   int32_t count=(int32_t)get(l,K(8480074),K(ab358dc),4);
   if(count>0){
    U length=(U)(uint32_t)count*48;
    for(U offset=0;offset<length;offset+=48){
     U table=get(l,K(8480090),K(ab9a920),8),record=table+offset;
     U event=get(l,K(848009c),record+8,8),a[8]={record+0x2c,event};
     (void)call(l,K(84800a0),K(8049488),a,3,K(84800a4));
    }
   }
  }
 }
 U shortage=compressor_shortage(l);
 if(shortage&&get(l,K(84800bc),K(aba0dc0),4)==1){U a[8]={K(ab9a968),0,0};return call(l,K(84800e8),K(8047c54),a,7,ret);}
 return shortage;
}
static int dispatch(void*opaque,const service_table_call*c,service_table_callee_result*out){
 Link*l=opaque;
 if(c->target==K(848001c)){
  U v=footprint(l,c->arguments[0],c->return_pc);
  *out=(service_table_callee_result){.value=v,.stop=c->return_pc,.returned=1};return 1;
 }
 if(l->next)return l->next(l->opaque,c,out);
 *out=(service_table_callee_result){.status=4,.stop=c->target,.missing=c->target};return 0;
}
int upl_memorystatus_pages_update_reference(const mapper_bus*b,U total,U ret,
 service_table_invoke_fn next,void*opaque,upl_delayed_queue_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));Link l={.b=b,.r=r,.next=next,.opaque=opaque};
 if(!setjmp(l.escape)){r->value=footprint(&l,total,ret);r->stop=ret;r->returned=1;}
 return(int)r->status;
}
int upl_delayed_queue_reference(const mapper_bus*b,const U input[31],U sp,unsigned profile,
 service_table_invoke_fn next,void*opaque,upl_delayed_queue_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));Link l={.b=b,.r=r,.next=next,.opaque=opaque};
 if(!setjmp(l.escape)){
  upl_delayed_work_reference(b,K(811097c),input,sp,profile,dispatch,&l,&r->queue);
  r->status=r->queue.status;r->stop=r->queue.stop;r->missing=r->queue.missing;r->width=r->queue.width;
  r->value=r->queue.value;r->returned=r->queue.returned;
 }
 r->reads+=r->queue.reads;r->writes+=r->queue.writes;r->actions+=r->queue.actions;
 return(int)r->status;
}
