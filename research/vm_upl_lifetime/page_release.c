/* XNU10063.141.1 vm_resident.c3700..3880: vm_page_release.
 * Target21G93 LC_FUNCTION_STARTS810736C..8107B48. */
#include "page_release.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;vm_page_release_result*r;unsigned profile;
 service_table_invoke_fn invoke;void*opaque;jmp_buf escape;} H;
static void pr_halt(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->escape,1);}
static U pr_get(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))pr_halt(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;}
static void pr_put(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))pr_halt(h,2,pc,a,n);h->r->writes++;}
static U pr_mrs(H*h,U pc,U word){U v=0;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,8,pc,word,&v))pr_halt(h,3,pc,word,0);h->r->actions++;return v;}
static U pr_cas(H*h,U pc,U word,U a,U expected,U desired,unsigned n){
 if(h->profile!=1)pr_halt(h,3,pc,word,n);
 U old=pr_get(h,pc,a,n);pr_put(h,pc,a,n,old==expected?desired:old);return old;
}
static U pr_call(H*h,U pc,U target,const U a[8],U mask,U ret){
 service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=pc,.target=target,.return_pc=ret,.defined_argument_mask=mask};memcpy(c->arguments,a,8*sizeof(U));
 service_table_callee_result v={.status=4,.stop=target,.missing=target};if(h->invoke)h->invoke(h->opaque,c,&v);
 if(v.status||!v.returned)pr_halt(h,v.status?v.status:4,v.stop,v.missing,v.width);
 memset(c,0,sizeof(*c));return v.value;
}
static void pr_boundary(H*h,U pc){pr_halt(h,4,pc,pc,0);}
static uint32_t pr_pack(U pointer,U low,U high){
 if(low<=pointer&&pointer<high)return(uint32_t)(((U)((int64_t)(pointer-low)>>4)*UINT64_C(0xaaaaaaaaaaaaaaab))|UINT64_C(0x80000000));
 return(uint32_t)((pointer-K(0))>>6);
}
static U pr_unpack(H*h,U packed,U pc){
 if(packed&UINT64_C(0x80000000))return pr_get(h,pc,K(79d68f8),8)+(packed&UINT64_C(0x7fffffff))*0x30;
 return packed?(K(0)|packed<<6):0;
}
/* Actual802CA00 spin-owned/no-waiter path, called with observed CAS state.
 * This is not a successful-unlock service or a supplied thread-count delta. */
static void pr_unlock_spin(H*h,U lock,U thread,U observed,U ret){
 U token=pr_get(h,K(802ca18),thread+0x4a0,4);
 if(token!=(observed&UINT64_C(0xfffffff))){U a[8]={lock};(void)pr_call(h,K(802cb94),K(8730090),a,1,K(802cb98));pr_boundary(h,K(802cb98));}
 if(!(observed&UINT64_C(0x20000000))){
  U depth=pr_get(h,K(802ca2c),thread+0x1a8,4);pr_put(h,K(802ca34),thread+0x1a8,4,depth+1);
  U state=pr_get(h,K(802ca38),lock+8,8);
  for(;;){
   if(state&UINT64_C(0x0000ffff10000000)){U a[8]={lock,0};(void)pr_call(h,K(802cb6c),K(802c464),a,3,K(802cb70));break;}
   U expected=state&UINT64_C(0xffff0000ffffffff),desired=expected|UINT64_C(0x10000000);
   state=pr_cas(h,K(802ca5c),UINT64_C(0xc8e97d8b),lock+8,expected,desired,8);
   if(state==expected)break;
  }
 }
 U state=pr_get(h,K(802ca6c),lock+8,4);if(state&UINT64_C(0x40000000))pr_boundary(h,K(802caac));
 pr_put(h,K(802ca74),lock+8,4,0);
 U current=pr_mrs(h,K(802ca78),UINT64_C(0xd538d088)),count=pr_get(h,K(802ca7c),current+0x1a8,4);
 if(!count){U a[8]={0};(void)pr_call(h,K(802cb60),K(8736d80),a,0,K(802cb64));pr_boundary(h,K(802cb64));}
 count=(uint32_t)(count-1);pr_put(h,K(802ca88),current+0x1a8,4,count);
 if(!count){U cpu=pr_get(h,K(802ca90),current+0x1a0,8),ast=pr_get(h,K(802ca94),cpu+0x44,1);
  if(ast&4){U a[8]={0};(void)pr_call(h,K(802cb84),K(815e44c),a,0,ret);}}
}
static void pr_run(H*h,U page,U queue_locked,U ret){
 vm_page_release_result*r=h->r;r->page=page;r->lock=K(ab81e40);
 U flags=pr_get(h,K(8107390),page+0x24,4);
 if(flags&UINT64_C(0x10000000))pr_boundary(h,K(8107964));
 U thread=pr_mrs(h,K(810739c),UINT64_C(0xd538d093));r->thread=thread;
 U token=pr_get(h,K(81073a0),thread+0x4a0,4),depth=pr_get(h,K(81073a4),thread+0x1a8,4);
 pr_put(h,K(81073ac),thread+0x1a8,4,depth+1);
 U observed=pr_cas(h,K(81073bc),UINT64_C(0xc8e87f09),K(ab81e48),0,token|UINT64_C(0x30000000),8);
 if(observed){U a[8]={K(ab81e40),thread,1};(void)pr_call(h,K(8107994),K(802bd98),a,7,K(8107998));}
 flags=pr_get(h,K(81073c8),page+0x24,4);pr_put(h,K(81073d0),page+0x24,4,flags&UINT32_C(0xffcfffff));
 if(flags&UINT64_C(0x8000000))pr_boundary(h,K(81073f0));
 if(pr_get(h,K(81073e4),K(ab5dbcc),4)==1)pr_boundary(h,K(81073f0));
 U count=pr_get(h,K(81074dc),K(aba0fa4),4),reserved=pr_get(h,K(81074e4),K(ab9a420),4);
 if(count>reserved){
  U secluded=pr_get(h,K(81074f4),K(aba0bf0),4),target=pr_get(h,K(81074fc),K(aba0bec),4);
  if(secluded<target&&!pr_get(h,K(810750c),K(aba0be8),4))pr_boundary(h,queue_locked?K(8107580):K(8107518));
 }
 pr_put(h,K(8107630),page+0x24,4,(flags&UINT32_C(0xf7c0ffff))|UINT32_C(0x30000));
 U low=pr_get(h,K(8107638),K(79d88e0),8),high=pr_get(h,K(8107640),K(ab81af0),8),page_packed=0,color=0;
 if(low<=page&&page<high){
  U index=(U)((int64_t)(page-low)>>4)*UINT64_C(0xaaaaaaaaaaaaaaab);
  U bias=pr_get(h,K(810766c),K(ab81af8),4),mask=pr_get(h,K(8107674),K(ab60ef0),4);
  color=((uint32_t)index+(uint32_t)bias)&mask;page_packed=(uint32_t)(index|UINT64_C(0x80000000));
 }else{U ppn=pr_get(h,K(8107688),page+0x30,4),mask=pr_get(h,K(8107690),K(ab60ef0),4);color=ppn&mask;page_packed=pr_pack(page,low,high);}
 U head=K(ab5de40)+color*64,head_packed=pr_pack(head,low,high);r->head=head;r->packed=page_packed;r->color=color;
 U tail=pr_get(h,K(81076e8),head+4,4);
 if(tail==head_packed)pr_put(h,K(81076f4),head,4,page_packed);
 else{U link=pr_unpack(h,tail,K(810771c));pr_put(h,K(8107728),link,4,page_packed);}
 pr_put(h,K(810772c),page,4,head_packed);pr_put(h,K(810772c),page+4,4,tail);
 pr_put(h,K(8107730),head+4,4,page_packed);r->enqueued=1;
 count=(uint32_t)(pr_get(h,K(8107734),K(aba0fa4),4)+1);pr_put(h,K(810773c),K(aba0fa4),4,count);r->free_count=count;
 U priv=pr_get(h,K(8107744),K(ab60314),4),secluded_wake=0,ordinary=0,event=0;
 if(priv){pr_put(h,K(8107758),K(ab60314),4,priv-1);event=K(ab60314);}
 else{
  U wanted=pr_get(h,K(8107768),K(ab60318),4);reserved=pr_get(h,K(810776c),K(ab9a420),4);
  if(wanted&&count>reserved){pr_put(h,K(8107788),K(ab60318),4,wanted-1);secluded_wake=1;}
  else{wanted=pr_get(h,K(810779c),K(ab60310),4);if(wanted&&count>reserved){pr_put(h,K(81077c0),K(ab60310),4,wanted-1);ordinary=1;}}
 }
 U freed=pr_get(h,K(8107934),K(aba0b98),8);pr_put(h,K(810793c),K(aba0b98),8,freed+1);
 token=pr_get(h,K(8107940),thread+0x4a0,4);
 observed=pr_cas(h,K(8107948),UINT64_C(0x88a2ff1f),K(ab81e48),token,0,4);
 if(observed!=token)pr_unlock_spin(h,K(ab81e40),thread,observed,K(81079ac));
 r->unlocked=1;
 if(!event&&(secluded_wake||ordinary))event=secluded_wake?K(ab60318):K(aba0fa4);
 if(event){
  U dynamic=pr_get(h,K(81079d8),K(79d6970),1);
  if(dynamic){U a[8]={event,0,1,1,0};(void)pr_call(h,K(81079f0),K(80312a0),a,31,K(81079f4));}
  else{U a[8]={event,1,0};(void)pr_call(h,K(8107a00),K(8047c54),a,7,K(8107a04));}
 }
 uint32_t total=(uint32_t)pr_get(h,K(8107a08),K(aba0ad8),4);
 total+=(uint32_t)pr_get(h,K(8107a0c),K(aba0fa4),4);total+=(uint32_t)pr_get(h,K(8107a10),K(aba0bfc),4);
 U dynamic_paging=pr_get(h,K(8107a20),K(aba0db4),4),purgeable=pr_get(h,K(8107a28),K(aba0fc0),4);
 if(dynamic_paging!=1)total+=(uint32_t)purgeable;
 r->available=total;
 upl_memorystatus_pages_update_reference(h->b,total,ret,h->invoke,h->opaque,&r->memorystatus);
 r->reads+=r->memorystatus.reads;r->writes+=r->memorystatus.writes;r->actions+=r->memorystatus.actions;
 if(r->memorystatus.status)pr_halt(h,r->memorystatus.status,r->memorystatus.stop,r->memorystatus.missing,r->memorystatus.width);
 r->value=r->memorystatus.value;r->returned=r->memorystatus.returned;r->stop=r->memorystatus.stop;
}
int vm_page_release_reference(const mapper_bus*b,U page,U locked,U ret,unsigned profile,
 service_table_invoke_fn invoke,void*opaque,vm_page_release_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));H h={.b=b,.r=r,.profile=profile,.invoke=invoke,.opaque=opaque};
 if(!setjmp(h.escape))pr_run(&h,page,locked,ret);
 return(int)r->status;
}
int vm_page_release_unlock_reference(const mapper_bus*b,U lock,U thread,U observed,
 U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,vm_page_release_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));r->lock=lock;r->thread=thread;
 H h={.b=b,.r=r,.profile=profile,.invoke=invoke,.opaque=opaque};
 if(!setjmp(h.escape)){pr_unlock_spin(&h,lock,thread,observed,ret);r->unlocked=1;r->returned=1;r->stop=ret;}
 return(int)r->status;
}
