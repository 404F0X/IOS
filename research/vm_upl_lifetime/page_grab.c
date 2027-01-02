/* vm_page_grab_options, target10063.142.1~1 /21G93. */
#include "page_grab.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;vm_page_grab_result*r;unsigned profile;service_table_invoke_fn invoke;void*opaque;jmp_buf escape;} H;
static void halt(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->escape,1);}
static void boundary(H*h,U pc){halt(h,4,pc,pc,0);}
static U get(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;}
static void put(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);h->r->writes++;}
static U mrs(H*h,U pc,U word){U v=0;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,8,pc,word,&v))halt(h,3,pc,word,0);h->r->actions++;return v;}
static U call(H*h,U pc,U target,const U a[8],U mask,U ret){
 service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=pc,.target=target,.return_pc=ret,.defined_argument_mask=mask};memcpy(c->arguments,a,8*sizeof(U));
 service_table_callee_result v={.status=4,.stop=target,.missing=target};if(h->invoke)h->invoke(h->opaque,c,&v);
 if(v.status||!v.returned)halt(h,v.status?v.status:4,v.stop,v.missing,v.width);
 memset(c,0,sizeof(*c));return v.value;
}
static U cas(H*h,U pc,U word,U a,U expected,U desired,unsigned n){if(h->profile!=1)halt(h,3,pc,word,n);U old=get(h,pc,a,n);put(h,pc,a,n,old==expected?desired:old);return old;}
static U atom(H*h,U pc,U word,U a,U delta){if(h->profile!=1)halt(h,3,pc,word,8);U old=get(h,pc,a,8);put(h,pc,a,8,old+delta);return old;}
static U decode(uint32_t p,U base){return(p&UINT32_C(0x80000000))?base+(U)(p&UINT32_C(0x7fffffff))*0x30:(p?(K(0)|((U)p<<6)):0);}
static uint32_t pack(U p,U lo,U hi){return lo<=p&&p<hi?(uint32_t)(((U)((int64_t)(p-lo)>>4)*UINT64_C(0xaaaaaaaaaaaaaaab))|UINT64_C(0x80000000)):(uint32_t)((p-K(0))>>6);}
static void slow_unlock(H*h,U pc,U thread,U observed,U ret){
 vm_page_release_unlock_reference(h->b,K(ab81e40),thread,observed,ret,h->profile,h->invoke,h->opaque,&h->r->unlock);
 vm_page_release_result*r=&h->r->unlock;h->r->reads+=r->reads;h->r->writes+=r->writes;h->r->actions+=r->actions;
 if(r->status||!r->returned){h->r->pending=r->pending;halt(h,r->status?r->status:4,r->stop,r->missing,r->width);} (void)pc;
}
/* The existing shared_metadata_readable.c defines the same dense/sparse
 * search. This Bus variant retains each target load's PC and abstracts only
 * the caller's private one-byte outputs, never an input metadata record. */
static U metadata_record(H*h,U physical,unsigned last,U*status){
 U ready=get(h,last?K(8726e20):K(8727000),K(7ad6468),1);if(!ready){*status=1;return 0;}
 U begin=get(h,last?K(8726e30):K(8727010),K(7ad6480),8),end=get(h,last?K(8726e38):K(8727018),K(7ad6488),8);
 U table,record;
 if(begin<=physical&&physical<end){table=get(h,last?K(8726ee8):K(87270cc),K(7ad64a8),8);record=table+((physical-begin)>>14)*16;}
 else{
  uint32_t count=(uint32_t)get(h,last?K(8726e4c):K(872702c),K(7ad64c0),4);if(!count){*status=4;return 0;}
  table=get(h,last?K(8726e60):K(8727040),K(7ad64c8),8);
  uint32_t lo=0,hi=count-1,index=hi>>1,ppn=(uint32_t)(physical>>14);unsigned first=1;
  for(;;){
   U pc0=last?(first?K(8726e6c):K(8726eac)):(first?K(872704c):K(872708c));
   U pc1=last?(first?K(8726e70):K(8726eb0)):(first?K(8727050):K(8727090));
   uint32_t start=(uint32_t)get(h,pc0,table+(U)index*16+8,4),pages=(uint32_t)get(h,pc1,table+(U)index*16+12,2),limit=start+pages;
   if(start<=ppn&&ppn<limit){record=table+(U)index*16;break;}
   if(lo==hi){*status=4;return 0;}
   if(limit>ppn)hi=index;else lo=index+1;index=(lo+hi)>>1;first=0;
  }
 }
 if(!record){*status=4;return 0;}*status=0;return record;
}
static U metadata_inflight(H*h,U physical,U*value){U status=0,record=metadata_record(h,physical,0,&status);if(!status)*value=get(h,K(87270e8),record,2)!=0;return status;}
static U metadata_last(H*h,U physical,U*value){
 U status=0,record=metadata_record(h,physical,1,&status);if(status)return status;
 U kind=get(h,K(8726f00),record+2,1);if(kind>0x35)return 4;
 if((UINT64_C(0x003000007901e880)>>kind)&1){U a=get(h,K(8726f2c),record+8,4),b=get(h,K(8726f30),record+0xc,4);*value=!(a|b);return 0;}
 if(kind==0x17){*value=!get(h,K(8726f7c),record+4,2);return 0;}return 4;
}
static void physical_check(H*h,U pc,U physical,U ret){
 h->r->physical=physical;h->r->pending=(service_table_call){.pc=pc,.target=K(8726ff8),.return_pc=ret,.defined_argument_mask=1,.arguments={physical}};
 U inflight=0,last=0,status=metadata_inflight(h,physical,&inflight);memset(&h->r->pending,0,sizeof(h->r->pending));
 if(status){U a[8]={K(705b337)};call(h,K(810cabc),K(872d078),a,1,K(810cac0));boundary(h,K(810cac0));}
 unsigned refill=pc==K(810c628);
 if(inflight){U a[8]={physical};call(h,refill?K(810c66c):K(810ca60),K(814edc4),a,1,refill?K(810c670):K(810ca64));}
 U barrier=refill?K(810c638):K(810c83c),out=0;
 if(!h->b||!h->b->action||!h->b->action(h->b->opaque,VM_PAGE_GRAB_DMB,barrier,UINT64_C(0xd50339bf),&out))halt(h,3,barrier,UINT64_C(0xd50339bf),0);
 h->r->actions++;
 h->r->pending=(service_table_call){.pc=refill?K(810c64c):K(810c850),.target=K(8726e18),.return_pc=refill?K(810c650):K(810c854),.defined_argument_mask=3,.arguments={physical,0}};
 status=metadata_last(h,physical,&last);memset(&h->r->pending,0,sizeof(h->r->pending));
 if(status){U a[8]={K(705b3ee)};call(h,K(810cae8),K(872d078),a,1,K(810caec));boundary(h,K(810caec));}
 if(!last){U a[8]={K(70579dd)};call(h,K(810cb14),K(872d078),a,1,K(810cb18));boundary(h,K(810cb18));}
}
static void run(H*h,U options,U ret){
 vm_page_grab_result*r=h->r;U thread=mrs(h,K(810c318),UINT64_C(0xd538d093));r->thread=thread;
restart:
 U n=get(h,K(810c354),thread+0x1a8,4);put(h,K(810c35c),thread+0x1a8,4,n+1);
 U offset=get(h,K(810c360),thread+0x198,8),percpu=K(ab481a0)+offset;r->percpu=percpu;
 U page=get(h,K(810c364),percpu,8);r->page=page;
 if(page){
  U stats=get(h,K(810c73c),K(ab2e410),8),cpu=get(h,K(810c740),thread+0x1a0,8);
  U index=(uint32_t)(int32_t)(int16_t)get(h,K(810c744),cpu,2);atom(h,K(810c754),UINT64_C(0xf82a0129),stats+(index<<14),1);
  U next=get(h,K(810c758),page,8);put(h,K(810c75c),percpu,8,next);put(h,K(810c760),page,8,0);
  U f=get(h,K(810c764),page+0x24,4);put(h,K(810c76c),page+0x24,4,f&~UINT64_C(0xf0000));
  n=get(h,K(810c770),thread+0x1a8,4);if(!n){U a[8]={0};call(h,K(810ca44),K(8736d80),a,0,K(810ca48));boundary(h,K(810ca48));}
  n=(uint32_t)(n-1);put(h,K(810c77c),thread+0x1a8,4,n);
  if(!n){cpu=get(h,K(810c784),thread+0x1a0,8);if(get(h,K(810c788),cpu+0x44,1)&4){U a[8]={0};call(h,K(810ca7c),K(815e44c),a,0,K(810ca80));}}
  if(!(get(h,K(810c790),page+0x2c,1)&0x10)){
   U lo=get(h,K(810c798),K(79d88e0),8),hi=get(h,K(810c79c),K(ab81af0),8),ppn;
   if(lo<=page&&page<hi){U index0=(uint32_t)((page-lo)>>4);ppn=(uint32_t)(index0*UINT32_C(0xaaaaaaab)+get(h,K(810c814),K(ab81af8),4));}
   else ppn=get(h,K(810c7ac),page+0x30,4);
   physical_check(h,K(810c82c),((U)(uint32_t)ppn)<<14,K(810c830));
  }
  U tasks=get(h,K(810c864),K(7a92e04),4);
  if(tasks<=15&&!get(h,K(810ca50),thread+0x3e0,8)){r->value=page;r->stop=ret;r->returned=1;r->grabbed=1;return;}
  U a[8]={thread};U task=call(h,K(810c874),K(80912fc),a,1,K(810c878));
  if(task&&task!=get(h,K(810c880),K(7ad2790),8)){
   U donates=get(h,K(810c88c),task+0x608,4),flags=get(h,K(810c890),page+0x24,4),state=flags&0xf0000;
   if(donates){U enabled=get(h,K(810c8a0),K(ab9a904),4);if(state!=0x20000&&enabled)put(h,K(810ca1c),page+0x24,4,(flags&~UINT64_C(0x300000))|0x200000);}
   else{U enabled=get(h,K(810c8c0),K(ab9a5f0),4);if(state!=0x20000&&enabled){U special;if(get(h,K(810c8d0),task+0x3d0,4)&0x1000)special=0x100000;else special=(get(h,K(810c8d8),task+0x488,4)&1)<<20;put(h,K(810ca1c),page+0x24,4,(flags&~UINT64_C(0x300000))|special);}}
  }
  r->value=page;r->stop=ret;r->returned=1;r->grabbed=1;return;
 }
 n=get(h,K(810c36c),thread+0x1a8,4);if(!n){U a[8]={0};call(h,K(810ca44),K(8736d80),a,0,K(810ca48));boundary(h,K(810ca48));}
 n=(uint32_t)(n-1);put(h,K(810c378),thread+0x1a8,4,n);
 if(!n){U cpu=get(h,K(810c380),thread+0x1a0,8);if(get(h,K(810c384),cpu+0x44,1)&4){U a[8]={0};call(h,K(810c728),K(815e44c),a,0,K(810c72c));}}
 if(get(h,K(810c38c),K(ab5dc14),4)){
  U count=get(h,K(810c394),K(aba0fa4),4),target=get(h,K(810c39c),K(aba0998),4);
  if(count<=target){U a[8]={options};U result=call(h,K(810c3ac),K(81070c0),a,1,K(810c3b0));if(result){r->value=result;r->stop=ret;r->returned=1;return;}}
 }
 U token=get(h,K(810c3b8),thread+0x4a0,4);n=get(h,K(810c3bc),thread+0x1a8,4);put(h,K(810c3c4),thread+0x1a8,4,n+1);
 U observed=cas(h,K(810c3cc),UINT64_C(0xc8e87f09),K(ab81e48),0,token|UINT64_C(0x30000000),8);
 if(observed){U a[8]={K(ab81e40),thread,1};call(h,K(810c6fc),K(802bd98),a,7,K(810c700));}
 U count=get(h,K(810c3d8),K(aba0fa4),4),reserved=get(h,K(810c3dc),K(ab9a420),4);
 if(count<reserved&&!(get(h,K(810c3e8),thread+0xc0,2)&4))boundary(h,K(810c7b4));
 if(!count)boundary(h,K(810c428));
 n=get(h,K(810c470),thread+0x1a8,4);put(h,K(810c478),thread+0x1a8,4,n+1);
 offset=get(h,K(810c47c),thread+0x198,8);percpu=K(ab481a0)+offset;
 if(!get(h,K(810c480),percpu,8)){
  count=get(h,K(810c490),K(aba0fa4),4);reserved=get(h,K(810c494),K(ab9a420),4);U limit=get(h,K(810c49c),K(ab5dbe4),4);
  unsigned take=count>reserved?((uint32_t)limit<(uint32_t)(count-reserved)?(uint32_t)limit:(uint32_t)(count-reserved)):1;
  U color=get(h,K(810c4b4),K(ab48198)+offset,4);r->refill=take;r->color=color;put(h,K(810c4bc),K(aba0fa4),4,count-take);
  U first=0,tail=0;
  for(unsigned j=0;j<take;j++){
   U base=get(h,K(810c4e8),K(79d68f8),8),mask=get(h,K(810c4f0),K(ab60ef0),4),head;uint32_t packed;
   for(;;){head=K(ab5de40)+(uint32_t)color*64;packed=(uint32_t)get(h,K(810c4fc),head,4);page=decode(packed,base);if(page!=head)break;color=(uint32_t)((color+1)&mask);}
   r->free_head=head;r->page=page;
   U lo=get(h,K(810c534),K(79d88e0),8),hi=get(h,K(810c538),K(ab81af0),8);uint32_t hpack=pack(head,lo,hi);
   uint32_t nextpack=(uint32_t)get(h,K(810c57c),page,4);U next=nextpack==hpack?head:decode(nextpack,base);
   put(h,K(810c5a8),next+4,4,hpack);put(h,K(810c5ac),head,4,nextpack);put(h,K(810c5b0),page,8,0);r->stolen++;
   if(first)put(h,K(810c5b8),tail,8,page);else first=page;
   U f=get(h,K(810c5c4),page+0x24,4);put(h,K(810c5d0),page+0x24,4,(f&~UINT64_C(0xf0000))|0x40000);
   if(!(get(h,K(810c5d4),page+0x2c,1)&0x10)){
    lo=get(h,K(810c5dc),K(79d88e0),8);U ppn;
    if(lo<=page){hi=get(h,K(810c5e8),K(ab81af0),8);if(page<hi){U i=(uint32_t)((page-lo)>>4);ppn=(uint32_t)(i*UINT32_C(0xaaaaaaab)+get(h,K(810c600),K(ab81af8),4));}else ppn=get(h,K(810c614),page+0x30,4);}
    else ppn=get(h,K(810c614),page+0x30,4);
    physical_check(h,K(810c628),((U)(uint32_t)ppn)<<14,K(810c62c));
   }
   color=(uint32_t)((color+1)&mask);tail=page;
  }
  if(take)offset=get(h,K(810c674),thread+0x198,8);
  put(h,K(810c68c),K(ab481a0)+offset,8,first);put(h,K(810c698),K(ab48198)+offset,4,color);r->refilled=1;
 }
 token=get(h,K(810c6a8),thread+0x4a0,4);observed=cas(h,K(810c6b0),UINT64_C(0x88e2fd1f),K(ab81e48),token,0,4);
 U preemption_pc=K(810c6bc);
 if(observed!=token){slow_unlock(h,K(810c710),thread,observed,K(810c714));preemption_pc=K(810c71c);}
 n=get(h,preemption_pc,thread+0x1a8,4);if(!n){U a[8]={0};call(h,K(810ca44),K(8736d80),a,0,K(810ca48));boundary(h,K(810ca48));}
 n=(uint32_t)(n-1);put(h,K(810c6c8),thread+0x1a8,4,n);
 if(!n){U cpu=get(h,K(810c6d0),thread+0x1a0,8);if(get(h,K(810c6d4),cpu+0x44,1)&4){U a[8]={0};call(h,K(810c6dc),K(815e44c),a,0,K(810c6e0));}}
 goto restart;
}
int vm_page_grab_reference(const mapper_bus*b,U options,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,vm_page_grab_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));H h={.b=b,.r=r,.profile=profile,.invoke=invoke,.opaque=opaque};if(!setjmp(h.escape))run(&h,options,ret);return(int)r->status;
}
