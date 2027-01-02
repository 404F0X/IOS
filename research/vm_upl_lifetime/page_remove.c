#include "page_remove.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;vm_page_remove_result*r;unsigned profile;service_table_invoke_fn invoke;void*opaque;jmp_buf escape;} H;
static void halt(H*h,unsigned status,U pc,U a,U n){h->r->status=status;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->escape,1);}
static void boundary(H*h,U pc){halt(h,4,pc,pc,0);}
static U get(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;}
static void put(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);h->r->writes++;}
static U mrs(H*h,U pc,U word){U v=0;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,8,pc,word,&v))halt(h,3,pc,word,0);h->r->actions++;return v;}
static void call(H*h,U pc,U target,const U a[8],U mask,U ret){
 service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=pc,.target=target,.defined_argument_mask=mask,.return_pc=ret};memcpy(c->arguments,a,8*sizeof(U));
 service_table_callee_result v={.status=4,.stop=target,.missing=target};if(h->invoke)h->invoke(h->opaque,c,&v);
 if(v.status||!v.returned)halt(h,v.status?v.status:4,v.stop,v.missing,v.width);
 memset(c,0,sizeof(*c));
}
static U direct(uint32_t p){return p?(K(0)|((U)p<<6)):0;}
static U unpack(H*h,uint32_t p,U pc){return(p&UINT32_C(0x80000000))?get(h,pc,K(79d68f8),8)+(U)(p&UINT32_C(0x7fffffff))*0x30:direct(p);}
static void add32(H*h,U pc,U address,uint32_t amount,U word){
 if(h->profile!=1)halt(h,3,pc,word,0);
 uint32_t old=(uint32_t)get(h,pc,address,4);put(h,pc,address,4,old+amount);
}
static void unlock(H*h,U lock){
 put(h,K(802fb90),lock,8,0);U thread=mrs(h,K(802fb94),UINT64_C(0xd538d088));
 uint32_t count=(uint32_t)get(h,K(802fb98),thread+0x1a8,4);
 if(!count){U a[8]={lock};call(h,K(802fbc0),K(8736d80),a,1,K(802fbc4));boundary(h,K(802fbc4));}
 count--;put(h,K(802fba4),thread+0x1a8,4,count);
 if(!count){U cpu=get(h,K(802fbac),thread+0x1a0,8);if(get(h,K(802fbb0),cpu+0x44,1)&4){U a[8]={lock};call(h,K(802fbcc),K(815e44c),a,1,K(810ab60));}}
}
static void unlist(H*h,U page){
 U object=direct((uint32_t)get(h,K(810ae80),page+0x20,4));h->r->object=object;
 U hint=get(h,K(810ae94),object+0x20,8);
 if(hint==page){
  U next=unpack(h,(uint32_t)get(h,K(810aed0),page+8,4),K(810aefc));
  if(next==object){next=unpack(h,(uint32_t)get(h,K(810af10),page+0xc,4),K(810af34));if(next==object)next=0;}
  put(h,K(810af48),object+0x20,8,next);
 }
 U pairpc=hint==page?K(810af4c):K(810aea0);
 uint32_t n=(uint32_t)get(h,pairpc,page+8,4),p=(uint32_t)get(h,pairpc,page+0xc,4);
 U next=unpack(h,n,K(810af5c)),previous=unpack(h,p,K(810af74));h->r->next=next;h->r->previous=previous;
 put(h,K(810af90),next==object?object+4:next+0xc,4,p);
 put(h,previous==object?K(810afa4):K(810af9c),previous==object?object:previous+8,4,n);
 put(h,K(810afa8),page+8,8,0);h->r->unlisted=1;
 if(get(h,K(810afac),object+0xaf,1)&2){U v=get(h,K(810afb8),K(aba0c00),4);put(h,K(810afc0),K(aba0c00),4,v-1);}
}
static void remove_page(H*h,U page,U remove_hash,U ret){
 vm_page_remove_result*r=h->r;U object=direct((uint32_t)get(h,K(810aa20),page+0x20,4));r->object=object;
 if((uint32_t)remove_hash==1){
  uint32_t m=(uint32_t)get(h,K(810aa4c),K(79d690c),4);U offset=get(h,K(810aa50),page+0x18,8);r->offset=offset;
  uint32_t hash=m*(uint32_t)object+(m^(uint32_t)(offset>>14)),mask=(uint32_t)get(h,K(810aa64),K(79d6904),4);
  U buckets=get(h,K(810aa6c),K(79d6910),8);hash&=mask;r->hash=hash;r->bucket=buckets+(U)((int64_t)(int32_t)hash*4);
  U locks=get(h,K(810aa7c),K(79d6918),8),lock=locks+(U)((int64_t)((int32_t)hash/16)*16);r->lock=lock;
  U thread=mrs(h,K(810aa90),UINT64_C(0xd538d081));r->thread=thread;
  U count=get(h,K(810aa94),thread+0x1a8,4);put(h,K(810aa9c),thread+0x1a8,4,count+1);
  U old=get(h,K(810aaa0),lock,8);if(old)boundary(h,K(810ae64));
  if(h->profile!=1)halt(h,3,K(810aaa8),UINT64_C(0xc8e87ea1),0);
  old=get(h,K(810aaa8),lock,8);put(h,K(810aaa8),lock,8,old?old:thread);
  if(old){U a[8]={lock,thread,K(79d1d10)};call(h,K(810ae74),K(802f9cc),a,7,K(810ae78));}
  uint32_t packed=(uint32_t)get(h,K(810aab4),r->bucket,4);U current=unpack(h,packed,K(810aae0)),link=r->bucket;
  if(current!=page){
   U base=get(h,K(810aaf4),K(79d68f8),8);
   do{link=current+0x28;packed=(uint32_t)get(h,K(810ab00),link,4);current=(packed&UINT32_C(0x80000000))?base+(U)(packed&UINT32_C(0x7fffffff))*0x30:direct(packed);}while(current!=page);
  }
  U next=get(h,K(810ab2c),page+0x28,4);put(h,K(810ab30),link,4,next);
  uint32_t flags=(uint32_t)get(h,K(810ab34),page+0x2c,4)&~UINT32_C(8);
  U lo=get(h,K(810ab3c),K(79d88e0),8),hi=get(h,K(810ab40),K(ab81af0),8);
  put(h,K(810ab54),page+0x28,4,hi&&!lo?UINT32_C(0x80000000):0);put(h,K(810ab54),page+0x2c,4,flags);r->unhashed=1;
  unlock(h,lock);
 }
 unlist(h,page);
 U count=(uint32_t)get(h,K(810ab68),object+0x2c,4);count=(uint32_t)(count-1);put(h,K(810ab70),object+0x2c,4,count);
 U internal=get(h,K(810ab74),object+0x7d,1)&8;
 if(!internal){
  add32(h,K(810ab88),K(ab9a45c),UINT32_MAX,UINT64_C(0xb829014a));
  if(get(h,K(810ab8c),page+0x2c,1)&0x80)add32(h,K(810ab9c),K(ab5dc04),UINT32_MAX,UINT64_C(0xb8290149));
  if(get(h,K(810aba0),object+0x80,8)){
   U previous=get(h,K(810aba8),object+0x88,8);if(previous&&!count){U a[8]={object};call(h,K(810abbc),K(80eaf14),a,1,K(810abc0));}
  }
 }else add32(h,K(810abd0),K(ab8159c),UINT32_MAX,UINT64_C(0xb8290108));
 U flags=get(h,K(810abd4),page+0x24,4);
 if((flags&0xf0000)==0x10000&&!(flags&0x2000000)&&!(get(h,K(810abe8),page+0x2c,1)&0x10))boundary(h,K(810abf0));
 if(get(h,K(810ac64),page+0x2f,1)&0x40){
  U n=get(h,K(810ac78),object+0x34,4);put(h,K(810ac80),object+0x34,4,n-1);
  n=get(h,K(810ac84),page+0x2c,4);put(h,K(810ac8c),page+0x2c,4,n&~UINT64_C(0x40000000));goto reusable;
 }
 if(get(h,K(810ac6c),object+0xad,1)&0x40){
reusable:
  add32(h,K(810ac9c),K(aba0a30),UINT32_MAX,UINT64_C(0xb8290109));U n=get(h,K(810aca0),K(aba0a50),8);put(h,K(810aca8),K(aba0a50),8,n+1);
 }
 flags=get(h,K(810acac),object+0x7c,4);
 if((flags&0x18000)!=0x18000||(get(h,K(810acbc),object+0xaf,1)&0x70))boundary(h,K(810acc8));
 flags=get(h,K(810ad80),object+0x7c,4);if((flags&0x18000)==0x8000)boundary(h,K(810ad90));
 if(get(h,K(810adb8),object+0xae,1)&1)boundary(h,K(810adc0));
 flags=get(h,K(810ae14),page+0x2c,4);put(h,K(810ae1c),page+0x2c,4,flags&~UINT64_C(4));
 put(h,K(810ae20),page+0x20,4,0);put(h,K(810ae28),page+0x18,8,UINT64_MAX);r->stop=ret;r->returned=1;
}
int vm_page_remove_reference(const mapper_bus*b,U entry,U page,U remove_hash,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,vm_page_remove_result*out){
 if(!out)return 4;
 memset(out,0,sizeof(*out));out->page=page;H h={.b=b,.r=out,.profile=profile,.invoke=invoke,.opaque=opaque};
 if(!setjmp(h.escape)){
  if(entry==K(810a9f8))remove_page(&h,page,remove_hash,ret);
  else if(entry==K(810ae7c)){unlist(&h,page);out->stop=ret;out->returned=1;}
  else boundary(&h,entry);
 }
 return(int)out->status;
}
