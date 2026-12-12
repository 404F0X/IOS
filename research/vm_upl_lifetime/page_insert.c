#include "page_insert.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;vm_page_insert_result*r;unsigned profile;service_table_invoke_fn invoke;void*opaque;jmp_buf escape;} H;
static void halt(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->escape,1);}
static U get(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;}
static void put(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);h->r->writes++;}
static U mrs(H*h,U pc,U word){U v=0;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,8,pc,word,&v))halt(h,3,pc,word,0);h->r->actions++;return v;}
static void boundary(H*h,U pc){halt(h,4,pc,pc,0);}
static void call(H*h,U pc,U target,const U a[8],U mask,U ret){
 service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=pc,.target=target,.defined_argument_mask=mask,.return_pc=ret};memcpy(c->arguments,a,8*sizeof(U));
 service_table_callee_result v={.status=4,.stop=target,.missing=target};if(h->invoke)h->invoke(h->opaque,c,&v);
 if(v.status||!v.returned)halt(h,v.status?v.status:4,v.stop,v.missing,v.width);
 memset(c,0,sizeof(*c));
}
static uint32_t pack(U p,U lo,U hi){return(uint32_t)((lo<=p&&p<hi)?UINT64_C(0x80000000)+(p-lo)/0x30:(p?((p-K(0))>>6):0));}
static void run(H*h,const U*x,U sp,U ret){
 vm_page_insert_result*r=h->r;U page=x[0],object=x[1],offset=x[2];r->page=page;r->object=object;r->offset=offset;
 U delayed=get(h,K(8107fa4),sp,8);(void)delayed;
 if((uint32_t)x[5]==1){
  if(get(h,K(8107fc0),object+0x7d,1)&8){U size=get(h,K(8107fc8),object+0x18,8);if(size<=offset)boundary(h,K(8108520));}
  put(h,K(8107fe4),page+0x20,4,object>>6);put(h,K(8107fe8),page+0x18,8,offset);
  if(get(h,K(8107fec),object+0xaf,1)&2){U v=get(h,K(8107ff8),K(aba0c00),4);put(h,K(8108000),K(aba0c00),4,v+1);}
  uint32_t multiplier=(uint32_t)get(h,K(8108008),K(79d690c),4),hash=multiplier*(uint32_t)object+(multiplier^(uint32_t)(offset>>14));
  hash&=(uint32_t)get(h,K(810801c),K(79d6904),4);r->hash=hash;
  U buckets=get(h,K(810802c),K(79d6910),8),locks=get(h,K(8108034),K(79d6918),8);
  U bucket=buckets+(U)((int64_t)(int32_t)hash*4),lock=locks+(U)((int64_t)((int32_t)hash/16)*16);r->bucket=bucket;r->lock=lock;
  U thread=mrs(h,K(810804c),UINT64_C(0xd538d081));r->thread=thread;
  U count=get(h,K(8108050),thread+0x1a8,4);put(h,K(8108058),thread+0x1a8,4,count+1);
  U old=get(h,K(810805c),lock,8);if(old)boundary(h,K(81084f0));
  if(h->profile!=1)halt(h,3,K(8108064),UINT64_C(0xc8e87f21),0);
  old=get(h,K(8108064),lock,8);put(h,K(8108064),lock,8,old?old:thread);
  if(old){U a[8]={lock,thread,K(79d1d10)};call(h,K(8108500),K(802f9cc),a,7,K(8108504));}
  U previous=get(h,K(8108070),bucket,4);put(h,K(8108074),page+0x28,4,previous);
  U lo=get(h,K(8108078),K(79d88e0),8),hi=0;
  if(lo<=page)hi=get(h,K(8108088),K(ab81af0),8);
  uint32_t packed=pack(page,lo,hi);r->packed=packed;put(h,K(81080bc),bucket,4,packed);
  U flags=get(h,K(81080c0),page+0x2c,4);put(h,K(81080c8),page+0x2c,4,flags|8);r->hashed=1;
  put(h,K(802fb90),lock,8,0);thread=mrs(h,K(802fb94),UINT64_C(0xd538d088));
  count=get(h,K(802fb98),thread+0x1a8,4);
  if(!count){U a[8]={lock};call(h,K(802fbc0),K(8736d80),a,1,K(802fbc4));boundary(h,K(802fbc4));}
  count=(uint32_t)(count-1);put(h,K(802fba4),thread+0x1a8,4,count);
  if(!count){U cpu=get(h,K(802fbac),thread+0x1a0,8);if(get(h,K(802fbb0),cpu+0x44,1)&4){U a[8]={lock};call(h,K(802fbcc),K(815e44c),a,1,K(81080d4));}}
 }
 if(!(uint32_t)x[6]&&get(h,K(81080e8),object+0xac,1)!=0x80)boundary(h,K(81080f4));
 U lo=get(h,K(810814c),K(79d88e0),8),hi=get(h,K(8108150),K(ab81af0),8);
 uint32_t packed=pack(page,lo,hi),owner=pack(object,lo,hi),tail=(uint32_t)get(h,K(81081b0),object+4,4);U link=object;
 if(tail!=owner){
  if(tail&UINT32_C(0x80000000))link=get(h,K(81081e0),K(79d68f8),8)+(U)(tail&UINT32_C(0x7fffffff))*0x30;
  else link=tail?(K(0)|((U)tail<<6)):0;
  link+=8;
 }
 put(h,K(81081f0),link,4,packed);put(h,K(81081f4),page+8,4,owner);put(h,K(81081f4),page+0xc,4,tail);
 put(h,K(81081f8),object+4,4,packed);put(h,K(81081fc),object+0x20,8,page);r->listed=1;
 U flags=get(h,K(8108200),page+0x2c,4);put(h,K(8108208),page+0x2c,4,flags|4);
 U count=get(h,K(810820c),object+0x2c,4);put(h,K(8108214),object+0x2c,4,count+1);
 flags=get(h,K(8108218),page+0x24,4);
 if((flags&0xf0000)==0x10000&&!(flags&0x2000000)){
  if(!(get(h,K(810822c),page+0x2c,1)&0x10))boundary(h,K(8108234));
 }
 U objectflags=0,policy=0;
 if(!(uint32_t)x[7]){
  objectflags=get(h,K(8108328),object+0x7c,4);U a=(objectflags&0x800)?K(ab8159c):K(ab9a45c);
  if(h->profile!=1)halt(h,3,K(8108348),UINT64_C(0xb8290108),0);
  U v=get(h,K(8108348),a,4);put(h,K(8108348),a,4,v+1);
  policy=get(h,K(810834c),object+0xac,4);
 }else policy=get(h,K(8108288),object+0xac,4);
 if(policy&0x4000)boundary(h,K(8108290));
 objectflags=get(h,K(81082a0),object+0x7c,4);
 if((objectflags&0x18000)!=0x18000||(policy&0x70000000))boundary(h,K(81082b8));
 objectflags=get(h,K(81083cc),object+0x7c,4);unsigned purgable=(unsigned)((objectflags>>15)&3);
 if(purgable==1||purgable==2)boundary(h,purgable==1?K(81083e4):K(8108400));
 r->stop=ret;r->returned=1;
}
int vm_page_insert_reference(const mapper_bus*b,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,vm_page_insert_result*out){
 if(!out)return 4;
 memset(out,0,sizeof(*out));H h={.b=b,.r=out,.profile=profile,.invoke=invoke,.opaque=opaque};if(!setjmp(h.escape))run(&h,x,sp,ret);return(int)out->status;
}
