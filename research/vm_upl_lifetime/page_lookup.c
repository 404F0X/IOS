#include "page_lookup.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;vm_page_lookup_result*r;unsigned profile;
 service_table_invoke_fn invoke;void*opaque;jmp_buf escape;} H;
static void halt(H*h,unsigned status,U pc,U missing,U width){
 h->r->status=status;h->r->stop=pc;h->r->missing=missing;h->r->width=width;longjmp(h->escape,1);
}
static U get(H*h,U pc,U a,unsigned n){U v=0;
 if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);
 h->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;
}
static void put(H*h,U pc,U a,unsigned n,U v){
 if(n<8)v&=(UINT64_C(1)<<(n*8))-1;
 if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);
 h->r->writes++;
}
static U mrs(H*h,U pc,U word){U v=0;
 if(!h->b||!h->b->action||!h->b->action(h->b->opaque,MAPPER_MRS,pc,word,&v))halt(h,3,pc,word,0);
 h->r->actions++;return v;
}
static U call(H*h,U pc,U target,const U args[8],U mask,U ret){
 service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=pc,.target=target,.return_pc=ret,.defined_argument_mask=mask};
 memcpy(c->arguments,args,8*sizeof(U));service_table_callee_result r={.status=4,.stop=target,.missing=target};
 if(h->invoke)h->invoke(h->opaque,c,&r);
 if(r.status||!r.returned)halt(h,r.status?r.status:4,r.stop,r.missing,r.width);
 memset(c,0,sizeof(*c));return r.value;
}
static U direct(uint32_t p){return p?(K(0)|((U)p<<6)):0;}
static U link(H*h,uint32_t p,U base_pc){
 if(!(p&UINT32_C(0x80000000)))return direct(p);
 return get(h,base_pc,K(79d68f8),8)+(U)(p&UINT32_C(0x7fffffff))*0x30;
}
static void unlock(H*h,U lock,U ret){
 put(h,K(802fb90),lock,8,0);U thread=mrs(h,K(802fb94),UINT64_C(0xd538d088));
 uint32_t count=(uint32_t)get(h,K(802fb98),thread+0x1a8,4);
 if(!count){U a[8]={lock};(void)call(h,K(802fbc0),K(8736d80),a,1,K(802fbc4));}
 else{
  count--;put(h,K(802fba4),thread+0x1a8,4,count);
  if(count)return;
  U cpu=get(h,K(802fbac),thread+0x1a0,8);
  if(!(get(h,K(802fbb0),cpu+0x44,1)&4))return;
 }
 U a[8]={lock};(void)call(h,K(802fbcc),K(815e44c),a,1,ret);
}
static void lookup(H*h,U object,U offset,U ret){
 vm_page_lookup_result*out=h->r;
 out->object=object;
 /* This function ABI uses the explicit PAuth-inactive software CPU regime.
  * Unicorn2.1.4 translate-a64.c executes XPACI only if pauth_active. Thus
  * the original strip-and-range-selection block preserves this argument.
  * Native or PAuth-active stripping needs its own CPU regime, not a guessed
  * canonicalization of offset bits or removal of the top byte. */
 out->offset=offset;U page=0;
 uint32_t resident=(uint32_t)get(h,K(810b0e0),object+0x2c,4);
 if(!resident)goto returned;
 U hint=get(h,K(810b0ec),object+0x20,8);
 if(hint){
  if(get(h,K(810b0f4),hint+0x18,8)==offset){page=hint;goto returned;}
  page=link(h,(uint32_t)get(h,K(810b108),hint+8,4),K(810b134));
  if(page!=object&&get(h,K(810b148),page+0x18,8)==offset)goto found;
  page=link(h,(uint32_t)get(h,K(810b154),hint+0xc,4),K(810b180));
  if(page!=object&&get(h,K(810b194),page+0x18,8)==offset)goto found;
 }
 {
  uint32_t multiplier=(uint32_t)get(h,K(810b1a4),K(79d690c),4);
  uint32_t hash=multiplier*(uint32_t)object+(multiplier^(uint32_t)(offset>>14));
  uint32_t mask=(uint32_t)get(h,K(810b1b8),K(79d6904),4);hash&=mask;out->hash=hash;
  U buckets=get(h,K(810b1c4),K(79d6910),8);
  U bucket=buckets+(U)((int64_t)(int32_t)hash*4);out->bucket=bucket;
  uint32_t packed=(uint32_t)get(h,K(810b1c8),bucket,4);out->packed=packed;
  if(!packed){page=0;goto returned;}
  if(resident<=10){
   page=link(h,(uint32_t)get(h,K(810b1d8),object,4),K(810b268));
   if(page==object){page=0;goto returned;}
   if(get(h,K(810b27c),page+0x18,8)==offset)goto found;
   U base=get(h,K(810b28c),K(79d68f8),8);
   for(;;){
    packed=(uint32_t)get(h,K(810b294),page+8,4);
    page=(packed&UINT32_C(0x80000000))?base+(U)(packed&UINT32_C(0x7fffffff))*0x30:direct(packed);
    if(page==object){page=0;goto returned;}
    if(get(h,K(810b2c0),page+0x18,8)==offset)goto found;
   }
  }
  U locks=get(h,K(810b204),K(79d6918),8);
  U lock=locks+(U)((int64_t)((int32_t)hash/16)*16);out->lock=lock;
  U thread=mrs(h,K(810b21c),UINT64_C(0xd538d081));out->thread=thread;
  uint32_t count=(uint32_t)get(h,K(810b220),thread+0x1a8,4);
  put(h,K(810b228),thread+0x1a8,4,count+1);
  U old=get(h,K(810b22c),lock,8);
  if(old)halt(h,4,K(810b2d0),K(810b2d0),0);
  if(h->profile!=1)halt(h,3,K(810b234),UINT64_C(0xc8eb7c01),0);
  U observed=get(h,K(810b234),lock,8);put(h,K(810b234),lock,8,observed?observed:thread);
  if(observed){
   U a[8]={lock,thread,K(79d1d10)};(void)call(h,K(810b2e8),K(802f9cc),a,7,K(810b2ec));
   packed=(uint32_t)get(h,K(810b2f8),bucket,4);
  }else packed=(uint32_t)get(h,K(810b240),bucket,4);
  U base;
  if(packed&UINT32_C(0x80000000)){
   base=get(h,K(810b304),K(79d68f8),8);
   if(!base){page=0;goto release;}
   page=base+(U)(packed&UINT32_C(0x7fffffff))*0x30;
  }else{
   if(!packed){page=0;goto release;}
   page=direct(packed);base=get(h,K(810b258),K(79d68f8),8);
  }
  for(;;){
   uint32_t owner=(uint32_t)get(h,K(810b330),page+0x20,4);
   if(owner==(uint32_t)(object>>6)&&get(h,K(810b33c),page+0x18,8)==offset)break;
   packed=(uint32_t)get(h,K(810b348),page+0x28,4);
   if(packed&UINT32_C(0x80000000))page=base+(U)(packed&UINT32_C(0x7fffffff))*0x30;
   else page=direct(packed);
   if(!page)break;
  }
release:
  unlock(h,lock,page?K(810b370):K(810b364));
  if(!page)goto returned;
 }
found:
 put(h,K(810b370),object+0x20,8,page);
returned:
 out->page=page;out->value=page;out->stop=ret;out->returned=1;
}
int vm_page_lookup_reference(const mapper_bus*b,U object,U offset,U ret,unsigned profile,
 service_table_invoke_fn invoke,void*opaque,vm_page_lookup_result*out){
 if(!out)return 4;
 memset(out,0,sizeof(*out));H h={.b=b,.r=out,.profile=profile,.invoke=invoke,.opaque=opaque};
 if(!setjmp(h.escape))lookup(&h,object,offset,ret);
 return(int)out->status;
}
