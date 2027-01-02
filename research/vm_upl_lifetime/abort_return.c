/* Target21G93/10063.142.1~1, 810050C..810065C.
 * XNU10063.141.1 vm_pageout.c:8695..8726, finish_ctx:5706..5713. */
#include "abort_return.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;upl_abort_return_result*r;
 service_table_invoke_fn invoke;void*opaque;unsigned profile;jmp_buf escape;} H;
static void halt(H*h,unsigned status,U pc,U missing,U width){h->r->status=status;
 h->r->stop=pc;h->r->missing=missing;h->r->width=width;longjmp(h->escape,1);}
static U get(H*h,U pc,U a,unsigned n){U v=0;
 if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);
 h->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;}
static void put(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;
 if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);
 h->r->writes++;}
static U call(H*h,U pc,U target,const U a[8],U mask,U ret){
 service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=pc,.target=target,.return_pc=ret,.defined_argument_mask=mask};
 memcpy(c->arguments,a,8*sizeof(U));service_table_callee_result r={.status=4,.stop=target,.missing=target};
 if(h->invoke)h->invoke(h->opaque,c,&r);
 if(r.status||!r.returned)halt(h,r.status?r.status:4,r.stop,r.missing,r.width);
 memset(c,0,sizeof(*c));return r.value;
}
static void loop(H*h){h->r->reached_vector_loop=1;halt(h,4,K(80ffeac),K(80ffeac),0);}
static int unlock(H*h,U owner,U word,U pc,U opcode){
 if(h->profile!=UPL_ABORT_RETURN_SERIAL_SINGLE_PE)halt(h,3,pc,opcode,4);
 U old=get(h,pc,word,4);h->r->lock_word=word;
 /* Explicit serialized MAX-oracle CASL transaction, including failed writeback. */
 put(h,pc,word,4,old==(uint32_t)owner?0:old);
 return old!=(uint32_t)owner;
}
int upl_abort_return_reference(const mapper_bus*b,U entry,const U x[31],U sp,unsigned profile,
 service_table_invoke_fn invoke,void*opaque,upl_abort_return_result*out){
 if(!out)return 4;
 memset(out,0,sizeof(*out));H state={.b=b,.r=out,.invoke=invoke,.opaque=opaque,.profile=profile},*h=&state;
 if(setjmp(h->escape))return(int)out->status;
 if(!x)halt(h,4,entry,0,0);
 U status=x[19],upl=x[25],vector=x[21],cleanup=0,thread=0,owner=0;
 out->upl=upl;out->vector=vector;
 if(entry==K(810050c)){
  if(x[22]&1){
   U empty=get(h,K(8100510),x[23],4);
   (void)get(h,K(8100518),sp+0x5c,4);vector=get(h,K(810051c),sp+0x28,8);out->vector=vector;
   (void)get(h,K(8100520),sp+0x44,4);(void)get(h,K(8100520),sp+0x48,4);(void)get(h,K(8100524),sp+0x40,4);
   if(empty!=1)loop(h);
   U a[8]={vector,upl,0};U value=call(h,K(8100538),K(80ffc30),a,7,K(810053c));
   put(h,K(810053c),x[23],4,value);
   U args[8]={upl};(void)call(h,K(8100544),K(80f96a8),args,1,K(8100548));loop(h);
  }
  status=0;thread=get(h,K(81005b4),sp+0x20,8);owner=get(h,K(81005b8),thread+0x4a0,4);
  out->thread=thread;if(unlock(h,owner,upl+8,K(81005c0),UINT32_C(0x88a2fd1f)))goto slow_early;
  cleanup=get(h,K(810056c),sp+0x18,8);
 }else if(entry==K(810054c)||entry==K(81005d4)){
  status=entry==K(810054c)?5:0;thread=get(h,entry==K(810054c)?K(8100550):K(81005dc),sp+0x20,8);
  owner=get(h,entry==K(810054c)?K(8100554):K(81005e0),thread+0x4a0,4);out->thread=thread;
  if(unlock(h,owner,vector+8,entry==K(810054c)?K(810055c):K(81005e8),UINT32_C(0x88a2fd1f)))goto slow_early;
  cleanup=get(h,K(810056c),sp+0x18,8);
 }else if(entry==K(8100608)){
  thread=get(h,K(8100608),sp+0x20,8);owner=get(h,K(810060c),thread+0x4a0,4);out->thread=thread;
  U is_vector=get(h,K(8100610),sp+0x3c,4);status=5;
  U pc=(is_vector&1)?K(8100620):K(8100640),word=(is_vector&1)?vector+8:upl+8;
  /* This branch loads cleanup before its conditional slow-unlock call. */
  if(profile!=UPL_ABORT_RETURN_SERIAL_SINGLE_PE)halt(h,3,pc,UINT32_C(0x88a2fd3f),4);
  U old=get(h,pc,word,4);out->lock_word=word;/* Explicit serialized MAX-oracle CASL transaction, including failed writeback. */
 put(h,pc,word,4,old==(uint32_t)owner?0:old);
  cleanup=get(h,(is_vector&1)?K(810062c):K(810064c),sp+0x18,8);
  if(old!=(uint32_t)owner)goto slow;
 }else if(entry==K(810056c))cleanup=get(h,K(810056c),sp+0x18,8);
 else halt(h,4,entry,entry,0);
 goto after_unlock;
slow_early:
 cleanup=get(h,K(81005f4),sp+0x18,8);
slow:
 thread=get(h,K(81005fc),sp+0x20,8);
 {U a[8]={out->lock_word-8,thread};(void)call(h,K(8100600),K(802ca00),a,3,K(8100604));}
after_unlock:
 out->value=status;out->work=cleanup;
 if(cleanup){
  put(h,K(8100574),cleanup+0x200,8,0);
  U work=get(h,K(8100580),sp+0x50,8),a[8]={K(7ad7d60),work};
  (void)call(h,K(8100584),K(808d6a0),a,3,K(8100588));
 }
 U ret=get(h,K(810058c),sp+0xc0,8);(void)ret;ret=get(h,K(810058c),sp+0xc8,8);
 for(unsigned i=0;i<5;i++){U pc=K(8100590)+i*4,off=0xb0-i*0x10;(void)get(h,pc,sp+off,8);(void)get(h,pc,sp+off+8,8);}
 out->returned=1;out->stop=ret;return 0;
}
