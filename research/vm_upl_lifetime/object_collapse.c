/* vm_object.c:4764..5190 (XNU10063.141.1); target inline collapse/bypass.
 * Reads are kept as distinct full expressions to preserve original order. */
#include "object_collapse.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;upl_object_collapse_result*r;
 service_table_invoke_fn invoke;void*opaque;jmp_buf escape;} H;
static void halt(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;
 h->r->missing=a;h->r->width=n;longjmp(h->escape,1);}
static U get(H*h,U pc,U a,unsigned n){U v=0;
 if(!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);
 h->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;}
static void put(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;
 if(!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);
 h->r->writes++;}
static U call(H*h,U pc,U target,U a0,U a1,unsigned mask){
 service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=pc,.target=target,
 .arguments={a0,a1},.defined_argument_mask=mask,.return_pc=pc+4};
 service_table_callee_result r={.status=4,.stop=target,.missing=target};
 if(h->invoke)h->invoke(h->opaque,c,&r);
 if(r.status||!r.returned)halt(h,r.status?r.status:4,r.stop,r.missing,r.width);
 memset(c,0,sizeof(*c));return r.value;
}
static void inc(H*h,U rd,U wr,U a){U v=get(h,rd,a,8);put(h,wr,a,8,v+1);}
static void boundary(H*h,U pc){h->r->stop=pc;h->r->reached_boundary=1;}
static int run(H*h,U entry,const U x[31],U sp){
 upl_object_collapse_result*out=h->r;
 U obj=x[23],back=x[24],original=0,shadowp=x[28],offsetp=x[19],hint=0,can=0;
 U bf=0,of=0,ref=0,sz=0,rc=0,brc=0,delta=0,next=0,v=0;unsigned exclusive=0;
 if(entry==K(80e8418)){
  obj=x[0];original=obj;hint=x[1];can=(uint32_t)x[2];out->original=obj;out->object=obj;out->hint=hint;
  inc(h,K(80e8448),K(80e8450),K(abe9db0));if(!obj)goto returned;
  shadowp=obj+0x48;back=get(h,K(80e8460),shadowp,8);out->backing=back;
  inc(h,K(80e8468),K(80e8470),K(abe9db8));if(!back)goto returned;
  offsetp=obj+0x58;goto lock_backing;
 }
 if(entry!=K(80e85c4)&&entry!=K(80e86b4))halt(h,4,entry,entry,0);
 /* Private saved locals are read lazily at their original instruction PCs. */
 out->object=obj;out->backing=back;
 if(entry==K(80e86b4))goto collapse_body;
 if(get(h,K(80e85c4),obj+0x74,2))goto descend;
 if(get(h,K(80e863c),obj+0x78,4))goto descend;
 bf=get(h,K(80e8644),back+0x7c,4);if(!(bf&0x800))goto descend;
 if(get(h,K(80e864c),back+0x74,2))goto descend;
 if(get(h,K(80e8654),back+0x78,4))goto descend;
 of=get(h,K(80e865c),obj+0x7c,4);
 if((of&0x18000)!=0x18000||(bf&0x18000)!=0x18000){
  (void)get(h,K(80e8dac),obj+0x7c,4);(void)get(h,K(80e8db4),back+0x7c,4);
  (void)call(h,K(80e8ddc),K(872d078),K(7056656),0,1);halt(h,4,K(80e8de0),K(80e8de0),0);
 }
 next=get(h,K(80e8678),back+0x48,8);
 if(next&&get(h,K(80e8680),next+0x38,8)==back)goto descend;
 ref=get(h,K(80e868c),back+0x28,4);
 if(ref==1){
  v=get(h,K(80e869c),K(ab2e370),4);
  if(v||!(of&0x40)||!(bf&0x40)){
   exclusive=(unsigned)get(h,K(80e86ac),sp+0x5c,4)&1;
   if(!exclusive){(void)call(h,K(80e8d08),K(802e72c),x[21]+8,0,1);boundary(h,K(80e8d0c));return 0;}
   goto collapse_body;
  }
 }
 can=get(h,K(80e889c),sp+0x4c,4);if(!can)goto descend;
 sz=get(h,K(80e88bc),obj+0x18,8);rc=get(h,K(80e88c4),obj+0x2c,4);
 if((sz>>14)!=rc){
  if((bf|of)&0x40)goto deeper;
  delta=get(h,K(80e8954),offsetp,8);v=get(h,K(80e8958),back+0x18,8);
  brc=get(h,K(80e8960),back+0x2c,4);U outside=(v>>14)-(sz>>14);
  if(brc>outside&&brc-outside>rc)goto deeper;
  v=get(h,K(80e8978),obj+0x98,8);hint=get(h,K(80e897c),sp+0x40,8);
  hint=v==UINT64_MAX?(hint<0x20000?0:hint-0x20000):v;out->hint=hint;
  U pager=get(h,K(80e8994),back+0x50,8);
  if(pager&&!(bf&0x200000)&&(bf&0x4000)){
   v=get(h,K(80e89a4),back+0x60,8);
   v=call(h,K(80e89b4),K(80b57ec),pager,v+hint+delta,3);
   if(v==1){boundary(h,K(80e89dc));return 0;}
  }
  if(brc){(void)call(h,K(80e89d0),K(810b0b0),back,hint+delta,3);boundary(h,K(80e89d4));return 0;}
 }
 exclusive=(unsigned)get(h,K(80e88d0),sp+0x5c,4)&1;
 if(!exclusive){(void)call(h,K(80e8d08),K(802e72c),back+8,0,1);boundary(h,K(80e8d0c));return 0;}
 put(h,K(80e88d8),obj+0x98,8,0);next=get(h,K(80e88dc),back+0x48,8);
 if(next){
  v=get(h,K(80e88e8),K(ab5d048),8);
  if(v==next){boundary(h,K(80e88f4));return 0;}
  (void)call(h,K(80e8914),K(802dcbc),next+8,0,1);boundary(h,K(80e8918));return 0;
 }
 put(h,K(80e8a04),obj+0x48,8,0);put(h,K(80e8a08),obj+0x58,8,0);
 v=get(h,K(80e8a0c),back+0x38,8);if(v==obj)put(h,K(80e8a18),back+0x38,8,0);
 ref=get(h,K(80e8a1c),back+0x28,4);
 if((int32_t)ref>2)goto drop_reference;
 v=get(h,K(80e8a28),back+0x7e,1);
 if(!(v&0x40)&&ref==2)goto drop_reference;
 v=get(h,K(80e8a6c),obj+0x78,4);put(h,K(80e8a74),obj+0x78,4,v+1);
 if((uint32_t)(v+1)==0){(void)call(h,K(80e8dfc),K(872d078),K(7056ab7),0,1);return(int)out->status;}
 (void)call(h,K(80e8a80),K(802e72c),obj+8,0,1);boundary(h,K(80e8a84));return 0;
drop_reference:
 put(h,K(80e8a3c),back+0x28,4,ref-1);
 (void)call(h,K(80e8a44),K(802e72c),back+8,0,1);boundary(h,K(80e8a48));return 0;
descend:
 original=get(h,K(80e88a4),sp+0x50,8);
 if(obj!=original)(void)call(h,K(80e88b4),K(802e72c),obj+8,0,1);
 obj=back;shadowp=obj+0x48;back=get(h,K(80e84a4),shadowp,8);
 inc(h,K(80e84ac),K(80e84b4),K(abe9db8));if(!back)goto chain_end;
 offsetp=obj+0x58;goto lock_backing;
deeper:
 original=get(h,K(80e8acc),sp+0x50,8);
 if(obj!=original)(void)call(h,K(80e8adc),K(802e72c),obj+8,0,1);
 obj=back;shadowp=obj+0x48;back=get(h,K(80e8ae8),shadowp,8);
 inc(h,K(80e8af0),K(80e8af8),K(abe9db8));if(!back)goto chain_end;
 offsetp=obj+0x58;
lock_backing:
 out->object=obj;out->backing=back;
 v=get(h,K(80e8554),K(ab5d048),8);
 /* Full-entry prologue produced shared-pass=1; interiors read their own
  * saved local rather than silently assuming a lock mode. */
 U shared=entry==K(80e8418)?1:get(h,K(80e8558),sp+0x6c,4)&1;
 if(v==back){boundary(h,K(80e8568));return 0;}
 if(!shared){(void)call(h,K(80e8630),K(802dc10),back+8,0,1);boundary(h,K(80e8634));return 0;}
 (void)call(h,K(80e85c0),K(802dcbc),back+8,0,1);boundary(h,K(80e85c4));return 0;
chain_end:
 original=get(h,K(80e8d58),sp+0x50,8);out->object=obj;out->backing=0;
 if(obj!=original){boundary(h,K(80e8d64));return 0;}
returned:
 out->returned=1;out->stop=x[30];return 0;
collapse_body:;
 /* Exclusive pass: resident-page rename/free dependencies stay real invokes. */
 delta=get(h,K(80e86b4),obj+0x58,8);sz=get(h,K(80e86b8),obj+0x18,8);
 v=get(h,K(80e86bc),back,4);U page=0;
 if(v&0x80000000){U base=get(h,K(80e8704),x[22]+0x8f8,8);page=base+(U)(int64_t)(int32_t)(v&0x7fffffff)*0x30;}
 else page=v?K(0)|((v&UINT64_C(0xffffffff))<<6):0;
 if(page!=back){
  U off=get(h,K(80e8714),page+0x18,8);
  if(off<delta||off-delta>=sz){(void)call(h,K(80e86d0),K(810a520),page,1,3);boundary(h,K(80e86d4));return 0;}
  (void)call(h,K(80e872c),K(810b0b0),obj,off-delta,3);boundary(h,K(80e8730));return 0;
 }
 v=get(h,K(80e8784),K(ab2e370),4);
 if(v){U pager=get(h,K(80e878c),obj+0x50,8);
  if(pager&&get(h,K(80e8794),back+0x50,8)){(void)call(h,K(80e87a4),K(80e9e60),obj,back,3);boundary(h,K(80e87a8));return 0;}}
 U pager=get(h,K(80e87b0),back+0x50,8);
 offsetp=get(h,K(80e87b4),sp+0x60,8);
 if(pager){
  put(h,K(80e87bc),obj+0x50,8,pager);
  bf=get(h,K(80e87c0),back+0x7c,4);of=get(h,K(80e87c4),obj+0x7c,4);
  of=(of&~UINT64_C(0x40))|(bf&0x40);put(h,K(80e87d0),obj+0x7c,4,of);
  v=get(h,K(80e87d4),back+0x68,8);put(h,K(80e87d8),obj+0x68,8,v);
  bf=get(h,K(80e87dc),back+0x7c,4);of=(of&~UINT64_C(0x100))|(bf&0x100);put(h,K(80e87e8),obj+0x7c,4,of);
  bf=get(h,K(80e87ec),back+0x7c,4);of=(of&~UINT64_C(0x80))|(bf&0x80);put(h,K(80e87f8),obj+0x7c,4,of);
  U pagingoff=get(h,K(80e87fc),back+0x60,8);put(h,K(80e8804),obj+0x60,8,pagingoff+delta);
  if(v)put(h,K(80e880c),obj+0x68,8,obj);
  bf=get(h,K(80e8810),back+0x7c,4);put(h,K(80e881c),back+0x7c,4,bf&~UINT64_C(0x140));
  put(h,K(80e8820),back+0x60,8,0);put(h,K(80e8820),back+0x68,8,0);put(h,K(80e8824),back+0x50,8,0);
 }
 next=get(h,K(80e8828),back+0x48,8);put(h,K(80e882c),shadowp,8,next);
 U zeroat=offsetp;
 if(next){v=get(h,K(80e883c),back+0x58,8);U old=get(h,K(80e8840),offsetp,8);
  put(h,K(80e8848),offsetp,8,old+v);put(h,K(80e884c),back+0x48,8,0);zeroat=back+0x58;}
 put(h,K(80e8850),zeroat,8,0);inc(h,K(80e8858),K(80e8860),K(abe9dd8));
 pager=get(h,K(80e8864),back+0x50,8);
 if(pager){v=get(h,K(80e8870),K(aba0968),4);put(h,K(80e8878),K(aba0968),4,v+1);
  (void)call(h,K(80e8880),K(80e8e20),back,0,1);boundary(h,K(80e8884));return 0;}
 bf=get(h,K(80e84d0),back+0x7c,4);put(h,K(80e84d8),back+0x7c,4,bf&~UINT64_C(0x4000));
 (void)call(h,K(80e84e4),K(802e72c),back+8,0,1);boundary(h,K(80e84e8));return 0;
}
int upl_object_collapse_reference(const mapper_bus*b,U entry,const U x[31],U sp,
 service_table_invoke_fn invoke,void*opaque,upl_object_collapse_result*out){
 memset(out,0,sizeof(*out));H state={.b=b,.r=out,.invoke=invoke,.opaque=opaque};
 if(setjmp(state.escape))return(int)out->status;
 return run(&state,entry,x,sp);
}
