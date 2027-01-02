#include "abort_page_setup.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;upl_abort_page_setup_result*r;
 service_table_invoke_fn invoke;void*opaque;jmp_buf escape;} H;
static void halt(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->escape,1);}
static U get(H*h,U pc,U a,unsigned n){U v=0;
 if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);
 h->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;}
static void put(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;
 if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);
 h->r->writes++;}
static U call(H*h,U pc,U target,const U a[8],U mask){
 service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,.defined_argument_mask=mask};memcpy(c->arguments,a,8*sizeof(U));
 service_table_callee_result r={.status=4,.stop=target,.missing=target};if(h->invoke)h->invoke(h->opaque,c,&r);
 if(r.status||!r.returned)halt(h,r.status?r.status:4,r.stop,r.missing,r.width);
 memset(c,0,sizeof(*c));return r.value;}
static void boundary(H*h,U pc){h->r->stop=pc;h->r->reached_boundary=1;}
int upl_abort_page_setup_reference(const mapper_bus*b,U entry,const U input[31],U sp,
 service_table_invoke_fn invoke,void*opaque,upl_abort_page_setup_result*out){
 if(!out)return 4;
 memset(out,0,sizeof(*out));H state={.b=b,.r=out,.invoke=invoke,.opaque=opaque},*h=&state;
 if(setjmp(h->escape))return(int)out->status;
 if(!input)halt(h,4,entry,0,0);
 memcpy(out->registers,input,31*sizeof(U));
 U*x=out->registers;out->valid_register_mask=((UINT64_C(1)<<29)-1)&~((UINT64_C(1)<<19)-1);
 U flags;
 if(entry==K(8100048))goto page;
 if(entry!=K(80fffa8)&&entry!=K(80fffec))halt(h,4,entry,entry,0);
 flags=get(h,entry==K(80fffa8)?K(80fffa8):K(80fffec),x[25]+0x19,1);
 if(flags&4){
  U blocked=get(h,K(80fffb0),x[21]+0xac,4);put(h,K(80fffb8),x[21]+0xac,4,blocked&UINT32_C(0xffff7fff));
  U state_flags=get(h,K(80fffbc),x[28]+0x7c,4);
  if(state_flags&0x10){U a[8]={x[28]+4,0,0};(void)call(h,K(80fffd0),K(8047c54),a,7);state_flags=get(h,K(80fffd4),x[28]+0x7c,4);}
  put(h,K(80fffdc),x[28]+0x7c,4,state_flags&UINT32_C(0xffffffef));
 }
 if(x[24]&0x10){if(get(h,K(80ffff8),x[25]+0x19,1)&0x20){boundary(h,K(8100670));return 0;}}
 put(h,K(8100000),sp+0x4c,4,x[19]);x[19]=(uint32_t)x[19];
 U off=get(h,K(8100008),x[25]+0x20,8),paging=get(h,K(810000c),x[21]+0x60,8);
 U start=off+x[19]-paging;x[24]=start&~UINT64_C(0x3fff);x[22]=(start+(uint32_t)x[22]+0x3fff)&~UINT64_C(0x3fff);
 if(x[24]>=x[22]){boundary(h,K(81003bc));return 0;}x[26]=0;
page:
 flags=get(h,K(8100048),x[25]+0x18,1);x[23]=0;
 if(flags&0x10){U info=get(h,K(8100060),x[25]+((U)(uint32_t)(x[19]>>14)<<3)+0x94,4);x[23]=(info>>18)&1;}
 put(h,K(8100068),x[20]+8,4,0);flags=get(h,K(810006c),x[25]+0x18,4);unsigned looked_up=0;
 if(flags&0x100){
  U bitmap=get(h,K(8100078),x[25]+0x88,8),index=(x[19]>>20)&UINT64_C(0x3ffffff);
  U word=get(h,K(8100080),bitmap+index*8,8),bit=UINT64_C(1)<<((x[19]>>14)&63);
  if(word&bit){
   put(h,K(8100098),bitmap+index*8,8,word&~bit);flags=get(h,K(810009c),x[25]+0x18,4);
   if(!(flags&0x2000)){U a[8]={x[21],x[24]};x[27]=call(h,K(81000ac),K(810b0b0),a,3);looked_up=1;flags=get(h,K(81000b4),x[25]+0x18,4);}
  }
 }
 if(!looked_up)x[27]=0;
 if(flags&0x1000){
  U a[8]={x[28],x[19]},page=call(h,K(81000d0),K(810b0b0),a,3);
  if(page){U pf=get(h,K(81000d8),page+0x2c,4);put(h,K(81000e0),page+0x2c,4,pf&UINT32_C(0xfffffdff));
   U args[8]={page,1};(void)call(h,K(81000e8),K(810a520),args,3);if(!x[27]){boundary(h,K(81002a0));return 0;}}
 }
 boundary(h,K(81000f0));return 0;
}
