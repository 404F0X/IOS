/* XNU10063.141.1 vm_pageout.c:5691,8330..8445,10486,10587.
 * Target21G93 post-zalloc prelude; real writes to caller's saved stack. */
#include "abort_context.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;upl_abort_context_result*r;unsigned profile;
 service_table_invoke_fn invoke;void*opaque;jmp_buf escape;} H;
static void halt(H*h,unsigned s,U pc,U missing,U n){h->r->status=s;h->r->stop=pc;
 h->r->missing=missing;h->r->width=n;h->r->upl=h->r->registers[25];
 h->r->size=(uint32_t)h->r->registers[26];longjmp(h->escape,1);}
static U get(H*h,U pc,U a,unsigned n){U v=0;
 if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);
 h->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;}
static void put(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;
 if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);
 h->r->writes++;}
static U thread(H*h,U pc,U word){U v=0;
 if(!h->b||!h->b->action||!h->b->action(h->b->opaque,8,pc,word,&v))halt(h,3,pc,word,0);
 h->r->actions++;h->r->thread=v;return v;}
static U casa(H*h,U a,U desired){
 if(h->profile!=UPL_ABORT_CONTEXT_SERIAL_SINGLE_PE)halt(h,3,K(80ffe80),UINT64_C(0xc8e87d49),0);
 /* The explicit MAX/LSE original oracle exposes a write beat of the old
  * value even on comparison failure. It remains contended, not acquired. */
 U old=get(h,K(80ffe80),a,8);put(h,K(80ffe80),a,8,old?old:desired);return old;
}
static void boundary(H*h,U pc){h->r->stop=pc;h->r->reached_boundary=1;
 h->r->upl=h->r->registers[25];h->r->size=(uint32_t)h->r->registers[26];}
static void call(H*h,U pc,U target,const U a[8],unsigned mask){
 upl_abort_context_result*r=h->r;service_table_call*c=&r->pending;
 *c=(service_table_call){.pc=pc,.target=target,.defined_argument_mask=mask,.return_pc=pc+4};
 memcpy(c->arguments,a,8*sizeof(U));r->registers[30]=pc+4;r->valid_register_mask|=UINT64_C(1)<<30;
 for(unsigned j=0;j<8;j++)if(mask&(1u<<j)){r->registers[j]=a[j];r->valid_register_mask|=UINT64_C(1)<<j;}
 service_table_callee_result v={.status=4,.stop=target,.missing=target};
 if(h->invoke)h->invoke(h->opaque,c,&v);
 if(v.status||!v.returned)halt(h,v.status?v.status:4,v.stop,v.missing,v.width);
 memset(c,0,sizeof(*c));r->valid_register_mask&=~UINT64_C(255);boundary(h,pc+4);
}
static void run(H*h){
 upl_abort_context_result*out=h->r;U*r=out->registers;U sp=out->sp;
 U ctx=r[0],v=0,table=0,vector=0;out->context=ctx;out->upl=r[25];
 out->offset=r[20];out->size=(uint32_t)r[26];
 if(ctx){
  uint32_t limit=(uint32_t)r[19];if(limit>=32)limit=32;
  put(h,K(80ffe10),sp+0x58,4,limit);out->limit=limit;
  v=thread(h,K(80ffe14),UINT64_C(0xd538d088));put(h,K(80ffe18),ctx+0x200,8,v);
  put(h,K(80ffe1c),sp+0x50,8,ctx);out->work=ctx;
  v=get(h,K(80ffe20),r[25]+0x19,1);
  if(v&0x40)table=get(h,K(80ffe28),r[25]+0x40,8);
 }else{
  v=get(h,K(80ffe40),K(ab5daf4),4);put(h,K(80ffe48),K(ab5daf4),4,v+1);
  put(h,K(80ffe50),sp+0x50,8,sp+0x60);out->work=sp+0x60;
  put(h,K(80ffe58),sp+0x58,4,1);out->limit=1;
  v=get(h,K(80ffe5c),r[25]+0x19,1);
  if(v&0x40)table=get(h,K(80ffe28),r[25]+0x40,8);
 }
 if(table){r[22]=1;r[21]=r[25];vector=r[25];}else{r[22]=0;r[21]=0;}
 out->vector=vector;put(h,K(80ffe6c),sp+0x18,8,ctx);
 r[19]=thread(h,K(80ffe74),UINT64_C(0xd538d093));
 v=get(h,K(80ffe78),r[19]+0x4a0,4);
 if(casa(h,r[25]+8,v)){
  U a[8]={r[25],r[19],0};call(h,K(8100668),K(802bd98),a,7);return;
 }
 put(h,K(80ffe8c),sp+0x20,8,r[19]);put(h,K(80ffe8c),sp+0x28,8,r[21]);
 r[27]=r[26];r[19]=r[20];r[28]=r[20];out->offset=r[19];
 r[20]=get(h,K(80ffe9c),sp+0x50,8);out->work=r[20];
 put(h,K(80ffea0),sp+0x30,8,r[23]);put(h,K(80ffea4),sp+0x5c,4,r[24]);
 put(h,K(80ffea8),sp+0x3c,4,r[22]);
 if(r[22]){
  if(!(uint32_t)r[27]){boundary(h,K(81005d4));return;}
  if(!r[21]){boundary(h,K(810054c));return;}
  v=get(h,K(80ffeb8),r[21]+0x19,1);
  if(!(v&0x40)){boundary(h,K(810054c));return;}
  table=get(h,K(80ffec0),r[21]+0x40,8);if(!table){boundary(h,K(810054c));return;}
  U count=get(h,K(80ffec8),table+4,4);if(!count){boundary(h,K(810054c));return;}
  U index=0;uint32_t start=0,length=0,end=0;
  for(;;){
   start=(uint32_t)get(h,K(80ffedc),table+index+0x38,4);
   length=(uint32_t)get(h,K(80ffedc),table+index+0x3c,4);end=length+start;
   if((uint32_t)r[28]<=end-1)break;
   index+=16;if(index==count*16){boundary(h,K(810054c));return;}
  }
  r[25]=get(h,K(80fff00),table+index+0x30,8);
  if(!r[25]){boundary(h,K(810054c));return;}
  uint32_t available=end-(uint32_t)r[28];if(available>=length)available=length;
  uint32_t requested_end=(uint32_t)r[28]+(uint32_t)r[27];
  r[26]=end<requested_end?available:(uint32_t)r[27];
  uint32_t local=(uint32_t)r[28]-start;r[19]=local;
  if((uint32_t)r[28]<start){
   r[19]=r[28];if(index){
    put(h,K(8100698),sp,8,K(70567c5));put(h,K(8100698),sp+8,8,0x299f);
    U a[8]={K(70570e5)};call(h,K(81006a4),K(872d078),a,1);return;
   }
  }
  r[27]=(uint32_t)(r[27]-r[26]);r[28]=(uint32_t)(r[28]+r[26]);out->offset=r[19];
 }
 r[22]=0;put(h,K(80fff3c),r[23],4,0);
 v=get(h,K(80fff40),r[25]+0x18,4);
 if(!(v&0x40)){
  uint32_t requested=(uint32_t)r[26]+(uint32_t)r[19];
  uint32_t base=(uint32_t)get(h,K(80fff4c),r[25]+0x20,4);
  uint32_t aligned=base&UINT32_C(0xffffc000);
  uint32_t len=(uint32_t)get(h,K(80fff54),r[25]+0x28,4);
  uint32_t bound=((base+len+UINT32_C(0x3fff))&UINT32_C(0xffffc000))-aligned;
  r[22]=r[26];if(requested>bound){boundary(h,K(8100608));return;}
 }
 put(h,K(80fff78),sp+0x40,4,r[28]);put(h,K(80fff78),sp+0x44,4,r[27]);
 put(h,K(80fff7c),sp+0x48,4,r[26]);
 r[28]=get(h,K(80fff80),r[25]+0x38,8);r[21]=r[28];
 U a[8]={r[28]};
 if(v&0x1000){call(h,K(80fff90),K(80e9f58),a,1);return;}
 if(v&0x2000){call(h,K(80fffe8),K(80ea90c),a,1);return;}
 call(h,K(80fffa4),K(80e9f58),a,1);
}
int upl_abort_context_reference(const mapper_bus*b,U entry,const U x[31],U sp,unsigned profile,
 service_table_invoke_fn invoke,void*opaque,upl_abort_context_result*out){
 memset(out,0,sizeof(*out));memcpy(out->registers,x,sizeof(out->registers));out->sp=sp;
 out->valid_register_mask=((UINT64_C(1)<<29)-1)^((UINT64_C(1)<<19)-1);
 H state={.b=b,.r=out,.profile=profile,.invoke=invoke,.opaque=opaque};
 if(setjmp(state.escape))return(int)out->status;
 if(entry!=K(80ffe00))halt(&state,4,entry,entry,0);
 run(&state);out->upl=out->registers[25];out->size=(uint32_t)out->registers[26];return(int)out->status;
}
