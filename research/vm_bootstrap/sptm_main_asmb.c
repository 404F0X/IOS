/* Optional /chosen/asmb and lp-sip2 in actual main736F4..73788,
 * joining73870..73878. The interleaved7378C fixup arm is a separate path. */
#include "sptm_main_asmb.h"
#include "sptm_io_ranges.h"
#include "sptm_debug_header.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
typedef struct {const mapper_bus*b;sptm_main_asmb_result*r;U base;
 unsigned profile;service_table_invoke_fn invoke;void*opaque;jmp_buf fault;} H;
#define S(x) (h->base+UINT64_C(0x##x))
#define BIT(n) (UINT64_C(1)<<(n))
static void halt(H*h,unsigned status,U pc,U a,U n){h->r->status=status;h->r->pc=h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static U get(H*h,U pc,U a,unsigned n){U v=0;h->r->pc=pc;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n==8?v:v&((BIT(n*8))-1);}
static void put(H*h,U pc,U a,unsigned n,U v){h->r->pc=pc;if(n<8)v&=BIT(n*8)-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);h->r->writes++;}
static void set(H*h,unsigned n,U v){h->r->x[n]=v;h->r->known_mask|=BIT(n);}
static void cmp(H*h,U a,U b,unsigned width){U mask=width==32?UINT64_C(0xffffffff):UINT64_MAX;U r=(a-b)&mask;a&=mask;b&=mask;unsigned sign=width-1;h->r->nzcv=((r>>sign)<<3)|((r==0)<<2)|((a>=b)<<1)|((((a^b)&(a^r))>>sign)&1);h->r->nzcv_known=1;}
static void helper_done(H*h,U value){
 /* Both linked helpers obey their actual callee-save/return paths. Their
  * incidental caller registers and SIMD values are not exported by that API. */
 h->r->known_mask&=UINT64_C(0x3ff80000);set(h,0,value);h->r->nzcv_known=0;
}
static void helper_fault(H*h,unsigned status,U pc,U missing,U width,const service_table_call*p){h->r->pending=*p;h->r->known_mask=0;h->r->sp_known=h->r->nzcv_known=0;halt(h,status?status:4,pc,missing,width);}
static void lookup(H*h){sptm_main_asmb_result*r=h->r;sptm_io_ranges_result c;
 vm_sptm_io_ranges_at_reference(h->b,h->base,S(72440),r->x,r->sp,S(73714),h->profile,h->invoke,h->opaque,&c);
 r->reads+=c.reads;r->writes+=c.writes;r->actions+=c.actions;
 if(c.status||!c.returned)helper_fault(h,c.status,c.stop,c.missing,c.width,&c.pending);
 if(c.stop!=S(73714))halt(h,4,c.stop,c.stop,0);
 helper_done(h,c.value);
}
static void property(H*h){sptm_main_asmb_result*r=h->r;sptm_debug_header_result c;
 vm_sptm_debug_header_at_reference(h->b,h->base,S(726a0),r->x,r->sp,S(73744),h->profile,h->invoke,h->opaque,&c);
 r->reads+=c.reads;r->writes+=c.writes;r->actions+=c.actions;
 if(c.status||!c.returned)helper_fault(h,c.status,c.stop,c.missing,c.width,&c.pending);
 if(c.stop!=S(73744))halt(h,4,c.stop,c.stop,0);
 helper_done(h,c.value);
}
int vm_sptm_main_asmb_at_reference(const mapper_bus*b,U base,U entry,const U input[31],U sp,U nzcv,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_main_asmb_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));if(input){memcpy(r->x,input,sizeof(r->x));r->known_mask=UINT64_C(0x7fffffff);}r->sp=sp;r->nzcv=nzcv&15;r->sp_known=r->nzcv_known=1;
 H state={.b=b,.r=r,.base=base,.profile=profile,.invoke=invoke,.opaque=opaque};H*h=&state;
 if(!setjmp(h->fault)){
  if(entry!=S(736f4))halt(h,4,entry,entry,0);
  if(profile!=7&&profile!=8)halt(h,3,entry,profile,0);
  put(h,S(736f4),r->x[29]-0x58,8,0);set(h,20,S(58000));set(h,0,get(h,S(736fc),r->x[20]+0x9a0,8));set(h,2,S(6cb7));set(h,3,r->x[29]-0x58);set(h,1,0);set(h,30,S(73714));lookup(h);cmp(h,r->x[0],1,32);
  if((unsigned)r->x[0]!=1)goto absent;
  put(h,S(7371c),sp+0x60,8,0);put(h,S(73720),sp+0x5c,4,0);set(h,8,get(h,S(73724),r->x[20]+0x9a0,8));set(h,0,get(h,S(73728),r->x[29]-0x58,8));r->node=r->x[0];
  U lo=get(h,S(7372c),r->x[8],8),hi=get(h,S(7372c),r->x[8]+8,8);set(h,4,lo);set(h,5,hi);set(h,1,S(6cc4));set(h,2,sp+0x60);set(h,3,sp+0x5c);set(h,30,S(73744));property(h);cmp(h,r->x[0],1,32);
  if((unsigned)r->x[0]!=1)goto absent;
  set(h,8,get(h,S(7374c),sp+0x5c,4));r->property_size=r->x[8];cmp(h,r->x[8],4,32);if(r->x[8]!=4)halt(h,4,S(74b78),S(74b78),0);
  set(h,8,get(h,S(73758),sp+0x60,8));r->property=r->x[8];cmp(h,r->x[8],0,64);set(h,9,r->x[8]!=0);set(h,10,S(a5000));put(h,S(73768),r->x[10]+0x1b0,1,r->x[9]);r->asmb_enabled=r->x[9];
  if(r->x[8]){set(h,8,7);set(h,9,S(58000));put(h,S(73778),r->x[9]+0x221,1,r->x[8]);set(h,8,13);put(h,S(73784),r->x[9]+0x222,1,r->x[8]);}goto done;
 absent:set(h,8,S(a5000));put(h,S(73874),r->x[8]+0x1b0,1,0);
 done:r->pc=r->stop=S(73878);
 }
 r->value=r->x[0];return(int)r->status;
}
