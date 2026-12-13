/* Structured real caller, checked swaps and Bentley/McIlroy partition.
 * All closures issue their actual memory PCs and architecture actions. */
#include "sptm_qsort_large.h"
#include "sptm_qsort_median.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
typedef struct {const mapper_bus*b;sptm_qsort_result*r;sptm_qsort_state s;
 U base;unsigned profile;service_table_invoke_fn invoke;void*opaque;const sptm_qsort_raw_comparator*callback;jmp_buf fault;} H;
#define S(x) (h->base+UINT64_C(0x##x))
#define BIT(n) (UINT64_C(1)<<(n))
static void halt(H*h,unsigned status,U pc,U a,U n){h->r->status=status;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static void set(H*h,unsigned n,U v){h->s.x[n]=v;h->s.known_mask|=BIT(n);}
static U get(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n==8?v:v&((BIT(n*8))-1);}
static void put(H*h,U pc,U a,U v){if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,8,v))halt(h,2,pc,a,8);h->r->writes++;}
static void pair(H*h,U pc,U a,unsigned first,unsigned second){put(h,pc,a,h->s.x[first]);put(h,pc,a+8,h->s.x[second]);}
static void put32(H*h,U pc,U a,U v){if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,4,(uint32_t)v))halt(h,2,pc,a,4);h->r->writes++;}
static void loadpair(H*h,U pc,U a,unsigned first,unsigned second){set(h,first,get(h,pc,a,8));set(h,second,get(h,pc,a+8,8));}
static void cmp(H*h,U a,U b,unsigned width){U mask=width==32?UINT64_C(0xffffffff):UINT64_MAX;a&=mask;b&=mask;U v=(a-b)&mask;unsigned sign=width-1;h->s.nzcv=((v>>sign)<<3)|((v==0)<<2)|((a>=b)<<1)|((((a^b)&(a^v))>>sign)&1);h->s.nzcv_known=1;}
static unsigned carry(H*h){return(unsigned)(h->s.nzcv>>1)&1;}
static void ccmp(H*h,U a,U b,unsigned flags,int condition){if(condition)cmp(h,a,b,64);else{h->s.nzcv=flags;h->s.nzcv_known=1;}}
static U action(H*h,unsigned kind,U pc,U word,U operand,U modifier){U out=modifier;h->r->actions++;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,kind,pc,operand,&out))halt(h,3,pc,word,0);return out;}
static void dependency(H*h,U pc,U target,unsigned mask){h->r->pending=(service_table_call){.pc=pc,.target=target,.return_pc=h->s.x[30],.defined_argument_mask=mask};for(unsigned i=0;i<8;i++)h->r->pending.arguments[i]=h->s.x[i];halt(h,4,target,target,0);}
static void add(H*h,const sptm_qsort_result*r){h->r->reads+=r->reads;h->r->writes+=r->writes;h->r->actions+=r->actions;h->r->comparisons+=r->comparisons;h->r->swaps+=r->swaps;h->r->sort_calls+=r->sort_calls;}
static void failed(H*h,const sptm_qsort_result*r){h->r->pending=r->pending;halt(h,r->status?r->status:4,r->stop,r->missing,r->width);}
static void child(H*h,U entry,U ret,int swap){
 sptm_qsort_result r;sptm_qsort_state s;
 if(swap)vm_sptm_qsort_swap_state_at_reference(h->b,h->base,entry,&h->s,ret,h->profile,h->invoke,h->opaque,&r,&s);
 else vm_sptm_qsort_with_comparator_state_at_reference(h->b,h->base,entry,&h->s,ret,h->profile,h->invoke,h->opaque,h->callback,&r,&s);
 add(h,&r);h->s=s;if(r.status||!r.returned)failed(h,&r);
}
/* Real tail thunk6DC10: its checked plain return protects LR bit62. */
static void thunk_swap(H*h){
 U*x=h->s.x;set(h,2,x[20]);set(h,3,get(h,S(6dc14),h->s.sp+0x58,4));set(h,16,x[30]^(x[30]<<1));
 if(x[16]&BIT(62))halt(h,4,S(6dc20),S(6dc20),0);
 child(h,S(6db0c),x[30],1);
}
static void compare_rows(H*h,U pc){
 U*x=h->s.x;set(h,17,0xe4fe);U target=action(h,23,pc,UINT64_C(0xd73f0911),x[8],x[17]);set(h,30,pc+4);
 if(vm_sptm_qsort_comparator_state_at_reference(h->b,h->base,target,h->callback,&h->s,h->r)){
  if(h->r->status)longjmp(h->fault,1);
  dependency(h,pc,target,3);
 }
}
static void caller(H*h){
 U*x=h->s.x,sp=h->s.sp;U required=BIT(20)|BIT(21)|BIT(28);if(!h->s.sp_known||(h->s.known_mask&required)!=required)halt(h,4,S(6d240),S(6d240),0);
 set(h,8,get(h,S(6d240),sp+0x1c8,8));set(h,10,get(h,S(6d240),sp+0x1d0,8));set(h,9,get(h,S(6d244),sp+0x1d8,8));set(h,11,get(h,S(6d248),sp+0x58,4));
 if(!x[11]){
  set(h,11,get(h,S(6d27c),sp+0x14,4));if(!(x[11]&1))halt(h,4,S(6d774),S(6d774),0);
  cmp(h,x[8],x[10],64);ccmp(h,x[8],x[9],0,!carry(h));if(!carry(h))halt(h,4,S(6d774),S(6d774),0);
  set(h,11,get(h,S(6d290),sp+0x70,8));set(h,9,get(h,S(6d294),x[11],8));set(h,10,get(h,S(6d298),x[8],8));put(h,S(6d29c),x[11],x[10]);put(h,S(6d2a0),x[8],x[9]);h->r->swaps++;return;
 }
 set(h,4,get(h,S(6d250),sp+0x44,4));if(!x[4]){
  set(h,11,get(h,S(6d2a8),sp+0x14,4));if(!x[11])halt(h,4,S(6d774),S(6d774),0);
  cmp(h,x[8],x[10],64);ccmp(h,x[8],x[9],0,!carry(h));if(!carry(h))halt(h,4,S(6d774),S(6d774),0);
  set(h,11,get(h,S(6d2bc),sp+0x70,8));set(h,9,get(h,S(6d2c0),x[11],4));set(h,10,get(h,S(6d2c4),x[8],4));put32(h,S(6d2c8),x[11],x[10]);put32(h,S(6d2cc),x[8],x[9]);h->r->swaps++;return;
 }
 set(h,11,get(h,S(6d258),sp+0x70,8));pair(h,S(6d25c),sp+0x180,11,28);put(h,S(6d260),sp+0x190,x[21]);pair(h,S(6d264),sp+0x168,8,10);put(h,S(6d268),sp+0x178,x[9]);set(h,0,sp+0x180);set(h,1,sp+0x168);set(h,30,S(6d278));
 thunk_swap(h);
}
/* The active main frame's canary and authenticated epilogue. */
static void finish_main(H*h,U ret){
 U*x=h->s.x,sp=h->s.sp;set(h,8,get(h,S(6d73c),x[29]-0x60,8));set(h,9,get(h,S(6d748),S(fb40),8));cmp(h,x[9],x[8],64);
 if(x[9]!=x[8]){set(h,30,S(6d77c));dependency(h,S(6d778),S(6dd18),0);}
 h->s.sp=sp+0x2e0;for(unsigned i=0;i<6;i++){unsigned first=i?18+i*2:29;loadpair(h,S(6d758)+4*i,h->s.sp+0x50-i*16,first,i?first-1:30);}h->s.sp+=0x60;
 U next=action(h,18,S(6d770),UINT64_C(0xd65f0fff),x[30],h->s.sp);if(next!=ret)halt(h,4,next,next,0);h->r->value=x[0];h->r->returned=1;h->r->stop=ret;
}
static void recurse(H*h,U ret){
 sptm_qsort_result r;sptm_qsort_state s;vm_sptm_qsort_large_with_comparator_state_at_reference(h->b,h->base,S(6d01c),&h->s,ret,h->profile,h->invoke,h->opaque,h->callback,&r,&s);add(h,&r);h->s=s;if(r.status||!r.returned)failed(h,&r);
}
/* A tail partition reuses main's live frame. It must reenter the real
 * setup blocks, not allocate another frame or manufacture a caller ABI. */
static void tail_flags(H*h){
 U*x=h->s.x,sp=h->s.sp;set(h,8,x[24]|x[20]);h->s.nzcv=((x[8]&7)==0)<<2;h->s.nzcv_known=1;if(x[8]&7)set(h,9,(uint32_t)x[11]);put32(h,S(6d098),sp+0x58,x[9]);h->s.nzcv=((x[8]&3)==0)<<2;set(h,8,(uint32_t)((x[8]&3)?x[11]:x[10]));put32(h,S(6d0a4),sp+0x44,x[8]);
 cmp(h,x[24],x[28],64);ccmp(h,x[24],x[21],0,!carry(h));set(h,9,carry(h));set(h,8,x[24]+x[20]);put(h,S(6d0b8),sp+0x18,x[8]);cmp(h,x[24],0,64);set(h,8,x[24]==0);put32(h,S(6d0c4),sp+0x14,x[9]);set(h,8,(uint32_t)(x[8]|x[9]));put32(h,S(6d0cc),sp+0x5c,x[8]);put(h,S(6d0d0),sp+0x70,x[24]);
}
static void median_call(H*h,U ret){
 sptm_qsort_result r;sptm_qsort_state s;vm_sptm_qsort_median_with_comparator_state_at_reference(h->b,h->base,S(6d934),&h->s,ret,h->profile,h->invoke,h->opaque,h->callback,&r,&s);add(h,&r);h->s=s;if(r.status||!r.returned)failed(h,&r);
}
/* Real210..23C joins both sampling paths using the three selected records. */
static void final_median(H*h){
 U*x=h->s.x,sp=h->s.sp;pair(h,S(6d210),x[29]-0x78,24,23);put(h,S(6d214),x[29]-0x68,x[11]);pair(h,S(6d218),sp+0x1b0,19,26);put(h,S(6d21c),sp+0x1c0,x[22]);pair(h,S(6d220),sp+0x198,10,9);put(h,S(6d224),sp+0x1a8,x[8]);set(h,8,sp+0x1c8);set(h,0,x[29]-0x78);set(h,1,sp+0x1b0);set(h,2,sp+0x198);set(h,3,x[25]);set(h,30,S(6d240));median_call(h,S(6d240));caller(h);
}
/* Tukey's ninther: actual raw record construction and three separate real
 * median frames, followed by the shared fourth median. No host selection. */
static void sampled_median(H*h){
 U*x=h->s.x,sp=h->s.sp;set(h,8,x[1]>>3);set(h,27,x[8]*x[20]);set(h,8,x[24]+x[27]);pair(h,S(6d108),x[29]-0xa8,8,28);put(h,S(6d10c),x[29]-0x98,x[21]);set(h,8,x[24]+(x[27]<<1));pair(h,S(6d114),x[29]-0xc0,8,28);put(h,S(6d118),x[29]-0xb0,x[21]);pair(h,S(6d11c),x[29]-0x78,24,28);put(h,S(6d120),x[29]-0x68,x[21]);set(h,8,x[29]-0x90);set(h,0,x[29]-0x78);set(h,1,x[29]-0xa8);set(h,2,x[29]-0xc0);set(h,3,x[25]);set(h,30,S(6d13c));median_call(h,S(6d13c));
 loadpair(h,S(6d13c),x[29]-0x90,24,23);set(h,21,x[22]);set(h,8,get(h,S(6d144),x[29]-0x80,8));put(h,S(6d148),sp+0x48,x[8]);set(h,8,x[19]-x[27]);pair(h,S(6d150),x[29]-0xf0,8,28);set(h,8,get(h,S(6d154),sp+0x38,8));put(h,S(6d158),x[29]-0xe0,x[8]);set(h,8,x[19]+x[27]);put(h,S(6d160),sp+0x228,x[8]);put(h,S(6d164),sp+0x230,x[28]);set(h,8,get(h,S(6d168),sp+0x38,8));put(h,S(6d16c),sp+0x238,x[8]);pair(h,S(6d170),x[29]-0x78,19,28);set(h,8,get(h,S(6d174),sp+0x38,8));put(h,S(6d178),x[29]-0x68,x[8]);set(h,8,x[29]-0xd8);set(h,0,x[29]-0xf0);set(h,1,x[29]-0x78);set(h,2,sp+0x228);set(h,3,x[25]);set(h,30,S(6d194));median_call(h,S(6d194));
 loadpair(h,S(6d194),x[29]-0xd8,19,26);set(h,22,get(h,S(6d198),x[29]-0xc8,8));set(h,8,x[21]-(x[27]<<1));pair(h,S(6d1a0),sp+0x1f8,8,28);set(h,8,get(h,S(6d1a4),sp+0x38,8));put(h,S(6d1a8),sp+0x208,x[8]);set(h,8,x[21]-x[27]);pair(h,S(6d1b0),sp+0x1e0,8,28);set(h,8,get(h,S(6d1b4),sp+0x38,8));put(h,S(6d1b8),sp+0x1f0,x[8]);pair(h,S(6d1bc),x[29]-0x78,21,28);set(h,21,get(h,S(6d1c0),sp+0x38,8));put(h,S(6d1c4),x[29]-0x68,x[21]);set(h,8,sp+0x210);set(h,0,sp+0x1f8);set(h,1,sp+0x1e0);set(h,2,x[29]-0x78);set(h,3,x[25]);set(h,30,S(6d1e0));median_call(h,S(6d1e0));
 set(h,11,get(h,S(6d1e0),sp+0x48,8));set(h,10,get(h,S(6d1e4),sp+0x210,8));set(h,9,get(h,S(6d1e8),sp+0x218,8));set(h,8,get(h,S(6d1ec),sp+0x220,8));final_median(h);
}
/* Real0DC..23C setup for the remaining active-frame tail. */
static void tail_median(H*h){
 U*x=h->s.x,sp=h->s.sp;set(h,8,x[1]>>1);set(h,19,x[8]*x[20]+x[24]);set(h,8,x[1]-1);set(h,22,x[8]*x[20]+x[24]);cmp(h,x[1],41,64);put(h,S(6d0f0),sp+0x28,x[1]);put(h,S(6d0f4),sp+0x50,x[22]);if(x[1]>=41){sampled_median(h);return;}
 set(h,8,x[21]);set(h,9,x[28]);set(h,10,x[22]);set(h,22,x[21]);set(h,26,x[28]);set(h,11,x[21]);set(h,23,x[28]);final_median(h);
}
static void tail_insertion(H*h,U ret){
 U*x=h->s.x,sp=h->s.sp;pair(h,S(6d718),x[29]-0x78,24,28);put(h,S(6d71c),x[29]-0x68,x[21]);set(h,0,x[29]-0x78);set(h,2,x[20]);set(h,3,x[25]);set(h,4,0);set(h,5,get(h,S(6d730),sp+0x58,4));set(h,6,get(h,S(6d734),sp+0x44,4));set(h,30,S(6d73c));child(h,S(6d77c),S(6d73c),0);finish_main(h,ret);
}
/* Both scalar scan loops retain the original pointer/count registers.
 * Their equal-key side groups and crossing swaps use real checked records. */
static void partition(H*h,U ret){
 U*x=h->s.x,sp=h->s.sp;
again:
 put32(h,S(6d2d0),sp+0x48,0);set(h,25,get(h,S(6d2d4),sp+0x50,8));set(h,22,get(h,S(6d2d8),sp+0x18,8));set(h,9,x[22]);
 for(;;){
  set(h,23,0);set(h,19,x[9]);
  for(;;){
   set(h,28,x[9]);set(h,26,x[9]+x[23]);cmp(h,x[26],x[25],64);if(x[26]>x[25])break;
   if(x[26]){set(h,8,get(h,S(6d2fc),sp+0x68,8));cmp(h,x[26],x[8],64);ccmp(h,x[26],x[21],0,!carry(h));set(h,8,carry(h));set(h,9,get(h,S(6d30c),sp+0x5c,4));set(h,8,(uint32_t)(x[8]&x[9]));if(!(x[8]&1))halt(h,4,S(6d774),S(6d774),0);}
   else{set(h,8,get(h,S(6d31c),sp+0x5c,4));if(!x[8])halt(h,4,S(6d774),S(6d774),0);}
   set(h,0,x[26]);set(h,1,get(h,S(6d328),sp+0x70,8));set(h,8,get(h,S(6d32c),sp+0x60,8));compare_rows(h,S(6d334));cmp(h,x[0],1,32);if((int32_t)x[0]>=1)break;
   if(!(uint32_t)x[0]){
    set(h,8,get(h,S(6d344),sp+0x58,4));
    if(!x[8]){
     set(h,8,get(h,S(6d378),sp+0x68,8));cmp(h,x[22],x[8],64);ccmp(h,x[22],x[21],0,!carry(h));ccmp(h,x[26],x[8],2,carry(h));ccmp(h,x[26],x[21],0,!carry(h));if(!carry(h))halt(h,4,S(6d774),S(6d774),0);
     set(h,8,get(h,S(6d390),x[22],8));set(h,9,get(h,S(6d394),x[26],8));put(h,S(6d398),x[22],x[9]);put(h,S(6d39c),x[26],x[8]);h->r->swaps++;
    }else{
     set(h,4,get(h,S(6d34c),sp+0x44,4));if(!x[4]){
      set(h,8,get(h,S(6d3a4),sp+0x68,8));cmp(h,x[22],x[8],64);ccmp(h,x[22],x[21],0,!carry(h));ccmp(h,x[26],x[8],2,carry(h));ccmp(h,x[26],x[21],0,!carry(h));if(!carry(h))halt(h,4,S(6d774),S(6d774),0);
      set(h,8,get(h,S(6d3bc),x[22],4));set(h,9,get(h,S(6d3c0),x[26],4));put32(h,S(6d3c4),x[22],x[9]);put32(h,S(6d3c8),x[26],x[8]);h->r->swaps++;
     }else{
      set(h,8,get(h,S(6d354),sp+0x68,8));pair(h,S(6d358),sp+0x150,22,8);put(h,S(6d35c),sp+0x160,x[21]);pair(h,S(6d360),sp+0x138,26,8);put(h,S(6d364),sp+0x148,x[21]);set(h,0,sp+0x150);set(h,1,sp+0x138);set(h,30,S(6d374));thunk_swap(h);
     }
    }
    set(h,22,x[22]+x[20]);set(h,8,1);put32(h,S(6d3d4),sp+0x48,x[8]);
   }
   set(h,9,x[28]);set(h,23,x[23]+x[20]);set(h,19,x[19]+x[20]);
  }
  set(h,24,0);
  for(;;){
   set(h,27,x[25]+x[24]);cmp(h,x[26],x[27],64);if(x[26]>x[27])goto separated;
   if(x[27]){set(h,8,get(h,S(6d3fc),sp+0x68,8));cmp(h,x[27],x[8],64);ccmp(h,x[27],x[21],0,!carry(h));set(h,8,carry(h));set(h,9,get(h,S(6d40c),sp+0x5c,4));set(h,8,(uint32_t)(x[8]&x[9]));if(!(x[8]&1))halt(h,4,S(6d774),S(6d774),0);}
   else{set(h,8,get(h,S(6d41c),sp+0x5c,4));if(!x[8])halt(h,4,S(6d774),S(6d774),0);}
   set(h,0,x[27]);set(h,1,get(h,S(6d428),sp+0x70,8));set(h,8,get(h,S(6d42c),sp+0x60,8));compare_rows(h,S(6d434));if((uint32_t)x[0]>>31)break;
   if(!(uint32_t)x[0]){
    set(h,8,get(h,S(6d440),sp+0x58,4));
    if(!x[8]){
     set(h,9,get(h,S(6d47c),sp+0x68,8));cmp(h,x[27],x[9],64);ccmp(h,x[27],x[21],0,!carry(h));set(h,8,get(h,S(6d488),sp+0x50,8));ccmp(h,x[8],x[9],2,carry(h));ccmp(h,x[8],x[21],0,!carry(h));if(!carry(h))halt(h,4,S(6d774),S(6d774),0);
     set(h,8,get(h,S(6d498),x[27],8));set(h,21,get(h,S(6d49c),sp+0x50,8));set(h,9,get(h,S(6d4a0),x[21],8));put(h,S(6d4a4),x[27],x[9]);put(h,S(6d4a8),x[21],x[8]);h->r->swaps++;
    }else{
     set(h,4,get(h,S(6d448),sp+0x44,4));if(!x[4]){
      set(h,9,get(h,S(6d4b0),sp+0x68,8));cmp(h,x[27],x[9],64);ccmp(h,x[27],x[21],0,!carry(h));set(h,8,get(h,S(6d4bc),sp+0x50,8));ccmp(h,x[8],x[9],2,carry(h));ccmp(h,x[8],x[21],0,!carry(h));if(!carry(h))halt(h,4,S(6d774),S(6d774),0);
      set(h,8,get(h,S(6d4cc),x[27],4));set(h,21,get(h,S(6d4d0),sp+0x50,8));set(h,9,get(h,S(6d4d4),x[21],4));put32(h,S(6d4d8),x[27],x[9]);put32(h,S(6d4dc),x[21],x[8]);h->r->swaps++;
     }else{
      set(h,9,get(h,S(6d450),sp+0x68,8));pair(h,S(6d454),sp+0x120,27,9);put(h,S(6d458),sp+0x130,x[21]);set(h,8,x[21]);set(h,21,get(h,S(6d460),sp+0x50,8));pair(h,S(6d464),sp+0x108,21,9);put(h,S(6d468),sp+0x118,x[8]);set(h,0,sp+0x120);set(h,1,sp+0x108);set(h,30,S(6d478));thunk_swap(h);
     }
    }
    set(h,8,get(h,S(6d4e0),sp+0x30,8));set(h,21,x[21]+x[8]);put(h,S(6d4e8),sp+0x50,x[21]);set(h,8,1);put32(h,S(6d4f0),sp+0x48,x[8]);set(h,21,get(h,S(6d4f4),sp+0x38,8));
   }
   set(h,24,x[24]-x[20]);
  }
  set(h,8,x[25]+x[24]);set(h,9,get(h,S(6d504),sp+0x58,4));
  if(!x[9]){
   set(h,9,get(h,S(6d538),sp+0x68,8));cmp(h,x[26],x[9],64);ccmp(h,x[26],x[21],0,!carry(h));ccmp(h,x[8],x[9],2,carry(h));if(carry(h))halt(h,4,S(6d774),S(6d774),0);
   set(h,9,get(h,S(6d54c),x[26],8));set(h,10,get(h,S(6d550),x[8],8));put(h,S(6d554),x[26],x[10]);put(h,S(6d558),x[8],x[9]);h->r->swaps++;
  }else{
   set(h,4,get(h,S(6d50c),sp+0x44,4));if(!x[4]){
    set(h,9,get(h,S(6d560),sp+0x68,8));cmp(h,x[26],x[9],64);ccmp(h,x[26],x[21],0,!carry(h));ccmp(h,x[8],x[9],2,carry(h));if(carry(h))halt(h,4,S(6d774),S(6d774),0);
    set(h,9,get(h,S(6d574),x[26],4));set(h,10,get(h,S(6d578),x[8],4));put32(h,S(6d57c),x[26],x[10]);put32(h,S(6d580),x[8],x[9]);h->r->swaps++;
   }else{
    set(h,9,get(h,S(6d514),sp+0x68,8));pair(h,S(6d518),sp+0xf0,26,9);put(h,S(6d51c),sp+0x100,x[21]);pair(h,S(6d520),sp+0xd8,8,9);put(h,S(6d524),sp+0xe8,x[21]);set(h,0,sp+0xf0);set(h,1,sp+0xd8);set(h,30,S(6d534));thunk_swap(h);
   }
  }
  set(h,8,x[28]+x[20]);set(h,9,x[8]+x[23]);set(h,8,get(h,S(6d58c),sp+0x30,8));set(h,8,x[25]+x[8]);set(h,25,x[8]+x[24]);set(h,8,1);put32(h,S(6d59c),sp+0x48,x[8]);
 }
separated:
 set(h,26,get(h,S(6d5a4),sp+0x70,8));set(h,8,x[22]-x[26]);set(h,27,x[28]+x[23]);set(h,9,x[27]-x[22]);cmp(h,x[8],x[9],64);put(h,S(6d5b8),sp+0x20,x[9]);set(h,2,carry(h)?x[9]:x[8]);
 if(x[2]){
  set(h,10,get(h,S(6d5c4),sp+0x68,8));pair(h,S(6d5c8),sp+0xc0,26,10);put(h,S(6d5cc),sp+0xd0,x[21]);set(h,9,x[19]-x[22]);cmp(h,x[8],x[9],64);set(h,8,carry(h)?x[9]:x[8]);set(h,8,x[28]-x[8]);set(h,8,x[8]+x[23]);pair(h,S(6d5e4),sp+0xa8,8,10);put(h,S(6d5e8),sp+0xb8,x[21]);set(h,0,sp+0xc0);set(h,1,sp+0xa8);set(h,3,get(h,S(6d5f4),sp+0x58,4));set(h,4,get(h,S(6d5f8),sp+0x44,4));set(h,30,S(6d600));child(h,S(6db0c),S(6d600),1);
 }
 set(h,23,get(h,S(6d600),sp+0x28,8));set(h,19,x[23]*x[20]+x[26]);set(h,9,get(h,S(6d608),sp+0x50,8));set(h,8,x[9]-x[25]);set(h,22,x[8]-x[24]);set(h,8,x[9]+x[20]);set(h,8,x[19]-x[8]);cmp(h,x[22],x[8],64);set(h,2,carry(h)?x[8]:x[22]);set(h,28,get(h,S(6d624),sp+0x68,8));
 if(x[2]){
  pair(h,S(6d62c),sp+0x90,27,28);put(h,S(6d630),sp+0xa0,x[21]);set(h,8,x[19]-x[2]);pair(h,S(6d638),sp+0x78,8,28);put(h,S(6d63c),sp+0x88,x[21]);set(h,0,sp+0x90);set(h,1,sp+0x78);set(h,3,get(h,S(6d648),sp+0x58,4));set(h,4,get(h,S(6d64c),sp+0x44,4));set(h,30,S(6d654));child(h,S(6db0c),S(6d654),1);
 }
 set(h,25,get(h,S(6d654),sp+0x60,8));set(h,8,get(h,S(6d658),sp+0x48,4));
 if(!x[8]){
  set(h,8,x[23]>>2);set(h,4,x[8]+1);set(h,8,get(h,S(6d668),sp+0x70,8));pair(h,S(6d66c),x[29]-0x78,8,28);put(h,S(6d670),x[29]-0x68,x[21]);set(h,0,x[29]-0x78);set(h,1,x[23]);set(h,2,x[20]);set(h,3,x[25]);set(h,5,get(h,S(6d684),sp+0x58,4));set(h,6,get(h,S(6d688),sp+0x44,4));set(h,30,S(6d690));child(h,S(6d77c),S(6d690),0);if(x[0]&1){finish_main(h,ret);return;}
 }
 /* Real smaller-side recursive call followed by the larger-side tail.
  * The child uses this same Bus and preserves its actual nested PAC frame. */
 set(h,8,get(h,S(6d694),sp+0x20,8));set(h,24,(uint32_t)x[8]);set(h,23,(uint32_t)x[22]);cmp(h,x[24],(uint32_t)x[22],64);int left_larger=x[24]>(uint32_t)x[22];set(h,22,x[20]?x[24]/x[20]:0);set(h,26,x[20]?x[23]/x[20]:0);
 if(left_larger){
  cmp(h,x[23],x[20],64);if(x[23]>x[20]){set(h,0,x[19]-x[23]);set(h,1,x[26]);set(h,2,x[20]);set(h,3,x[25]);set(h,30,S(6d6cc));recurse(h,S(6d6cc));}
  cmp(h,x[24],x[20],64);if(x[24]<=x[20]){finish_main(h,ret);return;}set(h,1,x[22]);set(h,24,get(h,S(6d6d8),sp+0x70,8));
 }else{
  cmp(h,x[24],x[20],64);if(x[24]>x[20]){set(h,0,get(h,S(6d6e8),sp+0x70,8));set(h,1,x[22]);set(h,2,x[20]);set(h,3,x[25]);set(h,30,S(6d6fc));recurse(h,S(6d6fc));}
  cmp(h,x[23],x[20],64);if(x[23]<=x[20]){finish_main(h,ret);return;}set(h,24,x[19]-x[23]);set(h,1,x[26]);set(h,10,get(h,S(6d70c),sp+0xc,4));set(h,9,get(h,S(6d70c),sp+0x10,4));set(h,11,2);tail_flags(h);
 }
 cmp(h,x[1],7,64);if(x[1]<=7){tail_insertion(h,ret);return;}tail_median(h);goto again;
}
static void run(H*h,U entry,U ret){
  const mapper_bus*b=h->b;U base=h->base;unsigned profile=h->profile;service_table_invoke_fn invoke=h->invoke;void*opaque=h->opaque;
  if(entry==S(6d014)||entry==S(6d01c)){
   sptm_qsort_result child;sptm_qsort_state s;vm_sptm_qsort_with_comparator_state_at_reference(b,base,entry,&h->s,ret,profile,invoke,opaque,h->callback,&child,&s);add(h,&child);h->s=s;
   if(child.status==4&&child.stop==S(6d0fc)&&!child.pending.target)entry=S(6d0fc);
   else if(child.status==4&&child.pending.pc==S(6d23c)&&child.pending.target==S(6d934))entry=S(6d934);
   else{
    if(child.status||!child.returned)failed(h,&child);
    h->r->value=child.value;h->r->stop=child.stop;h->r->returned=child.returned;return;
   }
  }
  if(entry==S(6d0fc)){sampled_median(h);entry=S(6d278);}
  if(entry==S(6d934)){
   sptm_qsort_result child;sptm_qsort_state s;vm_sptm_qsort_median_with_comparator_state_at_reference(b,base,entry,&h->s,S(6d240),profile,invoke,opaque,h->callback,&child,&s);add(h,&child);h->s=s;
   if(child.status||!child.returned)failed(h,&child);
   if(child.stop!=S(6d240))halt(h,4,child.stop,child.stop,0);
   entry=S(6d240);
  }
  if(entry==S(6d240)){caller(h);entry=S(6d278);}
  if(entry==S(6dc10)){thunk_swap(h);if(h->s.x[30]!=S(6d278))halt(h,4,h->s.x[30],h->s.x[30],0);entry=S(6d278);}
  if(entry!=S(6d278))halt(h,4,entry,entry,0);
  partition(h,ret);
}
int vm_sptm_qsort_large_with_comparator_state_at_reference(const mapper_bus*b,U base,U entry,const sptm_qsort_state*input,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,const sptm_qsort_raw_comparator*callback,sptm_qsort_result*r,sptm_qsort_state*out){
 if(!r)return 4;
 memset(r,0,sizeof(*r));H storage={.b=b,.r=r,.base=base,.profile=profile,.invoke=invoke,.opaque=opaque,.callback=callback};H*h=&storage;if(input)h->s=*input;
 if(!setjmp(h->fault)){
  if(profile!=8)halt(h,3,entry,UINT64_C(0xd503237f),0);
  if(!input||!input->sp_known)halt(h,4,entry,entry,0);
  run(h,entry,ret);
 }
 if(out)*out=h->s;
 return(int)r->status;
}
int vm_sptm_qsort_large_state_at_reference(const mapper_bus*b,U base,U entry,const sptm_qsort_state*input,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_qsort_result*r,sptm_qsort_state*out){
 return vm_sptm_qsort_large_with_comparator_state_at_reference(b,base,entry,input,ret,profile,invoke,opaque,NULL,r,out);
}
