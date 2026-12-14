/* Actual T8132 qsort small-array closure. The insertion algorithm and swaps
 * retain original access PCs, private frames, PAuth and conditional flags. */
#include "sptm_qsort.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
typedef struct {const mapper_bus*b;sptm_qsort_result*r;sptm_qsort_state s;
 U base;unsigned profile;const sptm_qsort_raw_comparator*callback;jmp_buf fault;} H;
#define S(x) (h->base+UINT64_C(0x##x))
#define BIT(n) (UINT64_C(1)<<(n))
static void stop(H*h,unsigned status,U pc,U a,U n){h->r->status=status;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static void need(H*h,U mask,U pc){if((h->s.known_mask&mask)!=mask)stop(h,4,pc,pc,0);}
static void set(H*h,unsigned n,U v){h->s.x[n]=v;h->s.known_mask|=BIT(n);}
static U get(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);h->r->reads++;return n==8?v:v&((BIT(n*8))-1);}
static void put(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=BIT(n*8)-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))stop(h,2,pc,a,n);h->r->writes++;}
static void pair(H*h,U pc,U a,unsigned first,unsigned second){need(h,BIT(first)|BIT(second),pc);put(h,pc,a,8,h->s.x[first]);put(h,pc,a+8,8,h->s.x[second]);}
static void loadpair(H*h,U pc,U a,unsigned first,unsigned second){set(h,first,get(h,pc,a,8));set(h,second,get(h,pc,a+8,8));}
static void cmp(H*h,U a,U b,unsigned width){U mask=width==32?UINT64_C(0xffffffff):UINT64_MAX;a&=mask;b&=mask;U v=(a-b)&mask;unsigned sign=width-1;h->s.nzcv=((v>>sign)<<3)|((v==0)<<2)|((a>=b)<<1)|((((a^b)&(a^v))>>sign)&1);h->s.nzcv_known=1;}
static unsigned carry(H*h){return(unsigned)(h->s.nzcv>>1)&1;}
static void ccmp(H*h,U a,U b,unsigned flags,int condition){if(condition)cmp(h,a,b,64);else{h->s.nzcv=flags;h->s.nzcv_known=1;}}
static void logical(H*h,U value){h->s.nzcv=((value>>63)<<3)|((value==0)<<2);h->s.nzcv_known=1;}
static U action(H*h,unsigned kind,U pc,U word,U operand,U modifier){U out=modifier;h->r->actions++;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,kind,pc,operand,&out))stop(h,3,pc,word,0);return out;}
static void dependency(H*h,U pc,U target,unsigned mask){h->r->pending=(service_table_call){.pc=pc,.target=target,.return_pc=h->s.x[30],.defined_argument_mask=mask};for(unsigned i=0;i<8;i++)h->r->pending.arguments[i]=h->s.x[i];stop(h,4,target,target,0);}
static void trap(H*h,U pc){stop(h,4,pc,pc,0);}
static void authenticate_return(H*h,U pc,U ret){U next=action(h,18,pc,UINT64_C(0xd65f0fff),h->s.x[30],h->s.sp);if(next!=ret)stop(h,4,next,next,0);}

/* An actual finite comparator, reached only after BLRAA has
 * authenticated this recipient's signed code pointer. Plain RET changes no LR. */
static void compare_rows(H*h){
 U*x=h->s.x;U pc=S(6d838);set(h,17,0xe4fe);
 U target=action(h,SPTM_QSORT_BLRAA,pc,UINT64_C(0xd73f0911),x[8],x[17]);set(h,30,S(6d83c));
 if(vm_sptm_qsort_comparator_state_at_reference(h->b,h->base,target,h->callback,&h->s,h->r)){
  if(h->r->status)longjmp(h->fault,1);
  dependency(h,pc,target,3);
 }
}

/* The authenticated finite comparator target executes against this same
 * recipient's Bus. No callee service or callback output installation. */
int vm_sptm_qsort_comparator_state_at_reference(const mapper_bus*b,U base,U target,const sptm_qsort_raw_comparator*callback,sptm_qsort_state*s,sptm_qsort_result*r){
 if(target!=base+0x88750&&target!=base+0x86660&&!vm_sptm_qsort_raw_comparator_matches(callback,target))return 4;
 H storage={.b=b,.r=r,.base=base};H*h=&storage;h->s=*s;
 if(!setjmp(h->fault)){
  U*x=h->s.x;h->r->comparisons++;
  if(target==base+0x86660){
   /* Actual86660: disjoint half-open ranges order by start; overlaps
    * compare equal. LDP has two ordered64-bit Bus reads at one PC. */
   loadpair(h,S(86664),x[1],8,10);set(h,9,get(h,S(86668),x[0],8));set(h,10,x[10]+x[8]);cmp(h,x[10],x[9],64);
   if(!carry(h)||(h->s.nzcv&4))set(h,0,1);
   else{set(h,10,get(h,S(86678),x[0]+8,8));set(h,9,x[10]+x[9]);cmp(h,x[9],x[8],64);set(h,0,(!carry(h)||(h->s.nzcv&4))?UINT32_MAX:0);}
  }else{
   unsigned offset=target==base+0x88750?16:0;set(h,8,get(h,target+4,x[1]+offset,4));set(h,9,get(h,target+8,x[0]+offset,4));cmp(h,x[9],x[8],32);set(h,10,!carry(h));cmp(h,x[8],x[9],32);set(h,0,carry(h)?(uint32_t)x[10]:UINT32_MAX);
  }
 }
 *s=h->s;return(int)r->status;
}

/* Checked pointer triples are {current,upper,lower}. Keep the real CCMP
 * sequence: its NZCV, rather than a host-only range predicate, guards BRK. */
static void bounds(H*h,U a,U upper,U lower,U b,U bupper,U blower,U fault){
 cmp(h,a,upper,64);ccmp(h,a,lower,0,!carry(h));ccmp(h,b,bupper,2,carry(h));ccmp(h,b,blower,0,!carry(h));if(!carry(h))trap(h,fault);
}
static void swap_rows(H*h){
 U*x=h->s.x;cmp(h,x[3],1,32);
 if((int32_t)x[3]<=1){
  set(h,8,x[2]>>3);loadpair(h,S(6db1c),x[0],9,10);set(h,11,get(h,S(6db20),x[0]+16,8));loadpair(h,S(6db24),x[1],12,13);set(h,14,get(h,S(6db28),x[1]+16,8));
  for(;;){bounds(h,x[9],x[10],x[11],x[12],x[13],x[14],S(6dbe8));set(h,15,get(h,S(6db40),x[9],8));set(h,16,get(h,S(6db44),x[12],8));put(h,S(6db48),x[9],8,x[16]);set(h,9,x[9]+8);put(h,S(6db4c),x[12],8,x[15]);set(h,12,x[12]+8);U old=x[8];set(h,8,old-1);cmp(h,old,1,64);if(!x[8])return;}
 }
 cmp(h,x[4],1,32);
 if((int32_t)x[4]<=1){
  set(h,8,x[2]>>2);loadpair(h,S(6db68),x[0],9,10);set(h,11,get(h,S(6db6c),x[0]+16,8));loadpair(h,S(6db70),x[1],12,13);set(h,14,get(h,S(6db74),x[1]+16,8));
  for(;;){bounds(h,x[9],x[10],x[11],x[12],x[13],x[14],S(6dbe8));set(h,15,get(h,S(6db8c),x[9],4));set(h,16,get(h,S(6db90),x[12],4));put(h,S(6db94),x[9],4,x[16]);set(h,9,x[9]+4);put(h,S(6db98),x[12],4,x[15]);set(h,12,x[12]+4);U old=x[8];set(h,8,old-1);cmp(h,old,1,64);if(!x[8])return;}
 }
 loadpair(h,S(6dba8),x[0],8,9);set(h,10,get(h,S(6dbac),x[0]+16,8));loadpair(h,S(6dbb0),x[1],11,12);set(h,13,get(h,S(6dbb4),x[1]+16,8));
 for(;;){bounds(h,x[8],x[9],x[10],x[11],x[12],x[13],S(6dbe8));set(h,14,get(h,S(6dbcc),x[8],1));set(h,15,get(h,S(6dbd0),x[11],1));put(h,S(6dbd4),x[8],1,x[15]);set(h,8,x[8]+1);put(h,S(6dbd8),x[11],1,x[14]);set(h,11,x[11]+1);U old=x[2];set(h,2,old-1);cmp(h,old,1,64);if(!x[2])return;}
}

static void insertion(H*h,U ret){
 U*x=h->s.x,caller_sp=h->s.sp;need(h,BIT(30),S(6d77c));set(h,30,action(h,17,S(6d77c),UINT64_C(0xd503237f),x[30],caller_sp));h->s.sp-=0xc0;U sp=h->s.sp;
 for(unsigned i=0;i<6;i++){unsigned first=i==5?29:28-i*2;pair(h,S(6d784)+i*4,sp+0x60+16*i,first,first==29?30:first-1);}set(h,29,sp+0xb0);
 need(h,UINT64_C(0x7f),S(6d7a0));put(h,S(6d7a0),sp+0x1c,4,x[6]);set(h,20,x[5]);set(h,21,x[4]);put(h,S(6d7ac),sp+0x20,8,x[3]);set(h,23,x[2]);set(h,24,x[0]);set(h,27,0);
 set(h,8,get(h,S(6d7c4),S(fb40),8));put(h,S(6d7c8),sp+0x58,8,x[8]);loadpair(h,S(6d7cc),x[0],8,28);set(h,19,get(h,S(6d7d0),x[0]+16,8));set(h,9,x[2]*x[1]);put(h,S(6d7d8),sp+8,8,x[9]);set(h,22,-x[2]);set(h,25,x[8]);
 int finished=0;
 for(;;){
  set(h,10,x[25]+x[23]);set(h,9,get(h,S(6d7e8),sp+8,8));set(h,9,x[8]+x[9]);put(h,S(6d7f0),sp+0x10,8,x[10]);put(h,S(6d7f4),sp,8,x[9]);cmp(h,x[10],x[9],64);if(x[10]>=x[9])break;
  for(;;){
   set(h,26,x[25]+x[23]);cmp(h,x[26],x[8],64);if(x[26]<=x[8])break;
   if(x[25]){cmp(h,x[25],x[28],64);ccmp(h,x[25],x[19],0,!carry(h));if(!carry(h))trap(h,S(6d92c));}
   cmp(h,x[26],x[28],64);ccmp(h,x[26],x[19],0,!carry(h));if(!carry(h))trap(h,S(6d92c));
   set(h,0,x[25]);set(h,1,x[26]);set(h,8,get(h,S(6d830),sp+0x20,8));compare_rows(h);cmp(h,x[0],0,32);
   if((int32_t)x[0]<=0){set(h,8,get(h,S(6d8d8),x[24],8));break;}
   if(x[20]){
    set(h,4,get(h,S(6d848),sp+0x1c,4));
    if(x[4]){
     pair(h,S(6d850),sp+0x40,26,28);put(h,S(6d854),sp+0x50,8,x[19]);pair(h,S(6d858),sp+0x28,25,28);put(h,S(6d85c),sp+0x38,8,x[19]);
     set(h,0,sp+0x40);set(h,1,sp+0x28);set(h,2,x[23]);set(h,3,x[20]);set(h,30,S(6d874));swap_rows(h);
    }else{
     cmp(h,x[25],x[28],64);ccmp(h,x[25],x[19],0,!carry(h));if(!carry(h))trap(h,S(6d92c));set(h,8,get(h,S(6d8ac),x[26],4));set(h,9,get(h,S(6d8b0),x[25],4));put(h,S(6d8b4),x[26],4,x[9]);put(h,S(6d8b8),x[25],4,x[8]);
    }
   }else{
    cmp(h,x[25],x[28],64);ccmp(h,x[25],x[19],0,!carry(h));if(!carry(h))trap(h,S(6d92c));set(h,8,get(h,S(6d888),x[26],8));set(h,9,get(h,S(6d88c),x[25],8));put(h,S(6d890),x[26],8,x[9]);put(h,S(6d894),x[25],8,x[8]);
   }
   h->r->swaps++;
   if(x[21]){set(h,27,x[27]+1);cmp(h,x[27],x[21],64);if(x[27]>x[21]){finished=1;break;}}
   set(h,8,get(h,S(6d8cc),x[24],8));set(h,25,x[25]+x[22]);
  }
  if(finished)break;
  set(h,25,get(h,S(6d8dc),sp+0x10,8));
 }
 set(h,8,get(h,S(6d8e4),sp+0x10,8));set(h,9,get(h,S(6d8e8),sp,8));cmp(h,x[8],x[9],64);set(h,0,carry(h));set(h,8,get(h,S(6d8f4),sp+0x58,8));set(h,9,get(h,S(6d900),S(fb40),8));cmp(h,x[9],x[8],64);
 if(x[9]!=x[8]){set(h,30,S(6d934));dependency(h,S(6d930),S(6dd18),0);}
 for(unsigned i=0;i<6;i++){unsigned first=i?18+i*2:29;loadpair(h,S(6d90c)+4*i,sp+0xb0-i*16,first,i?first-1:30);}h->s.sp=caller_sp;authenticate_return(h,S(6d928),ret);
}

static void main_sort(H*h,U ret){
 U*x=h->s.x,caller_sp=h->s.sp;h->r->sort_calls++;need(h,BIT(30),S(6d01c));set(h,30,action(h,17,S(6d01c),UINT64_C(0xd503237f),x[30],caller_sp));h->s.sp-=0x60;U saved=h->s.sp;
 for(unsigned i=0;i<6;i++){unsigned first=i==5?29:28-i*2;pair(h,S(6d020)+4*i,saved+16*i,first,first==29?30:first-1);}set(h,29,saved+0x50);h->s.sp-=0x2e0;U sp=h->s.sp;
 set(h,8,get(h,S(6d048),S(fb40),8));put(h,S(6d04c),x[29]-0x60,8,x[8]);need(h,BIT(2),S(6d050));
 if(x[2]){
  need(h,15,S(6d054));set(h,25,x[3]);set(h,20,x[2]);set(h,21,x[0]);set(h,8,-x[2]);pair(h,S(6d064),sp+0x30,8,0);set(h,28,x[2]*x[1]+x[0]);cmp(h,x[2],8,64);set(h,9,x[2]!=8);cmp(h,x[2],4,64);set(h,10,x[2]!=4);set(h,11,2);set(h,24,x[0]);pair(h,S(6d084),sp+0x60,3,28);put(h,S(6d088),sp+0xc,4,x[10]);put(h,S(6d088),sp+0x10,4,x[9]);
  set(h,8,x[24]|x[20]);logical(h,x[8]&7);if(x[8]&7)set(h,9,2);put(h,S(6d098),sp+0x58,4,x[9]);logical(h,x[8]&3);set(h,8,(x[8]&3)?2:x[10]);put(h,S(6d0a4),sp+0x44,4,x[8]);cmp(h,x[24],x[28],64);ccmp(h,x[24],x[21],0,!carry(h));set(h,9,carry(h));set(h,8,x[24]+x[20]);put(h,S(6d0b8),sp+0x18,8,x[8]);cmp(h,x[24],0,64);set(h,8,x[24]==0);put(h,S(6d0c4),sp+0x14,4,x[9]);set(h,8,(uint32_t)(x[8]|x[9]));put(h,S(6d0cc),sp+0x5c,4,x[8]);put(h,S(6d0d0),sp+0x70,8,x[24]);cmp(h,x[1],7,64);
  if(x[1]>7){
   set(h,8,x[1]>>1);set(h,19,x[8]*x[20]+x[24]);set(h,8,x[1]-1);set(h,22,x[8]*x[20]+x[24]);cmp(h,x[1],41,64);put(h,S(6d0f0),sp+0x28,8,x[1]);put(h,S(6d0f4),sp+0x50,8,x[22]);
   if(x[1]>=41)trap(h,S(6d0fc));
   set(h,8,x[21]);set(h,9,x[28]);set(h,10,x[22]);set(h,22,x[21]);set(h,26,x[28]);set(h,11,x[21]);set(h,23,x[28]);pair(h,S(6d210),x[29]-0x78,24,23);put(h,S(6d214),x[29]-0x68,8,x[11]);pair(h,S(6d218),sp+0x1b0,19,26);put(h,S(6d21c),sp+0x1c0,8,x[22]);pair(h,S(6d220),sp+0x198,10,9);put(h,S(6d224),sp+0x1a8,8,x[8]);set(h,8,sp+0x1c8);set(h,0,x[29]-0x78);set(h,1,sp+0x1b0);set(h,2,sp+0x198);set(h,3,x[25]);set(h,30,S(6d240));dependency(h,S(6d23c),S(6d934),15);
  }
  pair(h,S(6d718),x[29]-0x78,24,28);put(h,S(6d71c),x[29]-0x68,8,x[21]);set(h,0,x[29]-0x78);set(h,2,x[20]);set(h,3,x[25]);set(h,4,0);set(h,5,get(h,S(6d730),sp+0x58,4));set(h,6,get(h,S(6d734),sp+0x44,4));set(h,30,S(6d73c));insertion(h,S(6d73c));
 }
 set(h,8,get(h,S(6d73c),x[29]-0x60,8));set(h,9,get(h,S(6d748),S(fb40),8));cmp(h,x[9],x[8],64);if(x[9]!=x[8]){set(h,30,S(6d77c));dependency(h,S(6d778),S(6dd18),0);}
 h->s.sp=sp+0x2e0;for(unsigned i=0;i<6;i++){unsigned first=i?18+i*2:29;loadpair(h,S(6d758)+4*i,h->s.sp+0x50-i*16,first,i?first-1:30);}h->s.sp=caller_sp;authenticate_return(h,S(6d770),ret);h->r->value=x[0];h->r->returned=1;h->r->stop=ret;
}

int vm_sptm_qsort_with_comparator_state_at_reference(const mapper_bus*b,U base,U entry,const sptm_qsort_state*input,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,const sptm_qsort_raw_comparator*callback,sptm_qsort_result*r,sptm_qsort_state*out){
 (void)invoke;(void)opaque;if(!r)return 4;memset(r,0,sizeof(*r));H storage={.b=b,.r=r,.base=base,.profile=profile,.callback=callback};H*h=&storage;if(input)h->s=*input;
 if(!setjmp(h->fault)){
  if(profile!=8)stop(h,3,entry,UINT64_C(0xd503237f),0);
  if(!input||!input->sp_known)stop(h,4,entry,entry,0);
  if(entry==S(6d014)||entry==S(6d01c))main_sort(h,ret);
  else if(entry==S(6d77c)){insertion(h,ret);h->r->value=h->s.x[0];h->r->returned=1;h->r->stop=ret;}
  else stop(h,4,entry,entry,0);
 }
 if(out)*out=h->s;
 return(int)r->status;
}

int vm_sptm_qsort_state_at_reference(const mapper_bus*b,U base,U entry,const sptm_qsort_state*input,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_qsort_result*r,sptm_qsort_state*out){
 return vm_sptm_qsort_with_comparator_state_at_reference(b,base,entry,input,ret,profile,invoke,opaque,NULL,r,out);
}

int vm_sptm_qsort_swap_state_at_reference(const mapper_bus*b,U base,U entry,const sptm_qsort_state*input,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_qsort_result*r,sptm_qsort_state*out){
 (void)invoke;(void)opaque;if(!r)return 4;memset(r,0,sizeof(*r));H storage={.b=b,.r=r,.base=base,.profile=profile};H*h=&storage;if(input)h->s=*input;
 if(!setjmp(h->fault)){
  if(profile!=8||entry!=S(6db0c)||!input||!input->sp_known)stop(h,4,entry,entry,0);
  need(h,UINT64_C(0x4000001f),entry);swap_rows(h);h->r->swaps++;
  if(h->s.x[30]!=ret)stop(h,4,h->s.x[30],h->s.x[30],0);
  h->r->value=h->s.x[0];h->r->returned=1;h->r->stop=ret;
 }
 if(out)*out=h->s;
 return(int)r->status;
}
