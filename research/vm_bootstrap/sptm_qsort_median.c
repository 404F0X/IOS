/* Actual6D934 median-of-three over checked pointer/range records. */
#include "sptm_qsort_median.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
typedef struct {const mapper_bus*b;sptm_qsort_result*r;sptm_qsort_state s;
 U base;const sptm_qsort_raw_comparator*callback;jmp_buf fault;} H;
#define S(x) (h->base+UINT64_C(0x##x))
#define BIT(n) (UINT64_C(1)<<(n))
static void stop(H*h,unsigned status,U pc,U a,U n){h->r->status=status;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static void need(H*h,U mask,U pc){if((h->s.known_mask&mask)!=mask)stop(h,4,pc,pc,0);}
static void set(H*h,unsigned n,U v){h->s.x[n]=v;h->s.known_mask|=BIT(n);}
static U get(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);h->r->reads++;return n==8?v:v&((BIT(n*8))-1);}
static void put(H*h,U pc,U a,U v){if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,8,v))stop(h,2,pc,a,8);h->r->writes++;}
static void pair(H*h,U pc,U a,unsigned first,unsigned second){need(h,BIT(first)|BIT(second),pc);put(h,pc,a,h->s.x[first]);put(h,pc,a+8,h->s.x[second]);}
static void loadpair(H*h,U pc,U a,unsigned first,unsigned second){set(h,first,get(h,pc,a,8));set(h,second,get(h,pc,a+8,8));}
static void cmp(H*h,U a,U b,unsigned width){U mask=width==32?UINT64_C(0xffffffff):UINT64_MAX;a&=mask;b&=mask;U v=(a-b)&mask;unsigned sign=width-1;h->s.nzcv=((v>>sign)<<3)|((v==0)<<2)|((a>=b)<<1)|((((a^b)&(a^v))>>sign)&1);h->s.nzcv_known=1;}
static unsigned carry(H*h){return(unsigned)(h->s.nzcv>>1)&1;}
static void ccmp(H*h,U a,U b){if(!carry(h))cmp(h,a,b,64);else{h->s.nzcv=0;h->s.nzcv_known=1;}if(!carry(h))stop(h,4,S(6db08),S(6db08),0);}
static U action(H*h,unsigned kind,U pc,U word,U operand,U modifier){U out=modifier;h->r->actions++;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,kind,pc,operand,&out))stop(h,3,pc,word,0);return out;}
static void dependency(H*h,U pc,U target){h->r->pending=(service_table_call){.pc=pc,.target=target,.return_pc=h->s.x[30],.defined_argument_mask=3};for(unsigned i=0;i<8;i++)h->r->pending.arguments[i]=h->s.x[i];stop(h,4,target,target,0);}

static void compare_rows(H*h,U pc){
 U*x=h->s.x;set(h,17,0xe4fe);U target=action(h,SPTM_QSORT_BLRAA,pc,UINT64_C(0xd73f0ad1),x[22],x[17]);set(h,30,pc+4);
 if(target!=S(88750)&&target!=S(86660)&&!vm_sptm_qsort_raw_comparator_matches(h->callback,target))dependency(h,pc,target);
 h->r->comparisons++;
 if(target==S(86660)){
  /* Keep this leaf local so the existing standalone median library has
   * no new link dependency. Same ordered loads/flags as actual86660. */
  loadpair(h,S(86664),x[1],8,10);set(h,9,get(h,S(86668),x[0],8));set(h,10,x[10]+x[8]);cmp(h,x[10],x[9],64);
  if(!carry(h)||(h->s.nzcv&4))set(h,0,1);
  else{set(h,10,get(h,S(86678),x[0]+8,8));set(h,9,x[10]+x[9]);cmp(h,x[9],x[8],64);set(h,0,(!carry(h)||(h->s.nzcv&4))?UINT32_MAX:0);}
 }else{
  unsigned offset=target==S(88750)?16:0;set(h,8,get(h,target+4,x[1]+offset,4));set(h,9,get(h,target+8,x[0]+offset,4));cmp(h,x[9],x[8],32);set(h,10,!carry(h));cmp(h,x[8],x[9],32);set(h,0,carry(h)?(uint32_t)x[10]:UINT32_MAX);
 }
}
/* Real leaf6DBFC reads A's lower/upper fields through the caller's saved
 * pointer, then returns its CMP flags for the caller's CCMP. */
static void a_check(H*h,U ret){
 U*x=h->s.x;set(h,30,ret);set(h,8,get(h,S(6dbfc),x[24],8));set(h,9,get(h,S(6dc00),h->s.sp+8,8));set(h,9,get(h,S(6dc04),x[9],8));cmp(h,x[0],x[9],64);ccmp(h,x[0],x[8]);
}
/* Real6DBEC is the corresponding C-record leaf. */
static void c_check(H*h,U ret){
 U*x=h->s.x;set(h,30,ret);set(h,8,get(h,S(6dbec),x[28],8));set(h,9,get(h,S(6dbf0),x[25],8));cmp(h,x[1],x[9],64);ccmp(h,x[1],x[8]);
}
static void b_check(H*h,U lower_pc,U upper_pc){
 U*x=h->s.x;set(h,8,get(h,lower_pc,x[27],8));set(h,9,get(h,upper_pc,x[26],8));cmp(h,x[0],x[9],64);ccmp(h,x[0],x[8]);
}
static void setup_c(H*h,U load_pc){
 U*x=h->s.x;set(h,28,x[20]);set(h,1,get(h,load_pc,x[28],8));set(h,28,x[28]+16);set(h,25,x[20]+8);
}
static void run(H*h,U ret){
 U*x=h->s.x,caller_sp=h->s.sp;need(h,BIT(30),S(6d934));set(h,30,action(h,17,S(6d934),UINT64_C(0xd503237f),x[30],caller_sp));h->s.sp-=0x70;U sp=h->s.sp;
 for(unsigned i=0;i<6;i++){unsigned first=i==5?29:28-i*2;pair(h,S(6d93c)+4*i,sp+0x10+16*i,first,first==29?30:first-1);}set(h,29,sp+0x60);
 need(h,UINT64_C(0x10f),S(6d958));set(h,22,x[3]);set(h,20,x[2]);set(h,23,x[1]);set(h,21,x[0]);set(h,19,x[8]);set(h,24,x[0]);set(h,0,get(h,S(6d970),x[24],8));set(h,24,x[24]+16);set(h,8,x[21]+8);put(h,S(6d978),sp+8,x[8]);
 if(x[0])a_check(h,S(6d984));
 set(h,27,x[23]);set(h,1,get(h,S(6d990),x[27],8));set(h,27,x[27]+16);set(h,26,x[23]+8);
 if(x[1]){set(h,8,get(h,S(6d99c),x[27],8));set(h,9,get(h,S(6d9a0),x[26],8));cmp(h,x[1],x[9],64);ccmp(h,x[1],x[8]);}
 compare_rows(h,S(6d9b4));set(h,8,x[0]);set(h,0,get(h,S(6d9bc),x[23],8));
 if(!((uint32_t)x[8]>>31)){
  if(x[0])b_check(h,S(6d9c8),S(6d9cc));
  setup_c(h,S(6d9e0));if(x[1])c_check(h,S(6d9f0));compare_rows(h,S(6d9fc));cmp(h,x[0],0,32);
  if((int32_t)x[0]<=0){
   set(h,0,get(h,S(6da08),x[21],8));if(x[0])a_check(h,S(6da14));set(h,1,get(h,S(6da1c),x[20],8));if(x[1])c_check(h,S(6da28));compare_rows(h,S(6da34));cmp(h,x[0],0,32);int less=(int32_t)x[0]<0;
   set(h,23,less?x[21]:x[20]);set(h,8,get(h,S(6da40),sp+8,8));set(h,26,less?x[8]:x[25]);set(h,27,less?x[24]:x[28]);
  }
 }else{
  if(x[0])b_check(h,S(6da54),S(6da58));
  setup_c(h,S(6da6c));if(x[1])c_check(h,S(6da7c));compare_rows(h,S(6da88));
  if(!((uint32_t)x[0]>>31)){
   set(h,0,get(h,S(6da90),x[21],8));if(x[0])a_check(h,S(6da9c));set(h,1,get(h,S(6daa4),x[20],8));if(x[1])c_check(h,S(6dab0));compare_rows(h,S(6dabc));cmp(h,x[0],0,32);int less=(int32_t)x[0]<0;
   set(h,23,less?x[20]:x[21]);set(h,8,get(h,S(6dac8),sp+8,8));set(h,26,less?x[25]:x[8]);set(h,27,less?x[28]:x[24]);
  }
 }
 set(h,8,get(h,S(6dad4),x[27],8));set(h,9,get(h,S(6dad8),x[26],8));set(h,10,get(h,S(6dadc),x[23],8));pair(h,S(6dae0),x[19],10,9);put(h,S(6dae4),x[19]+16,x[8]);
 for(unsigned i=0;i<6;i++){unsigned first=i?18+i*2:29;loadpair(h,S(6dae8)+4*i,sp+0x60-i*16,first,i?first-1:30);}h->s.sp=caller_sp;
 U next=action(h,18,S(6db04),UINT64_C(0xd65f0fff),x[30],caller_sp);if(next!=ret)stop(h,4,next,next,0);h->r->value=x[0];h->r->stop=ret;h->r->returned=1;
}
int vm_sptm_qsort_median_with_comparator_state_at_reference(const mapper_bus*b,U base,U entry,const sptm_qsort_state*input,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,const sptm_qsort_raw_comparator*callback,sptm_qsort_result*r,sptm_qsort_state*out){
 (void)invoke;(void)opaque;if(!r)return 4;memset(r,0,sizeof(*r));H storage={.b=b,.r=r,.base=base,.callback=callback};H*h=&storage;if(input)h->s=*input;
 if(!setjmp(h->fault)){
  if(profile!=8)stop(h,3,entry,UINT64_C(0xd503237f),0);
  if(entry!=S(6d934)||!input||!input->sp_known)stop(h,4,entry,entry,0);
  run(h,ret);
 }
 if(out)*out=h->s;
 return(int)r->status;
}
int vm_sptm_qsort_median_state_at_reference(const mapper_bus*b,U base,U entry,const sptm_qsort_state*input,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_qsort_result*r,sptm_qsort_state*out){
 return vm_sptm_qsort_median_with_comparator_state_at_reference(b,base,entry,input,ret,profile,invoke,opaque,NULL,r,out);
}
