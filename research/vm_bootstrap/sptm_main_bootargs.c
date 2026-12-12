/* Structured real phase publication and the actual forward memmove path. */
#include "sptm_main_bootargs.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
typedef struct {const mapper_bus*b;sptm_main_bootargs_result*r;U base,ret;
 service_table_invoke_fn invoke;void*opaque;jmp_buf fault;} H;
#define S(x) (h->base+UINT64_C(0x##x))
static void halt(H*h,unsigned status,U pc,U a,U n){h->r->status=status;h->r->pc=h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static U get_n(H*h,U pc,U a,unsigned n){U value=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&value))halt(h,1,pc,a,n);h->r->reads++;return n==8?value:value&((UINT64_C(1)<<(n*8))-1);}
static U get(H*h,U pc,U a){return get_n(h,pc,a,8);}
static void put_n(H*h,U pc,U a,unsigned n,U value){if(n<8)value&=(UINT64_C(1)<<(n*8))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,value))halt(h,2,pc,a,n);h->r->writes++;}
static void put(H*h,U pc,U a,U value){put_n(h,pc,a,8,value);}
static U sub(H*h,U a,U b){U value=a-b;h->r->nzcv=((value>>63)<<3)|((value==0)<<2)|((a>=b)<<1)|((((a^b)&(a^value))>>63)&1);return value;}
static U add(H*h,U a,U b){U value=a+b;h->r->nzcv=((value>>63)<<3)|((value==0)<<2)|((value<a)<<1)|(((~(a^b)&(a^value))>>63)&1);return value;}
static U pac(H*h,unsigned kind,U pc,U word,U operand,U modifier){
 U value=modifier;h->r->actions++;
 if(!h->b||!h->b->action||!h->b->action(h->b->opaque,kind,pc,operand,&value))halt(h,3,pc,word,0);
 return value;
}
static void pending(H*h,U pc,U target,unsigned mask){
 sptm_main_bootargs_result*r=h->r;r->x[30]=pc+4;
 r->pending=(service_table_call){.pc=pc,.target=target,.defined_argument_mask=mask,.return_pc=pc+4};
 for(unsigned i=0;i<8;i++)r->pending.arguments[i]=r->x[i];
 service_table_callee_result child={.status=4,.stop=target,.missing=target};if(h->invoke)h->invoke(h->opaque,&r->pending,&child);
 halt(h,child.status?child.status:4,child.stop?child.stop:target,child.missing?child.missing:target,child.width);
}
static void load_pair(H*h,U pc,U address,unsigned first){
 U value[4];for(unsigned j=0;j<4;j++)value[j]=get(h,pc,address+j*8);
 /* A faulted pair has no retired architectural SIMD result. */
 for(unsigned j=0;j<4;j++)h->r->q[first*2+j]=value[j];
}
static void store_pair(H*h,U pc,U address,unsigned first){
 for(unsigned j=0;j<4;j++){put(h,pc,address+j*8,h->r->q[first*2+j]);h->r->store_bytes+=8;}
}
static void return_move(H*h,U pc){
 sptm_main_bootargs_result*r=h->r;U next=pac(h,19,pc,UINT64_C(0xd65f0fff),r->x[30],r->sp);
 if(next!=h->ret)halt(h,4,next,next,0);
}
static void move_small(H*h){
 sptm_main_bootargs_result*r=h->r;U*x=r->x,old;
 for(;;){old=x[2];x[2]=sub(h,x[2],8);if(old<8)break;
  x[6]=get(h,S(6bcd8),x[1]);x[1]+=8;put(h,S(6bcdc),x[3],x[6]);r->store_bytes+=8;x[3]+=8;
 }
 x[2]=add(h,x[2],8);
 while(x[2]){x[6]=get_n(h,S(6bcf0),x[1],1);x[1]++;put_n(h,S(6bcf4),x[3],1,x[6]);r->store_bytes++;x[3]++;x[2]=sub(h,x[2],1);}
 return_move(h,S(6bd00));
}
static void move_forward(H*h){
 sptm_main_bootargs_result*r=h->r;U*x=r->x;
 x[30]=pac(h,17,S(6bb30),UINT64_C(0xd503237f),x[30],r->sp);
 x[3]=x[0]-x[1];(void)sub(h,x[3],x[2]);if(x[3]<x[2])halt(h,4,S(6bd04),S(6bd04),0);
 x[3]=x[0];(void)sub(h,x[2],64);if(x[2]<64){move_small(h);return;}
 x[4]=x[1]-x[0];(void)sub(h,x[4],x[2]);if(x[4]<x[2])halt(h,4,S(6bc18),S(6bc18),0);
 (void)sub(h,x[2],4096);if(x[2]>=4096)halt(h,4,S(6bb60),S(6bb60),0);
 x[3]=(x[3]+32)&~UINT64_C(31);load_pair(h,S(6bbc4),x[1],2);
 x[5]=x[3]-x[0];x[1]+=x[5];load_pair(h,S(6bbd0),x[1],0);
 x[1]+=32;x[2]-=x[5];store_pair(h,S(6bbdc),x[0],2);
 U old=x[2];x[2]=sub(h,x[2],64);
 if(old>64)for(;;){
  store_pair(h,S(6bbe8),x[3],0);x[3]+=32;load_pair(h,S(6bbf0),x[1],0);x[1]+=32;
  old=x[2];x[2]=sub(h,x[2],32);if(old<=32)break;
 }
 x[1]+=x[2];load_pair(h,S(6bc04),x[1],2);store_pair(h,S(6bc08),x[3],0);
 x[3]+=x[2];store_pair(h,S(6bc10),x[3]+32,2);
 return_move(h,S(6bc14));
}
int vm_sptm_main_bootargs_reference(const mapper_bus*b,U entry,const U input[31],const U q[64],U sp,U nzcv,
 unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_main_bootargs_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));if(input)memcpy(r->x,input,sizeof(r->x));if(q)memcpy(r->q,q,sizeof(r->q));r->sp=sp;r->nzcv=nzcv&15;
 H state={.b=b,.r=r,.base=entry-0x73670,.ret=entry+0x24,.invoke=invoke,.opaque=opaque};H*h=&state;
 if(!setjmp(h->fault)){
  if(profile!=8)halt(h,3,entry,profile,0);
  r->x[28]=S(a53f8);r->x[8]=1;U old=get(h,S(7367c),r->x[28]);put(h,S(7367c),r->x[28],old|1);
  r->x[8]=old;r->phase_before=old;
  if(old&1)halt(h,4,S(74afc),S(74afc),0);
  r->x[0]=S(58258);r->x[2]=0x488;r->x[30]=S(73694);
  r->source=r->x[1];r->destination=r->x[0];r->copy_size=r->x[2];
  move_forward(h);pending(h,S(73694),S(72924),1);
 }
 r->value=r->x[0];return(int)r->status;
}
int vm_sptm_memmove_at_reference(const mapper_bus*b,U base,U entry,const U input[31],const U q[64],U sp,U nzcv,U ret,
 unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_main_bootargs_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));if(input)memcpy(r->x,input,sizeof(r->x));if(q)memcpy(r->q,q,sizeof(r->q));r->sp=sp;r->nzcv=nzcv&15;
 H state={.b=b,.r=r,.base=base,.ret=ret,.invoke=invoke,.opaque=opaque};H*h=&state;
 if(!setjmp(h->fault)){
  if(profile!=8)halt(h,3,entry,profile,0);
  if(entry!=S(6bb30)&&entry!=S(6dc28)&&entry!=S(6dc30))halt(h,4,entry,entry,0);
  if(entry==S(6dc30)){
   (void)sub(h,r->x[2],r->x[3]);if(r->x[2]>r->x[3])halt(h,4,S(6dc4c),S(6dc4c),0);
   r->x[16]=r->x[30]^(r->x[30]<<1);if(r->x[16]&(UINT64_C(1)<<62))halt(h,3,S(6dc44),UINT64_C(0xd4388e20),0);
  }
  r->source=r->x[1];r->destination=r->x[0];r->copy_size=r->x[2];move_forward(h);
  r->pc=r->stop=ret;r->returned=1;
 }
 r->value=r->x[0];return(int)r->status;
}
