/* Resume only the live 86EE0 dispatcher/writer/allocator suffix. */
#include "sptm_boot_allocate.h"
#include "sptm_tlb_dispatch.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
typedef struct { U stop,missing,width,reads,writes,actions,stage,returned; unsigned status; } Result;
typedef struct {const mapper_bus *b; U base; sptm_boot_allocate_state *s; Result *r; jmp_buf fault;} H;
#define P(x) (h->base+UINT64_C(0x##x))
static void stop(H*h,unsigned status,U pc,U a,U n){h->r->status=status;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static U get(H*h,U pc,unsigned n){if(n==31){if(!h->s->sp_known)stop(h,5,pc,n,0);return h->s->sp;}if(!(h->s->known_mask&(UINT64_C(1)<<n)))stop(h,5,pc,n,0);return h->s->x[n];}
static void set(H*h,unsigned n,U v){h->s->x[n]=v;h->s->known_mask|=UINT64_C(1)<<n;}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);h->r->reads++;return v;}
static U act(H*h,unsigned kind,U pc,U word,U operand,U modifier){U v=modifier;h->r->actions++;if(!h->b->action(h->b->opaque,kind,pc,operand,&v))stop(h,3,pc,word,0);return v;}
static void lp(H*h,U pc,U off,unsigned a,unsigned b){U local=get(h,pc,31),v=rd(h,pc,local+off,8),w=rd(h,pc,local+off+8,8);set(h,a,v);set(h,b,w);}
static void ret(H*h,U pc,U expected){U next=act(h,18,pc,UINT64_C(0xd65f0fff),get(h,pc,30),get(h,pc,31));if(next!=expected)stop(h,4,next,next,0);}
static void post_writer(H*h,U expected){
 (void)act(h,11,P(87840),UINT64_C(0xd5033b9f),UINT64_C(0xd5033b9f),0);
 (void)act(h,11,P(87844),UINT64_C(0xd5033fdf),UINT64_C(0xd5033fdf),0);
 lp(h,P(87848),0x20,29,30);lp(h,P(8784c),0x10,20,19);h->s->sp+=0x30;ret(h,P(87854),expected);
 h->r->stop=expected;h->r->returned=1;
}
static void writer(H*h){
 (void)act(h,20,P(86ee0),UINT64_C(0xd50883e9),get(h,P(86ee0),9),0);
 lp(h,P(86ee4),0x40,29,30);lp(h,P(86ee8),0x30,20,19);lp(h,P(86eec),0x20,22,21);h->s->sp+=0x50;ret(h,P(86ef4),P(87840));
 (void)act(h,11,P(87840),UINT64_C(0xd5033b9f),UINT64_C(0xd5033b9f),0);
 (void)act(h,11,P(87844),UINT64_C(0xd5033fdf),UINT64_C(0xd5033fdf),0);
 lp(h,P(87848),0x20,29,30);lp(h,P(8784c),0x10,20,19);h->s->sp+=0x30;ret(h,P(87854),P(8767c));
 h->r->stage=1;h->r->stop=P(8767c);h->r->returned=1;
}
static void retype_writer(H*h,U expected){
 (void)act(h,11,P(87824),UINT64_C(0xd5033a9f),UINT64_C(0xd5033a9f),0);
 set(h,0,rd(h,P(8782c),P(5bb30),8));set(h,1,get(h,P(87830),19));set(h,2,1);set(h,3,1);set(h,30,P(87840));
 sptm_tlb_dispatch_result r;sptm_tlb_dispatch_state in,end;memcpy(&in,h->s,sizeof(in));
 vm_sptm_tlb_dispatch_state_at_reference(h->b,h->base,P(86c4c),&in,P(87840),8,0,0,&r,&end);memcpy(h->s,&end,sizeof(end));
 h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
 if(r.status||!r.returned)stop(h,r.status?r.status:4,r.stop,r.missing,r.width);
 post_writer(h,expected);h->r->stage=4;
}
static void retype_tail(H*h,U expected){
 set(h,26,get(h,P(87c34),26)+1);U a=get(h,P(87c38),26),b=get(h,P(87c38),24),v=a-b;
 h->s->nzcv=(v>>63?8:0)|(!v?4:0)|(a>=b?2:0)|(((a^b)&(a^v))>>63);h->s->nzcv_known=1;
 if(a!=b)stop(h,4,P(87c40),P(87c40),0);
 for(unsigned i=0;i<6;i++){unsigned r=i?18+2*i:29;lp(h,P(87d58)+4*i,0x70-16*i,r,i?r-1:30);}
 h->s->sp+=0x80;ret(h,P(87d74),expected);h->r->stage=5;h->r->returned=1;h->r->stop=expected;
}
static void allocator(H*h){
 /* The BL87678 return branches to the actual allocation-loop tail. */
 set(h,21,get(h,P(87530),21)+1);
 U a=(uint32_t)get(h,P(87534),21),b=(uint32_t)get(h,P(87534),23),v=(uint32_t)(a-b);
 h->s->nzcv=(v>>31?8:0)|(!v?4:0)|(a>=b?2:0)|((((a^b)&(a^v))>>31)&1);h->s->nzcv_known=1;
 if(a<b)stop(h,4,P(87538),P(87538),0);
 set(h,9,rd(h,P(876dc),get(h,P(876dc),31)+0x18,8));
 set(h,8,rd(h,P(876e4),P(5bb40),8));set(h,0,get(h,P(876e8),8)+(get(h,P(876e8),9)<<14));
 for(unsigned i=0;i<6;i++){unsigned a_reg=i?18+2*i:29;lp(h,P(876ec)+4*i,0x70-16*i,a_reg,i?a_reg-1:30);}
 h->s->sp+=0x80;ret(h,P(87708),P(87f34));h->r->stage=2;h->r->stop=P(87f34);
}
extern int vm_sptm_entry_slot_cpu_mapping_resume(const mapper_bus*,U,U,const sptm_boot_allocate_state*,Result*,sptm_boot_allocate_state*);
extern int vm_sptm_entry_slot_cpu_reserve_finish(const mapper_bus*,U,const sptm_boot_allocate_state*,Result*,sptm_boot_allocate_state*);
extern int vm_sptm_entry_slot_cpu_reserve_tail(const mapper_bus*,U,const sptm_boot_allocate_state*,Result*,sptm_boot_allocate_state*);
static void execute_serial(H*h,U entry,U end){
 if(setjmp(h->fault))return;
  if(entry==P(87d24)){retype_tail(h,end);return;}
  if(entry==P(87824)){retype_writer(h,end);return;}
  if(entry==P(86ee0)){writer(h);if(end==h->r->stop)return;}
  if(entry==P(8767c)||h->r->stop==P(8767c)){allocator(h);if(end==h->r->stop)return;}
  stop(h,4,entry,entry,0);
}
int vm_sptm_entry_slot_cpu_permissions_serial_reference(const mapper_bus*b,U base,U entry,const sptm_boot_allocate_state*input,U end,Result*r,sptm_boot_allocate_state*out){
 if(!r||!input||!out||!b)return 4;
 if(entry==base+0x8832c||entry==base+0x730a8)return vm_sptm_entry_slot_cpu_mapping_resume(b,base,entry,input,r,out);
 if(entry==base+0x87fe4)return vm_sptm_entry_slot_cpu_reserve_finish(b,base,input,r,out);
 if(entry==base+0x87f34)return vm_sptm_entry_slot_cpu_reserve_tail(b,base,input,r,out);
 memset(r,0,sizeof(*r));*out=*input;H storage={.b=b,.base=base,.s=out,.r=r};H*h=&storage;
 execute_serial(h,entry,end);
 return (int)r->status;
}
