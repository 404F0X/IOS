/* Structured continuation of the actual88F14 mapping producer. */
#include "sptm_boot_layout_reserve.h"
#include "sptm_boot_tables.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
typedef struct {const mapper_bus*b;sptm_boot_layout_reserve_result*r;
 service_table_invoke_fn invoke;void*opaque;U base,x[31],sp,nzcv,known;
 unsigned profile,nzcv_known;jmp_buf fault;} H;
#define S(x) (h->base+UINT64_C(0x##x))
static void halt(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static U get(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n==8?v:v&((UINT64_C(1)<<(n*8))-1);}
static void cmp(H*h,U a,U b){U r=a-b;h->nzcv=((r>>63)<<3)|((r==0)<<2)|((a>=b)<<1)|((((a^b)&(a^r))>>63)&1);h->nzcv_known=1;}
static void reserve(H*h,U pool,U protected_table,U ret){
 U*x=h->x;x[1]=pool;x[2]=0;x[3]=9;x[4]=3;x[5]=protected_table;x[30]=ret;
 h->known|=UINT64_C(0x4000003f);h->r->reserve_calls++;
 sptm_boot_tables_result r;sptm_boot_tables_state s;
 vm_sptm_boot_tables_state_at_reference(h->b,h->base,S(87de4),x,h->sp,ret,h->profile,h->invoke,h->opaque,&r,&s);
 h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
 memcpy(x,s.x,sizeof(h->x));h->known=s.known_mask;h->sp=s.sp;h->nzcv=s.nzcv;h->nzcv_known=s.nzcv_known;
 if(r.status||!r.returned){h->r->pending=r.pending;halt(h,r.status?r.status:4,r.stop,r.missing,r.width);}
 if(r.stop!=ret||!s.sp_known)halt(h,4,r.stop,r.stop,0);
}
static void run(H*h){
 U*x=h->x;x[8]=get(h,S(88f18),S(a5410),4);h->known|=UINT64_C(0x100);
 if(x[8]){
  x[23]=0;x[25]=40;x[28]=1;h->known|=UINT64_C(0x12800000);
  for(;;){
   x[20]=x[26]+x[23]*x[25]+32;x[8]=get(h,S(88f48),x[20],4);h->known|=UINT64_C(0x100000);
   if(x[8]){
    x[24]=0;x[27]=0;x[8]=x[26]+x[23]*x[25];x[19]=x[8]+24;x[21]=x[8]+36;h->known|=UINT64_C(0x9380000);
    do{
     x[8]=get(h,S(88f64),x[19],8);x[0]=x[24]+x[8];x[8]=get(h,S(88f6c),x[21],1);
     x[9]=1+((x[8]&0x40)?0:1);U pool=(x[8]&0x20)?0:x[9];
     reserve(h,pool,0,S(88f94));h->r->descriptor_pages++;
     x[27]++;x[8]=get(h,S(88f98),x[20],4);x[24]+=0x4000;cmp(h,x[27],x[8]);h->known|=UINT64_C(0x100);
    }while(x[27]<x[8]);
    x[27]=S(a5000);
    if(x[8]){
     x[21]=0;x[24]=0;
     do{
      x[8]=get(h,S(88fb8),x[19],8);x[0]=x[21]+x[8];reserve(h,2,0,S(88fd8));h->r->descriptor_pages++;
      x[24]++;x[8]=get(h,S(88fdc),x[20],4);x[21]+=0x4000;cmp(h,x[24],x[8]);h->known|=UINT64_C(0x100);
     }while(x[24]<x[8]);
    }
   }
   x[23]++;x[8]=get(h,S(88f38),S(a5410),4);cmp(h,x[23],x[8]);h->known|=UINT64_C(0x100);
   if(x[23]>=x[8])break;
  }
 }
 x[19]=0;x[20]=0x800;h->known|=UINT64_C(0x180000);
 do{
  x[8]=get(h,S(88ff8),x[27]+0xe20,8);x[0]=x[19]+x[8];reserve(h,2,1,S(89018));h->r->protected_pages++;
  x[19]+=0x4000;U old=x[20];x[20]--;cmp(h,old,1);
 }while(x[20]);
 h->r->value=x[0];h->r->stop=S(89028);
}
int vm_sptm_boot_layout_reserve_state_at_reference(const mapper_bus*b,U base,U entry,const sptm_boot_allocate_state*input,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_layout_reserve_result*r,sptm_boot_allocate_state*out){
 if(!r)return 4;
 memset(r,0,sizeof(*r));if(out)memset(out,0,sizeof(*out));
 H storage={.b=b,.r=r,.invoke=invoke,.opaque=opaque,.base=base,.profile=profile};H*h=&storage;
 if(input){memcpy(h->x,input->x,sizeof(h->x));h->known=input->known_mask;h->sp=input->sp;h->nzcv=input->nzcv;h->nzcv_known=input->nzcv_known;}
 if(!setjmp(h->fault)){
  if(profile!=7&&profile!=8)halt(h,3,entry,profile,0);
  U required=UINT64_C(0x3ff80000);
  if(entry!=S(88f14)||!input||!input->sp_known||(h->known&required)!=required)halt(h,4,entry,entry,0);
  run(h);
 }
 if(out){memcpy(out->x,h->x,sizeof(h->x));out->known_mask=h->known;out->sp=h->sp;out->sp_known=1;out->nzcv=h->nzcv;out->nzcv_known=h->nzcv_known;}
 return(int)r->status;
}
