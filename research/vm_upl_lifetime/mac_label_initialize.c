/* XNU10063.141.1 security/mac_label.c:73..94; actual21G93 PCs and layout. */
#include "mac_label_initialize.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;vfs_mac_label_initialize_result*r;jmp_buf j;
 unsigned profile;service_table_invoke_fn invoke;void*opaque;U sp,ret;} H;
static void halt(H*h,unsigned status,U pc,U a,U n){h->r->status=status;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->j,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;}
static void wr(H*h,U pc,U a,unsigned n,U v){if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);h->r->writes++;}
static U call(H*h,U pc,U target,const U a[8],unsigned mask){
 service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,.defined_argument_mask=mask};memcpy(c->arguments,a,8*sizeof(U));h->r->calls++;
 service_table_callee_result v={.status=4,.stop=target,.missing=target};int ok=h->invoke?h->invoke(h->opaque,c,&v):0;
 if(!ok||v.status||!v.returned)halt(h,v.status?v.status:4,v.stop?v.stop:target,v.missing,v.width);
 memset(c,0,sizeof(*c));return v.value;
}
static void done(H*h,U value){h->r->value=value;h->r->stop=h->ret;h->r->returned=1;}
static void ro_allocate(H*h,const U x[31]){
 U id=(uint32_t)x[0],zone=K(ab60f40)+id*0xc0;h->r->zone=zone;h->r->flags=(uint32_t)x[1];
 U stats=rd(h,K(808de84),zone+8,8);h->r->stats=stats;
 U a[8]={zone,stats,(uint32_t)x[1]};U p=call(h,K(808de88),K(8088eb0),a,7);h->r->label=p;
 if(p){
  U lo=rd(h,K(808dea0),K(79d3ac0),8),hi=rd(h,K(808dea0),K(79d3ac8),8);
  if(p<lo||p>=hi)goto invalid;
  U reciprocal=rd(h,K(808dec0),K(79d8838)+id*8,4);
  if((uint32_t)((0x4000-(p&0x3fff))*reciprocal)>=reciprocal)goto invalid;
  U table=rd(h,K(808dee4),K(79d3b18),8),index=(p>>14)&UINT64_C(0xffffffff);
  if((rd(h,K(808deec),table+index*16,2)&0x3ff)!=id)goto invalid;
 }
 done(h,p);return;
invalid:{U args[8]={id,p};(void)call(h,K(808df10),K(8733088),args,3);halt(h,4,K(808df14),K(808df14),0);}
}
static void update_owned(H*h,U label){
 /* The real808DF94 prologue sets FP=incomingSP-10. Its source is the escaped
  * MAC stack template, so the existing validator's stack branch applies.
  * No readonly bytes are made writable and no copy-success service exists. */
 U a[8]={4,label,0,h->sp,0x20};h->r->source=h->sp;
 h->r->pending=(service_table_call){.pc=K(8707d1c),.target=K(808df94),.return_pc=K(8707d20),.defined_argument_mask=31};
 memcpy(h->r->pending.arguments,a,sizeof(a));h->r->calls++;
 U x[31]={0};x[19]=0x20;x[20]=h->sp;x[21]=label;x[29]=h->sp-0x10;
 vm_thread_ro_initialize_result r;
 vm_thread_ro_initialize_reference(h->b,K(808dff8),x,h->sp-0x70,&r);
 h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
 if(r.status||!r.returned)halt(h,r.status?r.status:4,r.stop,r.missing,r.width);
 memset(&h->r->pending,0,sizeof(h->r->pending));
}
static void owned_tail(H*h,U label,U owner,U setup){
 h->r->label=label;h->r->owner=owner;h->r->setup=setup;
 wr(h,K(8707cdc),h->sp,8,owner);update_owned(h,label);
 if(setup&&label){
  U target=rd(h,K(8707d2c),setup+0x10,8);
  if(!(h->profile&2))halt(h,3,K(8707d38),UINT64_C(0xd73f0928),8);
  U a[8]={setup,label};(void)call(h,K(8707d38),target,a,3);
 }
 done(h,label);
}
int vfs_mac_label_initialize_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,unsigned profile,
 service_table_invoke_fn invoke,void*opaque,vfs_mac_label_initialize_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));H h={.b=b,.r=r,.profile=profile,.invoke=invoke,.opaque=opaque,.sp=sp,.ret=ret};
 if(setjmp(h.j))return(int)r->status;
 if(!x)halt(&h,4,entry,entry,0);
 if(entry==K(808de5c)){ro_allocate(&h,x);return(int)r->status;}
 if(entry==K(8707cd8)){r->sp=sp;owned_tail(&h,x[0],x[21],x[19]);return(int)r->status;}
 if(entry!=K(8707c90))halt(&h,4,entry,entry,0);
 if(!(profile&4))halt(&h,3,entry,UINT64_C(0xd503237f),0);
 h.sp=sp-0x50;r->sp=h.sp;r->owner=x[0];r->setup=x[2];r->flags=4|(x[1]&1);
 U a[8]={4,r->flags};
 if(x[0]){
  U data[4];for(unsigned j=0;j<4;j++)data[j]=rd(&h,K(8707cbc),K(7045cc8)+j*8,8);
  for(unsigned j=0;j<4;j++)wr(&h,K(8707cc0),h.sp+j*8,8,data[j]);
  U p=call(&h,K(8707cd4),K(808de5c),a,3);owned_tail(&h,p,x[0],x[2]);
 }else{
  U p=call(&h,K(8707cf8),K(808de5c),a,3);r->label=p;
  if(p){U args[8]={4,p,0,K(7045cc8),0x20};(void)call(&h,K(8707d1c),K(808df94),args,31);}
  if(p&&x[2]){U target=rd(&h,K(8707d2c),x[2]+0x10,8),args[8]={x[2],p};(void)call(&h,K(8707d38),target,args,3);}
  done(&h,p);
 }
 return(int)r->status;
}
