#include "driver_shared_allocator.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define B UINT64_C(0xfffffe0000000000)
typedef struct {const mapper_bus*b;driver_shared_allocator_result*r;
 service_table_invoke_fn next;void*opaque;U sp;jmp_buf escape;} H;
static void halt(H*h,unsigned status,U pc,U missing,U width){
 h->r->status=status;h->r->stop=B+pc;h->r->missing=missing;h->r->width=width;longjmp(h->escape,1);
}
static U get(H*h,U pc,U a,unsigned n){U v=0;
 if(!h->b->read||!h->b->read(h->b->opaque,B+pc,a,n,&v))halt(h,1,pc,a,n);
 h->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;
}
static void put(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;
 if(!h->b->write||!h->b->write(h->b->opaque,B+pc,a,n,v))halt(h,2,pc,a,n);
 h->r->writes++;
}
static U call(H*h,U pc,U target,const U*a,unsigned mask,U ret){
 service_table_call*c=&h->r->pending;memset(c,0,sizeof(*c));c->pc=B+pc;c->target=B+target;
 c->return_pc=B+ret;c->defined_argument_mask=mask;memcpy(c->arguments,a,8*sizeof(U));h->r->calls++;
 service_table_callee_result r={.stop=B+target,.status=4};
 if(!h->next||!h->next(h->opaque,c,&r)||r.status||!r.returned){
  h->r->status=r.status?r.status:4;h->r->stop=r.stop;h->r->missing=r.missing;h->r->width=r.width;longjmp(h->escape,1);}
 memset(c,0,sizeof(*c));return r.value;
}
/* The real typed-free front end, followed through its reached metadata read.
 * Unknown slab lookup/free helpers retain the original arguments/return PC. */
static void typed_free(H*h,U view,U pointer,U sp){
 U zone=get(h,0x85eced4,view,8);
 if(zone){
  if(!pointer)return;
  zone=get(h,0x808d6b8,view,8);U delta=zone-(B+0xab60f40);
  if((delta>>7)>=0x40b)halt(h,4,0x808d7f0,0,0);
  U index=((delta*UINT64_C(0x1555556))>>30)&UINT64_C(0x3fffffffc);
  (void)get(h,0x808d6f4,B+0x79d69a8+index,4);
  U metadata=get(h,0x808d700,B+0x79d3b18,8);
  (void)get(h,0x808d708,metadata+((pointer>>14)&UINT32_MAX)*16,2);
  /* The remainder needs full zone ownership/accounting; no alias free. */
  halt(h,4,0x808d70c,B+0x808d70c,0);
 }
 U size=get(h,0x85ecee0,view+0x2c,4)&0xffffff;
 if(!pointer)return;
 if((size>>35)>=9)halt(h,4,0x80272d4,0,0);
 if(size>0x8000)halt(h,4,0x802724c,B+0x802724c,0);
 U a[8]={pointer,sp-0x40+8,1,sp-0x40};(void)call(h,0x8027208,0x808c2dc,a,15,0x802720c);
 halt(h,4,0x802720c,B+0x802720c,0);
}
static void free_node(H*h,U pc,U view,U node,U sp){
 h->r->calls++;memset(&h->r->pending,0,sizeof(h->r->pending));
 h->r->pending=(service_table_call){.pc=B+pc,.target=B+0x85eced0,
  .arguments={B+view,node},.defined_argument_mask=3,.return_pc=B+pc+4};
 typed_free(h,B+view,node,sp);memset(&h->r->pending,0,sizeof(h->r->pending));
}
static U release(H*h,U object,uint32_t offset,U sp){
 U node=get(h,0x8ea1ff8,object,8);
 while(node){
  if((uint32_t)get(h,0x8ea2008,node+0x14,4)==offset)break;
  if(get(h,0x8ea2014,object+0xc,4)){U a[8]={object};(void)call(h,0x8ea2020,0x8ea1e38,a,1,0x8ea2024);}
  node=get(h,0x8ea2024,node,8);
 }
 if(!node)return UINT32_MAX;
 put(h,0x8ea2038,node+0x10,1,1);
 U prev=get(h,0x8ea203c,node+8,8),next=0;
 if(prev&&get(h,0x8ea2044,prev+0x10,1)){
  next=get(h,0x8ea204c,node,8);
  if(next&&get(h,0x8ea2054,next+0x10,1)){
   uint32_t size=(uint32_t)get(h,0x8ea205c,node+0x18,4);
   uint32_t before=(uint32_t)get(h,0x8ea2060,prev+0x18,4);size+=before;
   put(h,0x8ea2068,prev+0x18,4,size);
   size+=(uint32_t)get(h,0x8ea206c,next+0x18,4);put(h,0x8ea2074,prev+0x18,4,size);
   U after=get(h,0x8ea2078,next,8);put(h,0x8ea207c,prev,8,after);
   U victim=get(h,0x8ea2080,node,8),tail=get(h,0x8ea2084,victim,8);
   if(tail){put(h,0x8ea208c,tail+8,8,prev);victim=get(h,0x8ea2090,node,8);}
   put(h,0x8ea2094,node,8,0);h->r->coalesces+=2;
   free_node(h,0x8ea20a0,0x7c2c870,victim,sp-0x30);
   free_node(h,0x8ea2120,0x7c2c8b0,node,sp-0x30);
  }else{
   uint32_t size=(uint32_t)get(h,0x8ea20f0,node+0x18,4);
   size+=(uint32_t)get(h,0x8ea20f4,prev+0x18,4);put(h,0x8ea20fc,prev+0x18,4,size);
   U n=get(h,0x8ea2100,node,8);put(h,0x8ea2104,prev,8,n);n=get(h,0x8ea2108,node,8);
   if(n)put(h,0x8ea2110,n+8,8,prev);
   h->r->coalesces++;free_node(h,0x8ea2120,0x7c2c8f0,node,sp-0x30);
  }
 }else{
  next=get(h,0x8ea20b0,node,8);
  if(next&&get(h,0x8ea20b8,next+0x10,1)){
   uint32_t size=(uint32_t)get(h,0x8ea20c0,node+0x18,4);
   size+=(uint32_t)get(h,0x8ea20c4,next+0x18,4);
   put(h,0x8ea20cc,next+0x14,4,offset);put(h,0x8ea20cc,next+0x18,4,size);
   put(h,0x8ea20d0,next+8,8,prev);prev=get(h,0x8ea20d4,node+8,8);
   put(h,0x8ea20e0,prev?prev:object,8,next);
   h->r->coalesces++;free_node(h,0x8ea2120,0x7c2c930,node,sp-0x30);
  }
 }
 return 0;
}
int driver_shared_allocator_reference(const mapper_bus*bus,U entry,const U x[31],U sp,
 service_table_invoke_fn invoke,void*opaque,driver_shared_allocator_result*out){
 memset(out,0,sizeof(*out));H host={.b=bus,.r=out,.next=invoke,.opaque=opaque,.sp=sp},*h=&host;
 if(setjmp(h->escape))return(int)out->status;
 if(entry==B+0x8ea1fe4)out->value=release(h,x[0],(uint32_t)x[1],sp);
 else if(entry==B+0x85eced0){typed_free(h,x[0],x[1],sp);out->value=0;}
 else if(entry==B+0x8ea1cb4||entry==B+0x8ea1d00){
  U p=entry-B,head=get(h,p+0x14,x[0],8);
  while(head){U next=get(h,p+0x24,head,8);put(h,p+0x28,x[0],8,next);
   free_node(h,p+0x30,0x7c2c7f0,head,sp-0x20);head=get(h,p+0x34,x[0],8);}
  out->value=x[0];
 }else if(entry==B+0x8eb5554){
  U regs[31]={0};regs[30]=B+0x8eb5560;U a[8]={B+0x7c2e030};
  iomalloc_type_result t;iomalloc_allocator_result r;
  iomalloc_allocator_context c={.bus=bus,.next=invoke,.opaque=opaque,.result=&r};
  (void)iomalloc_type_reference(bus,B+0x85eccdc,a[0],0,regs[30],iomalloc_allocator_invoke,&c,&t);
  out->reads+=t.reads+c.reads;out->writes+=c.writes;out->actions+=t.actions+c.actions;out->calls+=1+c.calls;
  if(t.status){out->pending=t.pending;out->status=t.status;out->stop=t.stop;out->missing=t.missing;out->width=t.width;return(int)t.status;}
  regs[0]=t.value;regs[1]=0x40000;regs[2]=0;regs[30]=B+0x8eb556c;
  driver_handshake_allocator_result nested;
  (void)driver_handshake_allocator_reference(bus,B+0x8ea1c64,regs,sp,invoke,opaque,&nested);
  out->reads+=nested.reads;out->writes+=nested.writes;out->actions+=nested.actions;
  if(nested.status){out->pending=nested.connected.driver.pending;out->status=nested.status;
   out->stop=nested.connected.driver.stop;out->missing=nested.connected.driver.missing;out->width=nested.connected.driver.width;return(int)out->status;}
  out->value=nested.connected.driver.value;put(h,0x8eb556c,x[19]+0x400,8,out->value);
  out->stop=B+0x8eb5570;out->returned=1;return 0;
 }else{
  driver_handshake_allocator_result r;
  (void)driver_handshake_allocator_reference(bus,entry,x,sp,invoke,opaque,&r);
  out->reads=r.reads;out->writes=r.writes;out->actions=r.actions;out->pending=r.connected.driver.pending;
  out->value=r.connected.driver.value;out->stop=r.connected.driver.stop;out->missing=r.connected.driver.missing;
  out->width=r.connected.driver.width;out->status=r.status;out->returned=r.connected.driver.returned;return(int)out->status;
 }
 out->stop=x[30];out->returned=1;return 0;
}
