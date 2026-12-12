/* XNU10063.141.1 vm_map.c:1273..1323, zalloc.c:1906..1926,4078..4095,
 * 10510..10546. Constant-folded target sizes and each Bus PC are raw-bound.
 * This build uses static __BOOTDATA,__init early pages, not pmap_steal_memory
 * at this point. No final target RAM or successful allocation receipt is read. */
#include "early_map_inventory.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;early_map_inventory_result*r;
 service_table_invoke_fn invoke;void*opaque;jmp_buf escape;} S;
static void stop(S*s,unsigned code,U pc,U a,U n){s->r->status=code;
 s->r->stop=pc;s->r->missing=a;s->r->width=n;longjmp(s->escape,1);}
static U get(S*s,U pc,U a,unsigned n){U v=0;
 if(!s->b||!s->b->read||!s->b->read(s->b->opaque,pc,a,n,&v))stop(s,1,pc,a,n);
 s->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;}
static void put(S*s,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;
 if(!s->b||!s->b->write||!s->b->write(s->b->opaque,pc,a,n,v))stop(s,2,pc,a,n);
 s->r->writes++;}
static void call(S*s,U pc,U target,U arg0,U arg1,U arg2,U ret){
 service_table_call*c=&s->r->pending;
 *c=(service_table_call){.pc=pc,.target=target,.arguments={arg0,arg1,arg2},
  .defined_argument_mask=7,.return_pc=ret};
 service_table_callee_result r={.status=4,.stop=target,.missing=target};
 if(s->invoke)s->invoke(s->opaque,c,&r);
 if(r.status||!r.returned)stop(s,r.status?r.status:4,r.stop,r.missing,r.width);
 memset(c,0,sizeof(*c));
}
/* zba_init_chunk(0,false), including free-chain heads and split bits. Each
 * iteration computes its own offsets from the current same-Bus base. */
static void buddy(S*s){
 U base=get(s,K(8087d1c),K(79d3ae0),8),page=base&~UINT64_C(0x3fff);
 U size=0x4000;
 for(unsigned order=11;order-- >0;){
  U step=UINT64_C(8)<<order;if(size<0x1b8+step)continue;
  size-=step;
  U index=(uint32_t)(size+base);index=(index>>3)&0x7ff;index>>=order;
  U node=index+(UINT64_C(1)<<(11-order))-2;
  U offset=(node>>4)&~UINT64_C(7),bit=UINT64_C(1)<<((node>>1)&63);
  U old=get(s,K(8087d90),page+offset,8);put(s,K(8087d98),page+offset,8,old^bit);
  U chain=page+(index<<order)*8;
  U current=get(s,K(8087da4),K(79d3ae0),8);
  U head=current+8+order*8+0x100;
  U head_index=(head-current)>>3,chain_index=(chain-current)>>3;
  U next=get(s,K(8087dcc),head,4);
  if(next){
   U prev=get(s,K(8087dd8),current+next*8+4,4);
   if(prev!=(uint32_t)head_index){call(s,K(8087dfc),K(8732970),0,0,0,K(8087e00));stop(s,4,K(8087e00),K(8087e00),0);}
   put(s,K(8087de4),current+next*8+4,4,chain_index);
  }
  put(s,K(8087de8),chain,4,next);put(s,K(8087de8),chain+4,4,head_index);
  put(s,K(8087dec),head,4,chain_index);
 }
}
static void steal(S*s){
 early_map_inventory_result*r=s->r;
 r->map_size=r->entry_size=r->holes_size=0x4000;
 put(s,K(87353b8),K(ac68d90),8,r->map_size);
 put(s,K(87353c0),K(ac68da0),8,r->entry_size);
 put(s,K(87353d0),K(ac68db0),8,r->holes_size);
 U mem=K(ac28000),meta=K(ac1be20)-((U)(uint32_t)(mem>>14)<<4);
 r->metadata=meta;r->bits_base=K(ac20000);
 put(s,K(87353ec),K(79d3b18),8,meta);
 put(s,K(87353fc),K(79d3ab0),8,mem);
 put(s,K(87353fc),K(79d3ab8),8,mem+0xc000);
 put(s,K(8735404),K(79d3ae0),8,K(ac20000));
 put(s,K(8735404),K(79d3ae8),8,K(ac24000));
 put(s,K(873540c),K(ac20100),8,UINT64_C(0x100000001));
 buddy(s);
 r->map_data=mem;put(s,K(8735420),K(ac68d88),8,mem);
 U a=get(s,K(8735424),K(ac68d90),8);
 U b=get(s,K(8735428),K(ac68da0),8);
 r->entry_data=mem+a;r->holes_data=r->entry_data+b;
 put(s,K(8735438),K(ac68d98),8,r->entry_data);
 put(s,K(8735440),K(ac68da8),8,r->holes_data);
}
static void cram(S*s,const U x[31]){
 s->r->zone=x[0];s->r->map_data=x[1];s->r->map_size=x[2];
 s->r->pages=(uint32_t)(x[2]>>14);
 /* Actual vm_memtag_bzero -> bzero. Small-size tails are distinct raw paths. */
 if(x[2]<0x80){
  call(s,K(87318bc),K(7fc0c00),x[1],x[2],0,K(87318c0));
  stop(s,4,K(87318c0),K(87318c0),0);
 }
 for(unsigned j=0;j<4;j++){
  put(s,K(7fc0c20)+4*j,x[1]+j*16,8,0);
  put(s,K(7fc0c20)+4*j,x[1]+j*16+8,8,0);
 }
 U cursor=(x[1]+0x40)&~UINT64_C(63);
 U remain=x[1]+x[2]-(cursor+0x40);
 if(remain && !(remain>>63))stop(s,3,K(7fc0c48),UINT64_C(0xd50b7423),0);
 /* Not covered by the actual full-page input: preserve original next path. */
 stop(s,4,K(7fc0c58),K(7fc0c58),0);
}
int vm_early_map_inventory_reference(const mapper_bus*b,U entry,const U x[31],U ret,
 service_table_invoke_fn invoke,void*opaque,early_map_inventory_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));S s={.b=b,.r=r,.invoke=invoke,.opaque=opaque};
 if(setjmp(s.escape))return r->status;
 if(entry==K(873539c))steal(&s);
 else if(entry==K(8731890))cram(&s,x);
 else stop(&s,4,entry,entry,0);
 r->value=x[0];r->stop=ret;r->returned=1;return 0;
}
