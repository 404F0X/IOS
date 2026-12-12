#include "zone_submap_producer.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;zone_submap_producer_result*r;
 service_table_invoke_fn invoke;void*opaque;jmp_buf escape;} S;
static void stop(S*s,unsigned status,U pc,U a,U n){s->r->status=status;s->r->stop=pc;s->r->missing=a;s->r->width=n;longjmp(s->escape,1);}
static U get(S*s,U pc,U a,unsigned n){U v=0;if(!s->b||!s->b->read||!s->b->read(s->b->opaque,pc,a,n,&v))stop(s,1,pc,a,n);s->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;}
static void put(S*s,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;if(!s->b||!s->b->write||!s->b->write(s->b->opaque,pc,a,n,v))stop(s,2,pc,a,n);s->r->writes++;}
static U call(S*s,U pc,U target,const U a[8],U mask,U ret){
 service_table_call*c=&s->r->pending;*c=(service_table_call){.pc=pc,.target=target,.defined_argument_mask=mask,.return_pc=ret};memcpy(c->arguments,a,8*sizeof(U));
 service_table_callee_result v={.status=4,.stop=target,.missing=target};if(s->invoke)s->invoke(s->opaque,c,&v);
 if(v.status||!v.returned)stop(s,v.status?v.status:4,v.stop,v.missing,v.width);
 memset(c,0,sizeof(*c));return v.value;
}
static void publish(S*s,const U*x,U sp,U ret){
 zone_submap_producer_result*r=s->r;r->map=x[27];r->owner=x[28];r->start=x[25];r->end=x[24];r->size=x[23];
 put(s,K(87323d8),x[28],8,x[27]);r->published=1;
 put(s,K(87323dc),x[22],8,x[24]);U v=get(s,K(87323e0),x[21],8);put(s,K(87323e8),x[21],8,v-x[23]);
 U numer=get(s,K(87323ec),sp+0x38,8),denom=get(s,K(87323ec),sp+0x40,8);
 v=get(s,K(87323f0),denom,8);put(s,K(87323f8),denom,8,v-numer);r->stop=ret;r->returned=1;
}
/* True kmem_suballoc prefix. Nonzero authenticated parent pmap is a strict
 * AUTDA boundary, never a stripped pointer. Null pmap reaches real map-create
 * and the zone15 zalloc_ext request with original arguments. */
static void suballoc(S*s,U parent,U min,U size,U options,U sp){
 s->r->parent=parent;sp-=0x80;put(s,K(80c8eb8),sp+0x28,8,0);
 U v=get(s,K(80c8ed0),min,8)&~UINT64_C(0x3fff);put(s,K(80c8ed8),sp+0x28,8,v);
 U pmap=get(s,K(80c8ee0),parent+0x40,8);
 if(pmap)stop(s,3,K(80c8ef4),UINT64_C(0xdac11a30),0);
 /*80D4ED8 vm_map_create_options(pmap=NULL,min0,max=size,options).
  * Its first allocation uses the actual vm_map_zone ZONE_VIEW global. */
 U view=get(s,K(80d4f08),K(ab61a80),8);
 U stats=get(s,K(80d4f08),K(ab61a88),8),a[8]={view,stats,0x8004};
 (void)options;(void)size;(void)call(s,K(80d4f10),K(8088eb0),a,7,K(80d4f14));
 /* The remainder has not been restored; a real allocator implementation may
  * return, but that cannot manufacture a completed submap or map-enter. */
 stop(s,4,K(80d4f14),K(80d4f14),0);
}
static void front(S*s,const U*x,U sp,U ret){
 zone_submap_producer_result*r=s->r;U sizeptr=x[4],denomptr=x[3],numer=x[2],idx=(uint32_t)x[1],minptr=x[0];sp-=0xb0;r->index=idx;
 U remaining=get(s,K(8732218),sizeptr,8),denom=get(s,K(8732220),denomptr,8);
 U quotient=denom?(remaining*numer)/denom:0,size=quotient&~UINT64_C(0x3fff),start=get(s,K(873222c),minptr,8),end;
 if(idx==1){
  U attr=get(s,K(873223c),K(ab81840),8),table=get(s,K(8732240),attr,8);
  uint32_t levels=(uint32_t)get(s,K(8732244),attr+0x48,4);U align=get(s,K(8732254),table+(U)(uint32_t)(levels-1)*0x38,8);
  U aligned=(start+align-1)&(0-align);size=(size+align-1)&(0-align);
  remaining+=start-aligned;put(s,K(873227c),sizeptr,8,remaining);put(s,K(8732280),minptr,8,aligned);start=aligned;
 }
 end=start+size;r->start=start;r->end=end;r->size=size;
 if(idx==0){
  if(start>end)stop(s,4,K(8732498),K(8732498),0);
  /* Actual vm_packing_verify_range normal branch: base=fffffe0000000000,
   * packed bits31/shift6, checked flag1. Error diagnostics stay precise. */
  U base=K(0),capacity=UINT64_C(0x1fffffffc0);
  if(base>=start)stop(s,4,K(80cbfec),K(80cbfec),0);
  U limit=base+capacity;if(limit<end)stop(s,4,K(80cc018),K(80cc018),0);
 }
 U count=get(s,K(87322c4),K(ac68db8),4);
 if(count>=16){U a[8]={K(7055a0f)};(void)call(s,K(8732434),K(872d078),a,1,K(8732438));stop(s,4,K(8732438),K(8732438),0);}
 U owner=K(79d3b40)+idx*8;r->owner=owner;
 put(s,K(87322d4),sp+0x30,8,idx);put(s,K(87322d4),sp+0x38,8,numer);
 put(s,K(87322f8),K(ac68db8),4,(uint32_t)(count+1));put(s,K(8732304),K(ac68dc0)+count*8,8,owner);
 U parent=get(s,K(873230c),K(7ad2798),8);suballoc(s,parent,minptr,size,idx==6?12:8,sp);
 (void)ret;
}
int vm_zone_submap_producer_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,service_table_invoke_fn invoke,void*opaque,zone_submap_producer_result*out){
 if(!out)return 4;
 memset(out,0,sizeof(*out));S s={.b=b,.r=out,.invoke=invoke,.opaque=opaque};if(setjmp(s.escape))return(int)out->status;
 if(!x)stop(&s,4,entry,entry,0);
 if(entry==K(87323d8))publish(&s,x,sp,ret);else if(entry==K(87321e0))front(&s,x,sp,ret);else stop(&s,4,entry,entry,0);
 return(int)out->status;
}
