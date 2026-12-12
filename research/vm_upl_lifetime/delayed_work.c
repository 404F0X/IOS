/* XNU10063.141.1 vm_resident.c:6736..6892 / vm_page.h:1858..1882.
 * Exact target fields, masks, callsites: 21G93 811097C..8110E08. */
#include "delayed_work.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;upl_delayed_work_result*r;
 service_table_invoke_fn invoke;void*opaque;unsigned profile;U tag;int tag_known;jmp_buf escape;} H;
static void halt(H*h,unsigned status,U pc,U missing,U width){h->r->status=status;
 h->r->stop=pc;h->r->missing=missing;h->r->width=width;longjmp(h->escape,1);}
static U get(H*h,U pc,U a,unsigned n){U v=0;
 if(!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);
 h->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;}
static void put(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;
 if(!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);
 h->r->writes++;}
static U call(H*h,U pc,U target,const U args[8],unsigned mask,U ret){
 service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=pc,.target=target,.return_pc=ret,.defined_argument_mask=mask};
 memcpy(c->arguments,args,8*sizeof(U));service_table_callee_result r={.status=4,.stop=target,.missing=target};
 if(h->invoke)h->invoke(h->opaque,c,&r);
 if(r.status||!r.returned)halt(h,r.status?r.status:4,r.stop,r.missing,r.width);
 memset(c,0,sizeof(*c));return r.value;
}
static U one(H*h,U pc,U target,U a0,U ret){U a[8]={a0};return call(h,pc,target,a,1,ret);}
static U two(H*h,U pc,U target,U a0,U a1,U ret){U a[8]={a0,a1};return call(h,pc,target,a,3,ret);}
static U cas(H*h,U pc,U word,U expected,U desired,unsigned n){
 if(h->profile!=UPL_DELAYED_SERIAL_SINGLE_PE)halt(h,3,pc,word,n);
 U old=get(h,pc,K(ab81e08),n);
 if(old==expected)put(h,pc,K(ab81e08),n,desired);
 return old;
}
static void record(H*h,U maskp,U sp){
 U page=get(h,K(8110a1c),maskp-8,8),mask=get(h,K(8110a20),maskp,4);h->r->work=maskp-8;h->r->page=page;h->r->mask=mask;
 if(mask&0x80){(void)one(h,K(8110a4c),K(80f36ac),page,K(8110a50));mask=get(h,K(8110a50),maskp,4);}
 if(mask&0x8000){(void)one(h,K(8110a5c),K(80bada8),page,K(8110a60));mask=get(h,K(8110a60),maskp,4);}
 if(mask&2){U tag=h->tag_known?h->tag:get(h,K(8110a6c),sp+0xc,4),a[8]={page,tag,0};(void)call(h,K(8110a74),K(810f2b4),a,7,K(8110a78));}
 else if(mask&1)(void)two(h,K(8110a40),K(810f590),page,(mask&0x14)==0,K(8110a44));
 mask=get(h,K(8110a78),maskp,4);
 if(mask&4){
  (void)one(h,K(8110a04),K(810a688),page,K(8110a08));
  put(h,K(8110a08),page,8,h->r->local_free);h->r->local_free=page;return;
 }
 if(mask&0x10)(void)two(h,K(8110ac0),K(8108624),page,0,K(8110ac4));
 else if(mask&8){
  U state=get(h,K(8110ac8),page+0x24,4);
  if((state&0xf0000)!=0xa0000)(void)one(h,K(8110adc),K(810b548),page,K(8110ae0));
 }else if(mask&0x20)(void)two(h,K(8110aec),K(8109044),page,1,K(8110af0));
 else if(mask&0x4000){
  U lower=get(h,K(8110b84),K(79d88e0),8),ppn;
  if(lower<=page){
   U upper=get(h,K(8110b90),K(ab81af0),8);
   if(page<upper){U first=get(h,K(8110ba8),K(ab81af8),4);ppn=(uint32_t)(((page-lower)>>4)*UINT32_C(0xaaaaaaab)+first);goto ppn_ready;}
  }
  ppn=get(h,K(8110bc0),page+0x30,4);
ppn_ready:;
  U bits=one(h,K(8110bc4),K(8146c50),ppn,K(8110bc8));U state=get(h,K(8110bc8),page+0x24,4);
  if(bits&2){if((state&0xf0000)!=0xa0000)(void)one(h,K(8110adc),K(810b548),page,K(8110ae0));}
  else{put(h,K(8110bd4),page+0x24,4,state&~UINT32_C(0x4000000));(void)one(h,K(8110bdc),K(810f810),page,K(8110be0));}
 }else if(mask&0x40)(void)one(h,K(8110bb8),K(810fa80),page,K(8110bbc));
 else if(mask&0x2000){
  U state=get(h,K(8110a98),page+0x24,4);
  if((state&0xf0000)!=0x70000)(void)two(h,K(8110ab0),K(81088dc),page,1,K(8110ab4));
 }
 mask=get(h,K(8110af0),maskp,4);
 if(mask&0x800){U state=get(h,K(8110b08),page+0x24,4);put(h,K(8110b10),page+0x24,4,state|0x4000000);}
 else if(mask&0x400){U state=get(h,K(8110afc),page+0x24,4);put(h,K(8110b10),page+0x24,4,state&~UINT32_C(0x4000000));}
 mask=get(h,K(8110b14),maskp,4);
 if(mask&0x1000){
  U state=get(h,K(8110b1c),page+0x24,4);
  if((state&0xf0000)!=0x70000){
   (void)two(h,K(8110b34),K(81088dc),page,0,K(8110b38));
   (void)two(h,K(8110b40),K(8109414),page,0,K(8110b44));mask=get(h,K(8110b44),maskp,4);
  }
 }
 if(mask&0x200){U state=get(h,K(8110b4c),page+0x2c,4);put(h,K(8110b54),page+0x2c,4,state&~UINT32_C(1));mask=get(h,K(8110b58),maskp,4);}
 if(mask&0x100){
  U state=get(h,K(8110b60),page+0x2c,4);
  if(state&2){put(h,K(8110b6c),page+0x2c,4,state&~UINT32_C(2));U a[8]={page,0,0};(void)call(h,K(8110b7c),K(8047c54),a,7,K(8110b80));}
 }
}
static void finish(H*h,U thread,U freeq,int empty,U ret){
 U token=get(h,empty?K(8110d48):K(8110be4),thread+0x4a0,4);
 U pc=empty?K(8110d58):K(8110bec),word=empty?UINT32_C(0x88a2fd3f):UINT32_C(0x88a2febf);
 U old=cas(h,pc,word,token,0,4);
 if(old!=token){U a[8]={K(ab81e00),thread};(void)call(h,empty?K(8110e00):K(8110dd0),K(802ca00),a,3,empty?K(8110e04):K(8110dd4));}
 if(freeq)(void)two(h,K(8110c04),K(810e20c),freeq,1,K(8110c08));
 uint32_t total=(uint32_t)get(h,K(8110d68),K(aba0ad8),4);
 total+=(uint32_t)get(h,K(8110d70),K(aba0fa4),4);total+=(uint32_t)get(h,K(8110d78),K(aba0bfc),4);
 U compressor=get(h,K(8110d88),K(aba0db4),4),compressed=get(h,K(8110d90),K(aba0fc0),4);
 if(compressor!=1)total+=(uint32_t)compressed;
 h->r->value=one(h,K(8110dc0),K(848001c),total,ret);h->r->stop=ret;h->r->returned=1;
}
int upl_delayed_work_reference(const mapper_bus*bus,U entry,const U x[31],U sp,unsigned profile,
 service_table_invoke_fn invoke,void*opaque,upl_delayed_work_result*out){
 memset(out,0,sizeof(*out));H state={.b=bus,.r=out,.invoke=invoke,.opaque=opaque,.profile=profile},*h=&state;
 if(setjmp(h->escape))return(int)out->status;
 if(entry==K(8110a1c)){
  out->local_free=x[22];record(h,x[24],sp);out->stop=K(8110a10);out->reached_record_boundary=1;return 0;
 }
 if(entry!=K(811097c))halt(h,4,entry,entry,0);
 out->object=x[0];out->work=x[2];h->tag=(uint32_t)x[1];h->tag_known=1;U thread=0;
 if(!bus->action||!bus->action(bus->opaque,MAPPER_MRS,K(81109b0),UINT32_C(0xd538d093),&thread))halt(h,3,K(81109b0),UINT32_C(0xd538d093),0);
 out->actions++;out->thread=thread;U token=get(h,K(81109b4),thread+0x4a0,4);
 U old=cas(h,K(81109c0),UINT32_C(0x88e87d49),0,token,4);
 if(old){(void)one(h,K(8110c18),K(802e72c),x[0]+8,K(8110c1c));halt(h,4,K(8110c1c),K(8110c1c),0);}
 int32_t count=(int32_t)x[3];if(count<1){finish(h,thread,0,1,x[30]);return 0;}
 for(int32_t i=0;i<count;i++)record(h,x[2]+(U)(uint32_t)i*16+8,sp-0x70);
 finish(h,thread,out->local_free,0,x[30]);return 0;
}
