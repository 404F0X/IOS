#include "free_prepare_queues.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;vm_page_free_prepare_queues_result*r;unsigned profile;service_table_invoke_fn invoke;void*opaque;jmp_buf stop;} H;
static void halt(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->stop,1);}
static void boundary(H*h,U pc){halt(h,4,pc,pc,0);}
static U get(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;}
static void put(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);h->r->writes++;}
static U mrs(H*h,U pc,U word){U v=0;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,8,pc,word,&v))halt(h,3,pc,word,0);h->r->actions++;return v;}
static void call(H*h,U pc,U target,U a0,U a1,U mask,U ret){
 service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=pc,.target=target,.defined_argument_mask=mask,.return_pc=ret};c->arguments[0]=a0;c->arguments[1]=a1;
 service_table_callee_result v={.status=4,.stop=target,.missing=target};if(h->invoke)h->invoke(h->opaque,c,&v);
 if(v.status||!v.returned)halt(h,v.status?v.status:4,v.stop,v.missing,v.width);
 memset(c,0,sizeof(*c));
}
static U direct(uint32_t p){return p?(K(0)|((U)p<<6)):0;}
static U unpack(H*h,uint32_t p,U pc){return(p&UINT32_C(0x80000000))?get(h,pc,K(79d68f8),8)+(U)(p&UINT32_C(0x7fffffff))*0x30:direct(p);}
static U atom(H*h,U pc,U a,U delta,unsigned n,U word){if(h->profile!=1)halt(h,3,pc,word,0);U v=get(h,pc,a,n);put(h,pc,a,n,v+delta);return v;}
static void dec(H*h,U readpc,U writepc,U a){U v=get(h,readpc,a,4);put(h,writepc,a,4,v-1);}
static void special(H*h,U p){
 unsigned s=(get(h,K(8109fbc),p+0x24,4)>>20)&3;h->r->special=s;
 if(s!=1&&s!=2)return;
 uint32_t n=(uint32_t)get(h,s==1?K(8109fd4):K(810a000),p+0x10,4);if(!n)return;
 uint32_t v=(uint32_t)get(h,s==1?K(8109fdc):K(810a008),p+0x14,4);if(!v)return;
 U next=unpack(h,n,s==1?K(810a034):K(810a08c)),prev=unpack(h,v,s==1?K(810a04c):K(810a0a4));
 U head=s==1?K(ab60300):K(ab602c0);h->r->next=next;h->r->previous=prev;h->r->queue=head;
 put(h,s==1?K(810a070):K(810a0c8),next==head?head+4:next+0x14,4,v);
 put(h,prev==head?(s==1?K(810a0e0):K(810a140)):(s==1?K(810a07c):K(810a0d4)),prev==head?head:prev+0x10,4,n);
 put(h,s==1?K(810a0e4):K(810a144),p+0x10,8,0);h->r->special_removed=1;
 if(s==1){
  dec(h,K(810a0ec),K(810a0f4),K(ab9a5fc));U obj=direct((uint32_t)get(h,K(810a0f8),p+0x20,4));
  if(get(h,K(810a10c),obj+0x7d,1)&8)dec(h,K(810a12c),K(810a134),K(ab9a600));
  else dec(h,K(810a118),K(810a120),K(ab9a604));
 }else{
  U count=(uint32_t)(get(h,K(810a14c),K(ab6030c),4)-1);put(h,K(810a154),K(ab6030c),4,count);
  if(get(h,K(810a15c),K(ab60ee0),1)){
   U threshold=get(h,K(810a168),K(ab60308),4);if(count<threshold){U fresh=get(h,K(810a178),K(ab9a4e4),4);put(h,K(810a17c),K(ab60308),4,fresh);put(h,K(810a180),K(ab60ee0),1,0);}
  }
 }
}
static void spin_unlock(H*h,U lock){
 put(h,K(802fb90),lock,8,0);U t=mrs(h,K(802fb94),UINT64_C(0xd538d088));U n=get(h,K(802fb98),t+0x1a8,4);
 if(!n){call(h,K(802fbc0),K(8736d80),lock,0,1,K(802fbc4));boundary(h,K(802fbc4));}
 n=(uint32_t)(n-1);put(h,K(802fba4),t+0x1a8,4,n);
 if(!n){U cpu=get(h,K(802fbac),t+0x1a0,8);if(get(h,K(802fbb0),cpu+0x44,1)&4)call(h,K(802fbcc),K(815e44c),lock,0,1,K(8108ee0));}
}
static void queues(H*h,U p,U remove_special){
 U owner=direct((uint32_t)get(h,K(81088fc),p+0x20,4)),f=get(h,K(81088fc),p+0x24,4);unsigned state=(f>>16)&15;h->r->object=owner;h->r->state=state;
 if(state>14){get(h,K(8108f50),p+0x26,2);call(h,K(8108f74),K(872d078),K(705784f),0,1,K(8108f78));boundary(h,K(8108f78));}
 U target=K(8108930)+(int64_t)(int32_t)get(h,K(810892c),K(8108f78)+state*4,4);
 if(target==K(810893c)){if((uint32_t)remove_special==1)special(h,p);return;}
 if(target==K(8108f34))return;
 if(target==K(8108f4c)){get(h,K(8108f50),p+0x26,2);call(h,K(8108f74),K(872d078),K(705784f),0,1,K(8108f78));boundary(h,K(8108f78));}
 unsigned was_pageable=1;U pairpc=0,nbase=0,pbase=0,write_next=0,write_prev=0,write_head=0,head=0,clearpc=0;
 if(target==K(81089c4)){
  U local=get(h,K(81089cc),K(ab5dc18),8)+((f<<14)&UINT64_C(0x3fffc000)),lock=local+0x18;
  U t=mrs(h,K(81089e0),UINT64_C(0xd538d081)),count=get(h,K(81089e4),t+0x1a8,4);put(h,K(81089ec),t+0x1a8,4,count+1);
  U old=get(h,K(81089f0),lock,8);if(old)boundary(h,K(8108e40));
  if(h->profile!=1)halt(h,3,K(81089f8),UINT64_C(0xc8e97c01),0);
  old=get(h,K(81089f8),lock,8);put(h,K(81089f8),lock,8,old?old:t);
  if(old){service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=K(8108e54),.target=K(802f9cc),.defined_argument_mask=7,.return_pc=K(8108e58)};c->arguments[0]=lock;c->arguments[1]=t;c->arguments[2]=K(79d1d10);service_table_callee_result out={.status=4,.stop=K(802f9cc),.missing=K(802f9cc)};if(h->invoke)h->invoke(h->opaque,c,&out);if(out.status||!out.returned)halt(h,out.status?out.status:4,out.stop,out.missing,out.width);memset(c,0,sizeof(*c));}
  U pair=old?K(8108e60):K(8108a04);uint32_t n=(uint32_t)get(h,pair,p,4),v=(uint32_t)get(h,pair,p+4,4);
  U next=unpack(h,n,K(8108e70)),prev=unpack(h,v,K(8108e88));put(h,K(8108e94),next+4,4,v);put(h,K(8108e98),prev,4,n);put(h,K(8108e9c),p,8,0);
  U high=get(h,K(8108ea0),p+0x26,2);put(h,K(8108ea8),p+0x24,4,high<<16);dec(h,K(8108eac),K(8108eb4),local+8);
  if(get(h,K(8108eb8),owner+0x7d,1)&8)dec(h,K(8108ed0),K(8108ed8),local+0xc);else dec(h,K(8108ec0),K(8108ec8),local+0x10);
  spin_unlock(h,lock);was_pageable=0;goto finish;
 }
 switch(target-K(0)){
 case 0x8108964:pairpc=K(8108968);nbase=K(8108b48);pbase=K(8108b60);write_next=K(8108b6c);write_prev=K(8108b80);head=K(ab5ff80);write_head=K(8108d40);clearpc=K(8108d44);break;
 case 0x8108990:pairpc=K(8108994);nbase=K(8108b90);pbase=K(8108ba8);write_next=K(8108bb4);write_prev=K(8108bb8);clearpc=K(8108bbc);break;
 case 0x8108a34:pairpc=K(8108a38);nbase=K(8108bdc);pbase=K(8108bf4);write_next=K(8108c00);write_prev=K(8108c14);head=K(ab5fe80);write_head=K(8108d60);clearpc=K(8108d68);break;
 case 0x8108a60:dec(h,K(8108a68),K(8108a70),K(aba0fb0));pairpc=K(8108a74);nbase=K(8108c24);pbase=K(8108c3c);write_next=K(8108c48);write_prev=K(8108c5c);head=K(ab5ffc0);write_head=K(8108d84);clearpc=K(8108d88);break;
 case 0x8108a9c:dec(h,K(8108aa4),K(8108aac),K(aba0fb0));pairpc=K(8108ab0);nbase=K(8108c6c);pbase=K(8108c84);write_next=K(8108c90);write_prev=K(8108ca4);head=K(ab5fec0);write_head=K(8108da4);clearpc=K(8108da8);break;
 case 0x8108ad8:dec(h,K(8108ae0),K(8108ae8),K(aba0fb0));pairpc=K(8108aec);nbase=K(8108cb4);pbase=K(8108ccc);write_next=K(8108cd8);write_prev=K(8108cec);head=K(ab5ff40);write_head=K(8108db8);clearpc=K(8108dbc);break;
 case 0x8108b14:pairpc=K(8108b18);nbase=K(8108cfc);pbase=K(8108d14);write_next=K(8108d20);write_prev=K(8108d34);head=K(ab5ff00);write_head=K(8108de4);clearpc=K(8108de8);break;
 default:boundary(h,target);
 }
 uint32_t n=(uint32_t)get(h,pairpc,p,4),v=(uint32_t)get(h,pairpc,p+4,4);U next=unpack(h,n,nbase),prev=unpack(h,v,pbase);h->r->next=next;h->r->previous=prev;h->r->queue=head;
 put(h,write_next,next+4,4,v);put(h,head&&prev==head?write_head:write_prev,head&&prev==head?head:prev,4,n);
 put(h,clearpc,p,(target==K(8108964)||target==K(8108a34)||target==K(8108b14))?4:8,0);
 if(target==K(8108964)){dec(h,K(8108d4c),K(8108d54),K(aba0fb8));was_pageable=0;}
 else if(target==K(8108a34))dec(h,K(8108d70),K(8108d78),K(aba0fac));
 else if(target==K(8108990)){dec(h,K(8108bc4),K(8108bcc),K(aba0fa8));call(h,K(8108dd4),K(80f4bd8),3,0,1,K(8108dd8));}
 else if(target==K(8108a60)){dec(h,K(8108d90),K(8108d98),K(ab81598));call(h,K(8108dac),K(8101b1c),0,0,0,K(8108db0));call(h,K(8108dd4),K(80f4bd8),3,0,1,K(8108dd8));}
 else if(target==K(8108a9c)){call(h,K(8108dac),K(8101b1c),0,0,0,K(8108db0));call(h,K(8108dd4),K(80f4bd8),3,0,1,K(8108dd8));}
 else if(target==K(8108ad8)){dec(h,K(8108dc4),K(8108dcc),K(aba0ad0));call(h,K(8108dd4),K(80f4bd8),3,0,1,K(8108dd8));}
 else{
  U old=get(h,K(8108df0),K(aba0bf0),4),count=(uint32_t)(old-1);put(h,K(8108df8),K(aba0bf0),4,count);
  U goal=get(h,K(8108e00),K(aba0bec),4);put(h,K(8108e10),K(aba0bfc),4,count>=goal?(uint32_t)(count-goal):0);
  was_pageable=0; /* owner-dependent counter below uses original packed owner */
  if(owner)dec(h,K(8108e1c),K(8108e24),K(aba0bf8));else dec(h,K(8108e30),K(8108e38),K(aba0bf4));
 }
finish:
 put(h,K(8108ee4),p,8,0);f=get(h,K(8108ee8),p+0x24,4);put(h,K(8108ef0),p+0x24,4,f&~UINT64_C(0xf0000));h->r->unqueued=1;
 if((uint32_t)remove_special==1)special(h,p);
 if(was_pageable){if(get(h,K(8108f08),owner+0x7d,1)&8)dec(h,K(8108f28),K(8108f30),K(aba0ad4));else dec(h,K(8108f14),K(8108f1c),K(aba0ad8));}
}
static void prepare(H*h,U p){
 uint32_t packed=(uint32_t)get(h,K(810a6a4),p+0x20,4);U obj=direct(packed);h->r->object=obj;
 if(get(h,K(810a6b8),p+0x26,1)&0x80){U v=get(h,K(810a6c0),p+0x2c,4);put(h,K(810a6c8),p+0x2c,4,v&~UINT64_C(0x200));call(h,K(810a6d0),K(80f36ac),p,0,1,K(810a6d4));}
 queues(h,p,1);U f=get(h,K(810a6e0),p+0x24,4);
 if(f&UINT64_C(0x10000000)){f&=~UINT64_C(0x10000000);put(h,K(810a8d4),p+0x24,4,f);dec(h,K(810a8dc),K(810a8e4),K(aba0bd0));}
 if((f&0xf0000)==0x10000){
  if(packed){
   if(!(f&0x2000000)&&!(get(h,K(810a6fc),p+0x2c,1)&0x10)){
    U tag=get(h,K(810a704),obj+0xb2,2);dec(h,K(810a708),K(810a710),obj+0x30);
    if(!(get(h,K(810a714),obj+0x7d,1)&0x20)&&!(get(h,K(810a71c),obj+0xaf,1)&1)&&tag){
     U counter=get(h,K(810a730),K(ab606c8)+tag*8,8),old=atom(h,K(810a738),counter,(U)-0x4000,8,UINT64_C(0xf8280008));
     if(!old&&!get(h,K(810a740),counter+0x12,2))call(h,K(810a748),K(8108548),counter,0,1,K(810a74c));
     if(!get(h,K(810a74c),obj+0x30,4)){
      tag=get(h,K(810a754),obj+0xb2,2);if(tag){counter=get(h,K(810a75c),K(ab606c8)+tag*8,8);old=atom(h,K(810a760),counter,0,8,UINT64_C(0xf83f0008));if(!old&&!get(h,K(810a768),counter+0x12,2))call(h,K(810a770),K(8108548),counter,0,1,K(810a774));put(h,K(810a774),obj+0xb2,2,0);}
     }
    }
   }
   U flags=get(h,K(810a778),obj+0x7c,4),purge=flags&0x18000;
   if(purge==0x8000){atom(h,K(810a794),K(aba0fc0),1,4,UINT64_C(0xb82b014a));atom(h,K(810a7a4),K(aba0a20),(U)-1,4,UINT64_C(0xb82b014a));}
   if((uint32_t)(((flags>>15)&3)-1)<=1){U task=get(h,K(810a7b8),obj+0x58,8);if(task){
    if(purge==0x18000&&!(get(h,K(810a7d0),obj+0xaf,1)&0x70))task=0;else if(task==UINT64_MAX)task=get(h,K(810a7ec),K(7ad2790),8);
    (void)task;
    /* The helper's five by-reference stack outputs require a context ABI;
     * retain its genuine call, without supplying fabricated scratch pointers. */
    h->r->pending=(service_table_call){.pc=K(810a844),.target=K(80ea78c),.defined_argument_mask=1,.return_pc=K(810a848)};
    h->r->pending.arguments[0]=obj;boundary(h,K(80ea78c));
   }}
  }
  f=get(h,K(810a894),p+0x24,4);if(!(f&0x2000000)&&!(get(h,K(810a89c),p+0x2c,1)&0x10))dec(h,K(810a8a8),K(810a8b0),K(aba0fb4));put(h,K(810a8b8),p+0x24,4,f&UINT64_C(0xfff00000));
 }else if(f&0x400000){
  if(!(f&0x2000000)&&!(get(h,K(810a7fc),p+0x2c,1)&0x10))dec(h,K(810a808),K(810a810),K(aba0fb4));
  dec(h,K(810a818),K(810a820),K(ab5dc00));
 }
}
int vm_page_free_prepare_queues_reference(const mapper_bus*b,U entry,U p,U arg1,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,vm_page_free_prepare_queues_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));r->page=p;H h={.b=b,.r=r,.profile=profile,.invoke=invoke,.opaque=opaque};
 if(!setjmp(h.stop)){if(entry==K(810a688))prepare(&h,p);else if(entry==K(81088dc))queues(&h,p,arg1);else if(entry==K(8109fb8))special(&h,p);else boundary(&h,entry);r->stop=ret;r->returned=1;}
 return(int)r->status;
}
