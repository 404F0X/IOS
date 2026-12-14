/* XNU zalloc.c:zalloc_item / zone_meta_find_and_clear_bit, vm_map_create_options.
 * Reuses iomalloc_allocator's real zalloc_ext entry; new uncached continuation
 * is target-bound and has no supplied element, helper return or future RAM. */
#include "early_map_allocate.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;early_map_allocate_result*r;unsigned profile;
 service_table_invoke_fn invoke;void*opaque;unsigned connected;jmp_buf escape;} S;
static void stop(S*s,unsigned c,U pc,U a,U n){s->r->status=c;s->r->stop=pc;s->r->missing=a;s->r->width=n;longjmp(s->escape,1);}
static U get(S*s,U pc,U a,unsigned n){U v=0;
 if(!s->b||!s->b->read||!s->b->read(s->b->opaque,pc,a,n,&v))stop(s,1,pc,a,n);
 s->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;}
static void put(S*s,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;
 if(!s->b||!s->b->write||!s->b->write(s->b->opaque,pc,a,n,v))stop(s,2,pc,a,n);
 s->r->writes++;}
static U mrs(S*s,U pc,U w){U v=0;
 if(!s->b||!s->b->action||!s->b->action(s->b->opaque,8,pc,w,&v))stop(s,3,pc,w,0);
 s->r->actions++;return v;}
static void pending(S*s,U pc,U target,U a,U b,U c,U ret){
 s->r->pending=(service_table_call){.pc=pc,.target=target,.return_pc=ret,.arguments={a,b,c},.defined_argument_mask=7};
 stop(s,4,target,target,0);
}
static void unlock(S*s,U zone){
 U n=get(s,K(802f588),zone+0x82,1);put(s,K(802f590),zone+0x82,1,n+1);
 U t=mrs(s,K(802f594),UINT64_C(0xd538d088)),pre=get(s,K(802f598),t+0x1a8,4);
 if(!pre)stop(s,4,K(802f5c0),K(802f5c0),0);
 put(s,K(802f5a4),t+0x1a8,4,pre-1);
 if(pre==1){U cpu=get(s,K(802f5ac),t+0x1a0,8),f=get(s,K(802f5b0),cpu+0x44,1);
  if(f&4)stop(s,4,K(815e44c),K(815e44c),0);}
}
static U check64(S*s,U pc,U a){U v=0;
 for(unsigned j=0;j<8;j++)v|=get(s,pc+(j/4)*4,a+j*8,8);
 return v;
}
static void finish(S*s,U zone,U elem,U size,U flags){
 s->r->element=elem;
 U logging=get(s,K(8089888),K(abe46f8),1);
 if(logging==1)stop(s,4,K(8089894),K(8089894),0);
 unlock(s,zone);
 if(!(flags&0x4000)){
  U bits=0;
  if(size<64){
   U left=size,cursor=elem;
   while(left){bits|=get(s,K(7fc67c4),cursor,8);cursor+=8;if(left<=8)break;left-=8;}
  }else{
   bits=check64(s,K(7fc6740),elem);U cursor=(elem+64)&~UINT64_C(63);
   U remain=elem+size-cursor-64;
   while(remain&&!(remain>>63)){bits|=check64(s,K(7fc6758),cursor);cursor+=64;remain-=64;}
   bits|=check64(s,K(7fc6780),cursor+remain);
  }
  if(bits)stop(s,4,K(8089a74),K(8089a74),0);
  if(flags&0x2000)stop(s,4,K(80898e4),K(80898e4),0);
 }
 s->r->value=elem;s->r->returned=1;
}
/* Real random-bit cache reader prefix (prng_random.c random_bits). Refill
 * remains strict; there is no default seed or recorded successful return. */
static void randomize(S*s,U zone,U cpu,U stats){
 U state=K(abe4498)+(U)(int64_t)(int16_t)cpu*0x30,words=state+0x28;
 if(s->connected){
  service_table_call c={.pc=K(8089b88),.target=K(8138d14),.return_pc=K(8089b8c),
   .arguments={state,words,2,8},.defined_argument_mask=15};
  service_table_callee_result r={.status=4,.stop=c.target,.missing=c.target};
  s->r->pending=c;
  if(s->invoke)s->invoke(s->opaque,&c,&r);
  if(r.status||!r.returned)stop(s,r.status?r.status:4,r.stop,r.missing,r.width);
  memset(&s->r->pending,0,sizeof(s->r->pending));
  U rr=get(s,K(8089b8c),stats+0x18,4);rr=(uint32_t)(rr+r.value);
  put(s,K(8089b94),stats+0x18,4,rr);
  U count=get(s,K(8089b98),zone+0x3a,2);
  put(s,K(8089ba4),stats+0x18,4,count?rr%count:rr);return;
 }
 U t=mrs(s,K(8138d58),UINT64_C(0xd538d097));s->r->thread=t;
 for(U i=0;i<2;i++){
  U v=get(s,K(8138da8),words+i*4,4);
  if(v)stop(s,4,K(8138dc0),K(8138dc0),0);
 }
 /* Exact refill requires the current thread/lock then real entropy. */
 U pre=get(s,K(8138dcc),t+0x1a8,4);put(s,K(8138dd4),t+0x1a8,4,pre+1);
 U lock=get(s,K(8138dd8),state+0x18,8);
 if(lock)pending(s,K(8138e4c),K(802bc48),state+0x18,t,0,K(8138e50));
 pending(s,K(8089b88),K(8138d14),state,words,zone,K(8089b8c));
 (void)stats;
}
static U select_bit(S*s,U stats,U meta,U flags){
 U rr=get(s,K(8089bc0),stats+0x18,4),start=(uint32_t)(rr+1);
 U mh=get(s,K(8089bc8),meta,2);
 if(mh&0x800)stop(s,4,K(8089c28),K(8089c28),0);
 U desc=get(s,K(8089bd0),meta+4,4),base=get(s,K(8089bd8),K(79d3ae0),8);
 U bitmap=base+(desc&0xfffffff)*8;s->r->bitmap=bitmap;
 U index=start>>6,bits=0,mask=start&63,bit;
 if(mask){bits=get(s,K(8089bf0),bitmap+index*8,8);
  U selected=bits&(UINT64_MAX<<mask);
  if(selected){bit=(U)__builtin_ctzll(selected);put(s,K(8089c18),bitmap+index*8,8,bits^(UINT64_C(1)<<bit));
   bit|=start&UINT64_C(0xffffffc0);goto found;}
  index++;
 }
 U count=UINT64_C(1)<<((desc>>29)&7),left=count;
 do{if(index>=count)index=0;bits=get(s,K(8089c8c),bitmap+index*8,8);if(bits)break;index++;}while(--left);
 if(!bits)pending(s,K(8089d10),K(87328a8),0,meta,K(7052ecc),K(8089d14));
 put(s,K(8089cac),bitmap+index*8,8,bits&(bits-1));bit=(U)__builtin_ctzll(bits)|(index<<6);
found:
 put(s,K(8089d30),stats+0x18,4,bit&0xffff);s->r->bit=bit;(void)flags;return bit;
}
static void consume(S*s,U z,U stats,U flags,U size,U offset){
 U packed=get(s,K(8089608),z+0x9c,4),base,meta;
 if(!packed)stop(s,4,K(8089624),K(8089624),0);
 base=get(s,K(8089618),K(79d3b18),8);meta=base+packed*16;s->r->metadata=meta;
 /* packed page address is sign-extended before shifting, unlike metadata VA. */
 U page=(U)((int64_t)(int32_t)packed*0x4000);
 U mh=get(s,K(8089650),meta,2);
 if(K(ab60f40)+(mh&0x3ff)*0xc0!=z)pending(s,K(8089a4c),K(8732700),z,meta,0,K(8089a50));
 U old=get(s,K(8089670),meta+2,2),bit=select_bit(s,stats,meta,flags);
 U amount=get(s,K(808968c),meta+2,2),used=(uint32_t)(amount+size);put(s,K(8089694),meta+2,2,used);
 if(used&0x10000)stop(s,4,K(8089a50),K(8089a50),0);
 U limit=((mh<<2)&0x3c000)|1;
 if(size+(used&0xffff)>limit)stop(s,4,K(80896b4),K(80896b4),0);
 if(!old)stop(s,4,K(8089714),K(8089714),0);
 U free=get(s,K(808983c),z+0xa8,4);s->r->free_before=free;
 put(s,K(8089844),z+0xa8,4,free-1);s->r->free_after=(uint32_t)(free-1);
 if(!free)stop(s,4,K(8089a64),K(8089a64),0);
 U cache=get(s,K(8089854),z+0x40,8);
 if(!cache){U low=get(s,K(8089860),z+0x6c,4);if(low>free-1)put(s,K(808986c),z+0x6c,4,free-1);}
 s->r->element=page+offset+bit*size;
 U elem=get(s,K(8089874),z+0x34,2),total=get(s,K(8089878),s->r->stats,8);
 put(s,K(8089880),s->r->stats,8,total+elem);
 finish(s,z,s->r->element,elem,flags);
}
static void uncached(S*s,U entry,const U x[31]){
 U z,stats,flags,size,offset,cpu=0;
 if(entry==K(8089564)){
  z=x[0];stats=x[1];flags=x[2];
  if(s->profile!=1)stop(s,3,K(808959c),UINT64_C(0xb8a802e8),4);
  U lock=get(s,K(808959c),z+0x80,4);put(s,K(808959c),z+0x80,4,lock+0x1000000);
  if(((lock>>16)&255)!=(lock>>24))pending(s,K(8089928),K(802f0f0),z+0x80,0,0,K(808992c));
  U t=mrs(s,K(80895b4),UINT64_C(0xd538d096));s->r->thread=t;
  U c=get(s,K(80895b8),t+0x1a0,8);cpu=get(s,K(80895bc),c,2);
  U free=get(s,K(80895c8),z+0xa8,4),rsv=get(s,K(80895cc),z+0xb0,4);s->r->free_before=free;
  if(free<=rsv/2)stop(s,4,K(808995c),K(808995c),0);
  size=get(s,K(80895e8),z+0x34,2);offset=get(s,K(80895ec),z+0x36,2);
  U own=get(s,K(80895f4),z+8,8);s->r->stats=own+((U)(int64_t)(int16_t)cpu<<14);
 }else{z=x[19];flags=x[24];stats=x[25];size=x[27];offset=x[22];s->r->stats=stats;}
 s->r->zone=z;
 if(entry!=K(8089604)){
  U disabled=get(s,K(80895fc),K(ab2e278),1);
  if(disabled&128)randomize(s,z,cpu,s->r->stats);
 }
 consume(s,z,s->r->stats,flags,size,offset);
}
typedef struct {S*s;early_map_allocate_result nested;} Bridge;
static int next(void*o,const service_table_call*c,service_table_callee_result*r){
 Bridge*v=o;S*s=v->s;
 if(c->target==K(8089564)){
  U x[31]={0};memcpy(x,c->arguments,8*sizeof(U));
  if(s->connected)vm_early_map_allocate_connected_reference(s->b,c->target,x,c->return_pc,s->profile,s->invoke,s->opaque,&v->nested);
  else vm_early_map_allocate_reference(s->b,c->target,x,c->return_pc,s->profile,s->invoke,s->opaque,&v->nested);
  early_map_allocate_result*n=&v->nested;*r=(service_table_callee_result){.value=n->value,.stop=n->stop,.missing=n->missing,.width=n->width,.status=n->status,.returned=n->returned};return n->returned&&!n->status;
 }
 if(s->invoke)return s->invoke(s->opaque,c,r);
 *r=(service_table_callee_result){.status=4,.stop=c->target,.missing=c->target};return 0;
}
static void map_tail(S*s,U object,U pmap,U min,U max,U options){
 s->r->element=object;s->r->returned=0;
 U links=object+0x10;
 put(s,K(80d4f1c),object+0x10,8,links);put(s,K(80d4f1c),object+0x18,8,links);
 U hint=get(s,K(80d4f20),object+0x38,8);
 if(hint!=UINT64_C(0xffffffffbaadc0d1))put(s,K(80d4f34),object+0x38,8,0);
 U f=get(s,K(80d4f38),object+0x36,2);put(s,K(80d4f40),object+0x36,2,(f&~UINT64_C(1))|(options&1));
 if(!get(s,K(80d4f44),object+0x30,4))put(s,K(80d4f50),object+0x34,2,14);
 put(s,K(80d4f5c),object+0x50,8,UINT64_C(0x7fffffffffffffff));put(s,K(80d4f5c),object+0x58,8,UINT64_C(0x7fffffffffffffff));
 put(s,K(80d4f64),object+0x60,8,UINT64_C(0xfc0000000));put(s,K(80d4f6c),object+0x70,4,1);
 U stored_pmap=0;
 if(pmap){
  /*80D4F74 ADD X16,X19,#40;F78 MOVK X16,#250C,LSL48;
   *F7C MOV X17,X23;F80 PACDA X17,X16. The receiver owns its DA key. */
  U modifier=((object+0x40)&UINT64_C(0xffffffffffff))|UINT64_C(0x250c000000000000);
  stored_pmap=modifier;s->r->actions++;
  if(!s->b||!s->b->action||!s->b->action(s->b->opaque,10,K(80d4f80),pmap,&stored_pmap))
   stop(s,3,K(80d4f80),UINT64_C(0xdac10a11),0);
 }
 put(s,K(80d4f8c),object+0x40,8,stored_pmap);put(s,K(80d4f90),object+0x20,8,min);put(s,K(80d4f90),object+0x28,8,max);
 put(s,K(80d4f94),object+0xc0,8,links);put(s,K(80d4f98),object+0xb0,8,links);
 if(options&8){U v=get(s,K(80d4fa0),object+0xc8,4);put(s,K(80d4fa8),object+0xc8,4,v|0x40000);}
 U final_flags=0;
 if(options&2)final_flags=0x800;
 else if(!(options&4)){
  U z=get(s,K(80d4fbc),K(ab61c00),8),stats=get(s,K(80d4fbc),K(ab61c08),8),a[4]={z,stats,0x8000,0};
  iomalloc_allocator_result allocated;Bridge bridge={.s=s};
  iomalloc_allocator_reference(s->b,K(8088eb0),a,K(80d4fc8),next,&bridge,&allocated);
  s->r->reads+=allocated.reads;s->r->writes+=allocated.writes;s->r->actions+=allocated.actions;
  U holes=0;
  if(bridge.nested.returned&&!bridge.nested.status&&allocated.status==4&&allocated.stop==K(80d4fc8))holes=bridge.nested.value;
  else{ s->r->pending=allocated.pending;
   if(allocated.status||!allocated.returned)stop(s,allocated.status?allocated.status:4,allocated.stop,allocated.missing,allocated.width);
   holes=allocated.value;
  }
  put(s,K(80d4fc8),holes+0x10,8,min);
  U end=get(s,K(80d4fcc),object+0x28,8);put(s,K(80d4fd0),holes+0x18,8,end);
  put(s,K(80d4fd4),object+0xb8,8,holes);put(s,K(80d4fd4),object+0xc0,8,holes);
  put(s,K(80d4fd8),holes,8,holes);put(s,K(80d4fd8),holes+8,8,holes);final_flags=0x80;
 }
 if(final_flags){U f2=get(s,K(80d4fe8),object+0xc8,4);put(s,K(80d4ff0),object+0xc8,4,f2|final_flags);}
 put(s,K(80d4ff4),object+0xcc,4,0);
 U attributes=get(s,K(80d4ffc),K(79d672c),4),tag=get(s,K(80d5014),K(700da10),8);
 put(s,K(80d5018),object,8,tag);put(s,K(80d501c),object+8,2,0);
 put(s,K(80d5020),object+0xa,2,((attributes>>15)&2)^0x42);put(s,K(80d5024),object+0xc,4,0);
 if(s->profile!=1)stop(s,3,K(80d5038),UINT64_C(0xb828014a),4);
 U count=get(s,K(80d5038),K(ab40bc0),4);put(s,K(80d5038),K(ab40bc0),4,count+1);
 U group=get(s,K(80d503c),K(ab40bb0),4);
 if(group&0x80000000){
  U old=get(s,K(80d504c),K(ab40bac),4);put(s,K(80d504c),K(ab40bac),4,old+1);
  if((uint32_t)(old+UINT32_C(0xf0000001))<=UINT32_C(0xf0000001)){
   s->r->pending=(service_table_call){.pc=K(80d5080),.target=K(8738138),.return_pc=K(80d5084),.arguments={K(ab40bac)},.defined_argument_mask=1};
   stop(s,4,K(8738138),K(8738138),0);
  }
 }
 s->r->value=object;s->r->returned=1;
}
static int reference(const mapper_bus*b,U entry,const U x[31],U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,early_map_allocate_result*r,unsigned connected){
 if(!r)return 4;
 memset(r,0,sizeof(*r));S s={.b=b,.r=r,.profile=profile,.invoke=invoke,.opaque=opaque,.connected=connected};
 if(setjmp(s.escape))return r->status;
 if(entry==K(80d4ed8)){
  U zone=get(&s,K(80d4f08),K(ab61a80),8),stats=get(&s,K(80d4f08),K(ab61a88),8),a[4]={zone,stats,0x8004,0};
  iomalloc_allocator_result z;Bridge bridge={.s=&s};
  iomalloc_allocator_reference(b,K(8088eb0),a,K(80d4f14),next,&bridge,&z);
  *r=bridge.nested;r->reads+=z.reads;r->writes+=z.writes;r->actions+=z.actions;
  /* The shared prefix deliberately preserves its post-callee boundary. */
  if(bridge.nested.returned&&!bridge.nested.status&&z.status==4&&z.stop==K(80d4f14))
   map_tail(&s,bridge.nested.value,x[0],x[1],x[2],x[3]);
  else if(z.status||!z.returned)stop(&s,z.status?z.status:4,z.stop,z.missing,z.width);
 }else if(entry==K(8089564)||entry==K(80895fc)||entry==K(8089604))uncached(&s,entry,x);
 else if(entry==K(8089888))finish(&s,x[19],x[24],x[23],x[25]);
 else if(entry==K(80d4f14))map_tail(&s,x[0],x[23],x[20],x[22],x[21]);
 else if(entry==K(8138c34)){
  /* True earliest per-CPU random state producer, not a seed constant. */
  U ready=get(&s,K(8138c50),K(79d83e8),4);
  stop(&s,4,ready?K(8138c58):K(8138c90),ready?K(8138c58):K(8138c90),0);
 }
 else stop(&s,4,entry,entry,0);
 r->stop=ret;r->returned=1;return 0;
}
int vm_early_map_allocate_reference(const mapper_bus*b,U entry,const U x[31],U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,early_map_allocate_result*r){
 return reference(b,entry,x,ret,profile,invoke,opaque,r,0);
}
int vm_early_map_allocate_connected_reference(const mapper_bus*b,U entry,const U x[31],U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,early_map_allocate_result*r){
 return reference(b,entry,x,ret,profile,invoke,opaque,r,1);
}
