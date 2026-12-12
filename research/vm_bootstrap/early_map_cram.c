/* Target-bound ordinary early-cram algorithm. XNU zalloc.c:3905..4095.
 * Reuses the shared real bzero algorithm and this Bus's produced buddy lists.
 * No callee receipt, future RAM seed, zone element or allocator return input. */
#include "early_map_cram.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;early_map_cram_result*r;unsigned profile;
 const upl_context_free_cpu*cpu;service_table_invoke_fn invoke;void*opaque;jmp_buf escape;} S;
static void stop(S*s,unsigned c,U pc,U a,U n){s->r->status=c;s->r->stop=pc;s->r->missing=a;s->r->width=n;longjmp(s->escape,1);}
static U get(S*s,U pc,U a,unsigned n){U v=0;
 if(!s->b||!s->b->read||!s->b->read(s->b->opaque,pc,a,n,&v))stop(s,1,pc,a,n);
 s->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;}
static void put(S*s,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;
 if(!s->b||!s->b->write||!s->b->write(s->b->opaque,pc,a,n,v))stop(s,2,pc,a,n);
 s->r->writes++;}
static U mrs(S*s,U pc,U word){U v=0;
 if(!s->b||!s->b->action||!s->b->action(s->b->opaque,8,pc,word,&v))stop(s,3,pc,word,0);
 s->r->actions++;return v;}
static void external(S*s,U pc,U target,U a,U b,U ret){
 service_table_call*c=&s->r->pending;*c=(service_table_call){.pc=pc,.target=target,.return_pc=ret,
  .arguments={a,b},.defined_argument_mask=3};service_table_callee_result r={.status=4,.stop=target,.missing=target};
 if(s->invoke)s->invoke(s->opaque,c,&r);
 if(r.status||!r.returned)stop(s,r.status?r.status:4,r.stop,r.missing,r.width);
 memset(c,0,sizeof(*c));
 /* An unknown ordinary continuation cannot turn a callee return into success. */
 stop(s,4,ret,ret,0);
}
static U atomic(S*s,U pc,U address,unsigned n,U old,U next,unsigned mode,U word){
 if(s->profile!=1)stop(s,3,pc,word,n);
 U v=get(s,pc,address,n);if(mode==0||v==old)put(s,pc,address,n,mode==0?v+next:next);return v;
}
static void ticket(S*s,U z){
 U t=mrs(s,K(8087918),UINT64_C(0xd538d088));
 U n=get(s,K(808791c),t+0x1a8,4);put(s,K(8087924),t+0x1a8,4,n+1);
 U v=atomic(s,K(808792c),z+0x80,4,0,0x1000000,0,UINT64_C(0xb8a80008));
 if(((v>>16)&255)!=(v>>24))external(s,K(8087b18),K(802f0f0),z+0x80,0,K(8087b1c));
}
static void unlock(S*s,U z){
 U v=get(s,K(802f588),z+0x82,1);put(s,K(802f590),z+0x82,1,v+1);
 U t=mrs(s,K(802f594),UINT64_C(0xd538d088)),n=get(s,K(802f598),t+0x1a8,4);
 if(!n)external(s,K(802f5c0),K(8736d80),0,0,K(802f5c4));
 put(s,K(802f5a4),t+0x1a8,4,n-1);
 if(n==1){U c=get(s,K(802f5ac),t+0x1a0,8),f=get(s,K(802f5b0),c+0x44,1);
  if(f&4)stop(s,4,K(815e44c),K(815e44c),0);}
}
/* Remove a suitable real buddy block, split down, then initialize its bitmap.
 * The list indices, split bits and resulting pointer all follow current RAM. */
static U bitmap(S*s,U count,U capacity,U extra){
 U w=(uint32_t)(capacity-1)>>6,order=0;
 for(U t=w;t;t>>=1)order++;
 U t=mrs(s,K(8087300),UINT64_C(0xd538d089));s->r->thread=t;
 U id=get(s,K(8087308),t+0x4a0,4);
 U prev=atomic(s,K(8087314),K(abe43b0),8,0,id,1,UINT64_C(0xc8e87d49));
 if(prev)external(s,K(80876b8),K(802bd98),K(abe43a8),t,K(80876bc));
 U base=get(s,K(8087324),K(79d3ae0),8);
 U found=order,head=base+(extra?0x160:0x108)+order*8;
 U index=get(s,K(808733c),head,4);
 while(!index){
  if(found>9)external(s,K(808752c),K(8087b80),!!extra,0,K(8087530));
  found++;head=base+(extra?0x160:0x108)+found*8;
  index=get(s,K(8087510),head,4);
 }
 U block=base+index*8;
 U back=get(s,K(8087350),block+4,4),headaddr=base+back*8;
 U forward=get(s,K(8087360),headaddr,4);
 if(forward!=(uint32_t)index)external(s,K(8087b70),K(8732940),0,0,K(8087b74));
 U next=get(s,K(808736c),block,4);put(s,K(8087370),headaddr,4,next);
 if(next){U reread=get(s,K(8087378),block,4),b=get(s,K(808737c),K(79d3ae0),8);
  U v=get(s,K(8087384),b+reread*8+4,4);
  if(v!=(uint32_t)index)external(s,K(8087b7c),K(8732940),block,0,K(8087b80));
  put(s,K(8087390),b+reread*8+4,4,back);
 }
 U chunk=block&~UINT64_C(0x3fff),local=(block>>3)&0x7ff;
 U node=(local>>found)+(UINT64_C(1)<<(11-found))-1;
 U p=node-1,off=(p>>4)&~UINT64_C(7),bit=UINT64_C(1)<<((p>>1)&63);
 U bits=get(s,K(80873c8),chunk+off,8);put(s,K(80873d0),chunk+off,8,bits^bit);
 while(found>order){
  U boff=(node>>3)&UINT64_C(0x1ffffffffffffff8),bbit=UINT64_C(1)<<(node&63);
  U old=get(s,K(8087420),chunk+boff,8);put(s,K(8087428),chunk+boff,8,old^bbit);
  found--;
  U right=((node*2)-(UINT64_C(1)<<(11-found))+3)<<found;
  U buddy=chunk+right*8;
  U b=get(s,K(808744c),K(79d3ae0),8),h=b+(extra?0x160:0x108)+found*8;
  U hindex=(h-b)>>3,bindex=(buddy-b)>>3;
  U first=get(s,K(8087470),h,4);
  if(first){U tail=get(s,K(808747c),b+first*8+4,4);
   if(tail!=(uint32_t)hindex)external(s,K(8087b3c),K(8732970),~found,!!extra,K(8087b40));
   put(s,K(8087488),b+first*8+4,4,bindex);}
  put(s,K(80873f8),buddy,4,first);put(s,K(80873f8),buddy+4,4,hindex);put(s,K(80873fc),h,4,bindex);
  node=node*2+1;
 }
 U owner=get(s,K(8087498),t+0x4a0,4);
 U was=atomic(s,K(80874a8),K(abe43b0),4,owner,0,1,UINT64_C(0x88a2fd5f));
 if(was!=owner)external(s,K(80876e0),K(802ca00),K(abe43a8),t,K(80876e4));
 U whole=count>>6;
 /* The compiler emits two STP Q0,Q0 per eight full bitmap words.
  * Keep their ordered 64-bit memory beats at the actual instruction PCs. */
 U vector_words=count>=512?(whole&UINT64_C(0x3fffff8)):0;
 for(U j=0;j<vector_words;j+=8){
  for(U k=0;k<4;k++)put(s,K(8087724),block+(j+k)*8,8,UINT64_MAX);
  for(U k=4;k<8;k++)put(s,K(8087728),block+(j+k)*8,8,UINT64_MAX);
 }
 for(U j=vector_words;j<whole;j++)put(s,K(8087750),block+j*8,8,UINT64_MAX);
 U used=whole;
 if(count&63){put(s,K(8087770),block+whole*8,8,(UINT64_C(1)<<(count&63))-1);used++;}
 U words=UINT64_C(1)<<order;
 if(words-used>=8)stop(s,4,K(8087794),K(8087794),0);
 for(U j=used;j<words;j++)put(s,K(80877dc),block+j*8,8,0);
 U actual=get(s,K(80877e8),K(79d3ae0),8);
 s->r->bitmap=block;return(uint32_t)(((block-actual)>>3)+(extra>>1)+(order<<29));
}
static void zcram(S*s,U z,U addr,U va,U start,U end,U lock){
 s->r->zone=z;s->r->memory=addr;
 U delta=z-K(ab60f40);if(delta>>7>=0x40b)external(s,K(8087b50),K(87326d0),z,0,K(8087b54));
 U elem=get(s,K(8087140),z+0x34,2),off=get(s,K(8087144),z+0x36,2);
 U base=get(s,K(8087154),K(79d3b18),8),index=(addr>>14)&UINT32_MAX,meta=base+index*16;
 s->r->metadata=meta;U chunk=get(s,K(808715c),z+0x38,2);
 if(start)stop(s,4,K(808716c),K(808716c),0);
 U old=get(s,K(8087224),meta,2),flags=get(s,K(8087228),z+0x3c,4);
 if(flags&0x40)stop(s,4,K(8087230),K(8087230),0);
 U is_inline=0;
 if(!(flags&0x20000100)){U elems=get(s,K(8087268),z+0x3a,2);is_inline=elems<=chunk*32;}
 if(!elem)stop(s,4,K(808728c),K(808728c),0);
 U n=(uint32_t)((end<<14)-off)/elem;
 U zid=((delta*UINT64_C(0x1555556))>>32)&0xffff;
 U guarded=old&0x400,inline_flag=is_inline?0x800:0;
 put(s,K(80872ac),meta,2,(end<<12)|zid|guarded|inline_flag);
 put(s,K(80872b0),meta+2,2,lock);put(s,K(80872b4),meta+4,4,0);put(s,K(80872b8),meta+8,8,0);
 U packed=0;
 if(!is_inline){U f=get(s,K(80872c0),z+0x3c,4);
  if(!(f&0x100)){
   U capacity=get(s,K(80872dc),z+0x3a,2);packed=bitmap(s,n,capacity,f&0x20000000);
   put(s,K(8087808),meta+4,4,packed);
  }
 }
 if(chunk>1)stop(s,4,K(808782c),K(808782c),0);
 if(is_inline)stop(s,4,K(8087878),K(8087878),0);
 ticket(s,z);
 U byte=get(s,K(8087944),z+0x3d,1);
 if(!(byte&1)&&!get(s,K(8087950),meta+2,2))stop(s,4,K(8087a8c),K(8087a8c),0);
 U next=get(s,K(808795c),z+0x9c,4);
 U sentinel=((z+0xa0-K(ab28000))>>2);
 put(s,K(8087970),meta+8,4,next);
 if(next){U b=get(s,K(8087978),K(79d3b18),8),v=get(s,K(8087980),b+next*16+12,4);
  if(v!=(uint32_t)sentinel)external(s,K(8087b48),K(8732700),z,meta,K(8087b4c));
  put(s,K(8087994),b+next*16+12,4,(meta-b)>>4);}
 put(s,K(8087998),meta+12,4,sentinel);
 U b=get(s,K(808799c),K(79d3b18),8);put(s,K(80879a8),z+0x9c,4,(meta-b)>>4);
 if(chunk>end)stop(s,4,K(80879b4),K(80879b4),0);
 U both=get(s,K(8087a0c),z+0xa8,8);
 U free=(uint32_t)both+(uint32_t)n,avail=(uint32_t)(both>>32)+(uint32_t)n;
 put(s,K(8087a18),z+0xa8,8,(U)(uint32_t)free|((U)(uint32_t)avail<<32));s->r->free_elements+=n;
 U f=get(s,K(8087a1c),z+0x3c,4),added=(f&0x40)?1:end-start;
 U wired=get(s,K(8087a2c),z+0x8c,4);wired=(uint32_t)(wired+added);put(s,K(8087a34),z+0x8c,4,wired);
 if(va){U v=get(s,K(8087a44),z+0x94,4);put(s,K(8087a4c),z+0x94,4,v+((f&0x40)?1:va));}
 U high=get(s,K(8087a50),z+0x88,4);if(high<wired)put(s,K(8087a5c),z+0x88,4,wired);
 atomic(s,K(8087a68),K(ab56ae8),8,0,end-start,0,UINT64_C(0xf8280128));
 s->r->pages+=end-start;
}
int vm_early_map_cram_reference(const mapper_bus*b,U entry,const U x[31],U ret,
 const upl_context_free_cpu*cpu,unsigned profile,service_table_invoke_fn invoke,void*opaque,early_map_cram_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));S s={.b=b,.r=r,.profile=profile,.cpu=cpu,.invoke=invoke,.opaque=opaque};
 if(setjmp(s.escape))return r->status;
 if(entry==K(8731890)){
  r->zone=x[0];r->memory=x[1];r->size=x[2];upl_context_free_result z;
  upl_kernel_bzero_reference_cpu(b,x[1],x[2],K(87318c0),cpu,invoke,opaque,&z);
  r->reads+=z.reads;r->writes+=z.writes;r->actions+=z.actions;
  if(z.status||!z.returned){r->pending=z.pending;stop(&s,z.status?z.status:4,z.stop,z.missing,z.width);}
  U pages=(uint32_t)(x[2]>>14);
  if(pages){U chunk=get(&s,K(87318c4),x[0]+0x38,2);
   if(!chunk||pages%chunk)stop(&s,4,K(87318d4),K(87318d4),0);
   for(U at=0;at<pages;at+=chunk){zcram(&s,x[0],x[1]+(at<<14),chunk,0,chunk,1);unlock(&s,x[0]);}
  }
 }else if(entry==K(80870f8))zcram(&s,x[0],x[1],x[2],x[3],x[4],x[5]);
 else stop(&s,4,entry,entry,0);
 r->stop=ret;r->returned=1;return 0;
}
