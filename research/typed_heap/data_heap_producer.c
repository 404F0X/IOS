/* Actual upstream permanent-zone producer for kalloc_init's first name.
 * 21G93 zone_init8731B5C -> zone_create_ext -> callback808ADB0.
 * Shared reserved-zone prefix is reused directly, never donor output RAM. */
#include "data_heap_producer.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define ZONE K(ab61000)
typedef struct {const mapper_bus*b;typed_data_heap_producer_result*r;
 const early_map_zone_pauth*p;unsigned profile;service_table_invoke_fn invoke;
 void*opaque;jmp_buf j;U ret;} H;
static void stop(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->j,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;}
static void wr(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))stop(h,2,pc,a,n);h->r->writes++;}
static U mrs(H*h,U pc,U word){U v=0;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,8,pc,word,&v))stop(h,3,pc,word,0);h->r->actions++;h->r->thread=v;return v;}
static U call(H*h,U pc,U target,U a0,U a1,U mask){
 service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,.arguments={a0,a1},.defined_argument_mask=mask};
 service_table_callee_result v={.status=4,.stop=target,.missing=target};if(h->invoke)h->invoke(h->opaque,c,&v);
 if(v.status||!v.returned)stop(h,v.status?v.status:4,v.stop,v.missing,v.width);
 memset(c,0,sizeof(*c));return v.value;
}
static U atomic_add(H*h,U pc,U word,U a,U delta){if(h->profile!=1)stop(h,3,pc,word,4);U old=rd(h,pc,a,4);wr(h,pc,a,4,old+delta);return old;}
static void permanent_constructor(H*h,const U x[31],U sp){
 U args[31];memcpy(args,x,sizeof(args));args[0]=K(70528e2);args[1]=1;args[2]=UINT64_C(0xe200000044000020);args[3]=1;args[4]=K(79d3c38);args[30]=K(8731b84);
 early_map_zone_result*z=&h->r->constructor;
 vm_early_map_zone_reference(h->b,K(808a2f8),args,sp,K(8731b84),h->profile,h->invoke,h->opaque,z);
 h->r->reads+=z->reads;h->r->writes+=z->writes;h->r->actions+=z->actions;h->r->zone=z->zone;h->r->stats=z->stats;h->r->thread=z->thread;
 /* Shared C prefix ends immediately before the original flags TBNZ. */
 if(z->status!=4||z->stop!=K(808a6e4)){h->r->pending=z->pending;stop(h,z->status?z->status:4,z->stop,z->missing,z->width);}
 U zone=z->zone,sec=K(79d69ac),v;
 wr(h,K(808a7e4),zone+0x34,2,8);wr(h,K(808a7ec),zone+0x38,2,1);
 wr(h,K(808a7fc),zone+0x28,8,0x20000000);wr(h,K(808a808),zone+0x30,4,0x20000000);
 wr(h,K(808a818),zone+0x3a,2,0x800);wr(h,K(808a820),zone+0x36,2,0);
 v=rd(h,K(808a828),zone+0x3c,4);wr(h,K(808a830),zone+0x3c,4,v|0x200);
 v=rd(h,K(808a89c),zone+0x3c,4);wr(h,K(808a8a4),zone+0x3c,4,v&~UINT64_C(0x400));
 (void)rd(h,K(808a8a8),K(7a92e04),4);
 v=rd(h,K(808a8c8),zone+0x3c,4);wr(h,K(808a8d0),zone+0x3c,4,v|0x800);
 v=rd(h,K(808a954),sec+1,1);wr(h,K(808a95c),sec,2,v<<8);
 U pointer=rd(h,K(808a968),K(79d3c48),8),target=0;
 if(!h->p||!h->p->authenticate||!h->p->authenticate(h->p->opaque,K(808a974),UINT32_C(0xd73f0928),pointer,K(79d3c48),&target))stop(h,3,K(808a974),UINT64_C(0xd73f0928),0);
 h->r->actions++;
 if(target!=K(808adb0)){(void)call(h,K(808a974),target,K(79d3c38),zone,3);stop(h,4,K(808a978),K(808a978),0);}
 v=rd(h,K(808adb4),zone+0x3c,4);wr(h,K(808adbc),zone+0x3c,4,v|0x100);wr(h,K(808adc4),zone+0x34,2,1);
 v=rd(h,K(808a978),sec,2);if((v&0x300)==0x200)wr(h,K(808a994),sec,2,(v&~UINT64_C(0xff))|0x806);
 U thread=z->thread,depth=rd(h,K(808a9bc),thread+0x1a8,4);wr(h,K(808a9c4),thread+0x1a8,4,depth+1);
 v=atomic_add(h,K(808a9cc),UINT64_C(0xb8a80268),zone+0x80,0x1000000);
 if((uint8_t)(v>>16)!=(uint8_t)(v>>24))stop(h,4,K(808aa9c),K(808aa9c),0);
 wr(h,K(808a9e0),zone,8,zone);
 v=rd(h,K(802f588),zone+0x82,1);wr(h,K(802f590),zone+0x82,1,v+1);
 thread=mrs(h,K(802f594),UINT64_C(0xd538d088));depth=rd(h,K(802f598),thread+0x1a8,4);
 if(!depth){(void)call(h,K(802f5c0),K(8736d80),0,0,0);stop(h,4,K(802f5c4),K(802f5c4),0);}
 wr(h,K(802f5a4),thread+0x1a8,4,depth-1);
 if(depth==1){U cpu=rd(h,K(802f5ac),thread+0x1a0,8);if(rd(h,K(802f5b0),cpu+0x44,1)&4)stop(h,4,K(815e44c),K(815e44c),0);}
 h->r->value=zone;
}
static void permanent_allocate(H*h,const U x[31]){
 U zone=x[0],alignment=x[2],size=(x[1]+alignment)&~alignment;h->r->zone=zone;
 U thread=mrs(h,K(8085170),UINT64_C(0xd538d099)),depth=rd(h,K(8085174),thread+0x1a8,4);wr(h,K(808517c),thread+0x1a8,4,depth+1);
 U old=atomic_add(h,K(8085184),UINT64_C(0xb8a80108),zone+0x80,0x1000000);
 if((uint8_t)(old>>16)!=(uint8_t)(old>>24)){(void)call(h,K(808533c),K(802f0f0),zone+0x80,old>>24,3);stop(h,4,K(8085340),K(8085340),0);}
 U head=rd(h,K(80851b0),zone+0x9c,4);
 if(!head){(void)call(h,K(80851ac),K(808534c),zone,0,3);stop(h,4,K(80851b0),K(80851b0),0);}
 /* No permanent-page stock is present in this ancestor. Keep the first
  * actual metadata read strict for a caller with its own explicit head. */
 U metadata=rd(h,K(80851b8),K(79d3b18),8),node=metadata+head*16;
 U used=rd(h,K(80851c4),node+4,4);(void)size;(void)used;
 stop(h,4,K(80851c8),K(80851c8),0);
}
int typed_data_heap_producer_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,
 const early_map_zone_pauth*p,unsigned profile,service_table_invoke_fn invoke,void*opaque,typed_data_heap_producer_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));H h={.b=b,.r=r,.p=p,.profile=profile,.invoke=invoke,.opaque=opaque,.ret=ret};
 if(setjmp(h.j))return(int)r->status;
 if(entry==K(8731b5c))permanent_constructor(&h,x,sp);
 else if(entry==K(8085140))permanent_allocate(&h,x);
 else stop(&h,4,entry,entry,0);
 r->stop=ret;r->returned=1;return 0;
}



/* The existing independent permanent VA/DRBG implementation is linked as
 * vm_bootstrap/permanent_inventory_readable.c, never as retained output. */
typedef struct {void*context;int(*read)(void*,U,void*,U);int(*write)(void*,U,const void*,U);} SemanticAPI;
extern int permanent_va(SemanticAPI*,U,typed_data_heap_va_result*,U*,U*,U*);
static int semantic_read(void*opaque,U address,void*out,U n){
 H*h=opaque;unsigned char*bytes=out;
 if(address==K(79d3b40)&&n==8){U v=rd(h,K(80859e0),address,8);memcpy(bytes,&v,8);return 0;}
 for(U i=0;i<n;i+=4){unsigned width=(unsigned)(n-i<4?n-i:4);U pc=K(7fc040c);
  if(address==K(79d3b40))pc=K(80859e0);
  U v=rd(h,pc,address+i,width);for(unsigned j=0;j<width;j++)bytes[i+j]=(unsigned char)(v>>(j*8));
 }
 return 0;
}
static int semantic_write(void*opaque,U address,const void*in,U n){
 H*h=opaque;const unsigned char*bytes=in;
 for(U i=0;i<n;i+=4){unsigned width=(unsigned)(n-i<4?n-i:4);U v=0;for(unsigned j=0;j<width;j++)v|=(U)bytes[i+j]<<(8*j);wr(h,K(8137cb4),address+i,width,v);}
 return 0;
}
static void expand_body(H*h,const U x[31],U sp,typed_data_heap_expand_result*r){
 U zone=x[0],thread,context=sp-0xe0,sec=K(79d69ac),v;
 h->r->zone=zone;r->context=context;r->sp=sp;
 if(zone!=ZONE){stop(h,4,K(808534c),K(808534c),0);}
 (void)rd(h,K(80853b0),sec,4);thread=mrs(h,K(80853b4),UINT64_C(0xd538d088));
 wr(h,K(80853b8),context+8,8,thread);wr(h,K(80853b8),context+16,8,0);wr(h,K(80853bc),context,8,0);
 U options=rd(h,K(80853c4),thread+0xc0,2);
 if(options&4)wr(h,K(808540c),context+16,2,0x101);
 (void)rd(h,K(808543c),K(700d928),8);
 v=rd(h,K(8085508),zone+0x3d,1);if(!(v&1))stop(h,4,K(8085510),K(8085510),0);
 v=rd(h,K(8085568),zone+0x20,8);
 if(v){(void)call(h,K(80854fc),K(8030634),zone+0x20,0,1);stop(h,4,K(8085500),K(8085500),0);}
 wr(h,K(80855b4),zone+0x20,8,context);
 v=rd(h,K(8085654),zone+0xa4,4);if(v)stop(h,4,K(8085cc8),K(8085cc8),0);
 (void)rd(h,K(8085668),sec,4);(void)rd(h,K(8085698),zone+0x3c,4);(void)rd(h,K(80856f0),zone+0x38,2);
 v=rd(h,K(802f588),zone+0x82,1);wr(h,K(802f590),zone+0x82,1,v+1);
 thread=mrs(h,K(802f594),UINT64_C(0xd538d088));U depth=rd(h,K(802f598),thread+0x1a8,4);
 if(!depth){(void)call(h,K(802f5c0),K(8736d80),0,0,0);stop(h,4,K(802f5c4),K(802f5c4),0);}
 wr(h,K(802f5a4),thread+0x1a8,4,depth-1);
 if(depth==1){U cpu=rd(h,K(802f5ac),thread+0x1a0,8);if(rd(h,K(802f5b0),cpu+0x44,1)&4)stop(h,4,K(815e44c),K(815e44c),0);}
 (void)rd(h,K(80856f8),zone+0x3c,4);r->prefix_accesses=h->r->reads+h->r->writes;
 SemanticAPI a={h,semantic_read,semantic_write};
 int rc=permanent_va(&a,K(0),&r->placement,&r->first,&r->submap,&r->kma);
 if(rc)stop(h,4,K(80859e0),K(80859e0),0);
 stop(h,4,K(80859e8),K(802dc10),0);
}
int typed_data_heap_expand_reference(const mapper_bus*b,const U x[31],U sp,U ret,unsigned profile,
 service_table_invoke_fn invoke,void*opaque,typed_data_heap_expand_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));H h={.b=b,.r=&r->execution,.profile=profile,.invoke=invoke,.opaque=opaque,.ret=ret};
 if(setjmp(h.j))return(int)r->execution.status;
 expand_body(&h,x,sp,r);return(int)r->execution.status;
}

