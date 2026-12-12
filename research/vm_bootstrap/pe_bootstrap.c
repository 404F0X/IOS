/* Target21G93 PE_init_platform fresh prefix; source pe_init.c:406..438.
 * The target publishes its own PE and DT fields through the caller's Bus. */
#include "pe_bootstrap.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define PE K(7ad54c8)
typedef struct {const mapper_bus*b;pe_bootstrap_result*r;U sp;unsigned profile;
 service_table_invoke_fn invoke;void*opaque;jmp_buf escape;} H;
static void halt(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->escape,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;}
static void wr(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);h->r->writes++;}
static void pending(H*h,U pc,U target,U arg){
 h->r->pending=(service_table_call){.pc=pc,.target=target,.arguments={arg},.defined_argument_mask=1,.return_pc=pc+4};
 service_table_callee_result r={.status=4,.stop=target,.missing=target};if(h->invoke)h->invoke(h->opaque,&h->r->pending,&r);
 if(r.status||!r.returned)halt(h,r.status?r.status:4,r.stop?r.stop:target,r.missing,r.width);
 halt(h,4,pc+4,pc+4,0);
}
/* Original vector strlen: immutable lane-index and prefix-mask loads keep
 * their real PCs, and the source is read from Bus instead of a host literal. */
static U length(H*h,U src){
 U aligned=src&~UINT64_C(15),v;unsigned char data[16],indices[16],mask[16];
 for(unsigned j=0;j<2;j++){v=rd(h,K(7fc68d0),aligned+j*8,8);for(unsigned z=0;z<8;z++)data[j*8+z]=(unsigned char)(v>>(8*z));}
 for(unsigned j=0;j<2;j++){v=rd(h,K(7fc68d8),K(7fc6800)+j*8,8);for(unsigned z=0;z<8;z++)indices[j*8+z]=(unsigned char)(v>>(8*z));}
 for(unsigned j=0;j<2;j++){v=rd(h,K(7fc68e4),K(7fc6810)-(src&15)+j*8,8);for(unsigned z=0;z<8;z++)mask[j*8+z]=(unsigned char)(v>>(8*z));}
 for(unsigned j=0;j<16;j++)data[j]|=mask[j];
 for(;;){unsigned best=255;for(unsigned j=0;j<16;j++){unsigned a=(data[j]?255:0)|indices[j];if(a<best)best=a;}
  if(best!=255)return aligned-src+best;
  aligned+=16;for(unsigned j=0;j<2;j++){v=rd(h,K(7fc68f0),aligned+j*8,8);for(unsigned z=0;z<8;z++)data[j*8+z]=(unsigned char)(v>>(8*z));}}
}
/* Real strlcpy -> short nonoverlapping memcpy path. The immutable target
 * pixel-format string takes25 bytes; larger/overlap branches retain bounds. */
static U pixel_format(H*h,U dst,U src,U capacity){
 U len=length(h,src),n=len+1;int truncated=n>=capacity;
 if(truncated){if(!capacity)return len;n=capacity-1;}
 if(dst-src<n)halt(h,4,K(7fc0b2c),K(7fc0b2c),0);
 if(n>=64)halt(h,4,K(7fc0a74),K(7fc0a74),0);
 U off=0;
 for(;n-off>=8;off+=8){U v=rd(h,K(7fc0af8),src+off,8);wr(h,K(7fc0afc),dst+off,8,v);}
 for(;off<n;off++){U v=rd(h,K(7fc0b10),src+off,1);wr(h,K(7fc0b14),dst+off,1,v);}
 if(truncated)wr(h,K(812602c),dst+capacity-1,1,0);
 return len;
}
static void initialize_dt(H*h,U value){
 U x[31]={0};x[0]=value;secure_dt_result r;
 vm_secure_dt_reference(h->b,K(8702f1c),x,h->sp,K(8702f60),h->profile,h->invoke,h->opaque,&r);
 h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
 if(r.status||!r.returned||r.stop!=K(8702f60)){h->r->pending=r.pending;halt(h,r.status?r.status:4,r.stop,r.missing,r.width);}
 h->r->value=r.value;h->r->stop=K(8702f60);h->r->reached_dt=1;
}
static void run(H*h,const U x[31]){
 U args=x[1],value=x[0];
 if(!rd(h,K(8702e60),PE,4)){
  wr(h,K(8702e9c),K(7ad54b8),4,2);wr(h,K(8702eac),PE,4,1);wr(h,K(8702eb0),PE+0xa0,8,args);
  U v=rd(h,K(8702eb4),args+0x60,8);wr(h,K(8702eb8),PE+0x98,8,v);
  v=rd(h,K(8702ebc),args+0x68,4);wr(h,K(8702ec0),PE+0xa8,8,v);
  v=rd(h,K(8702ec4),args+0x28,8);wr(h,K(8702ec8),PE+8,8,v);
  U lo=rd(h,K(8702ecc),args+0x38,8),hi=rd(h,K(8702ecc),args+0x40,8);
  wr(h,K(8702ed0),PE+0x10,8,lo);wr(h,K(8702ed0),PE+0x18,8,hi);
  lo=rd(h,K(8702ed4),args+0x48,8);hi=rd(h,K(8702ed4),args+0x50,8);
  wr(h,K(8702edc),PE+0x20,8,lo);wr(h,K(8702edc),PE+0x28,8,hi&0xff);
  uint32_t rotation=(uint32_t)((hi>>8)&0xffffff)+(uint32_t)(hi>>24);
  wr(h,K(8702eec),PE+0x88,1,rotation&3);
  v=rd(h,K(8702ef0),args+0x52,1);wr(h,K(8702ef8),PE+0x89,1,v+1);
  v=rd(h,K(8702efc),args+0x30,8);wr(h,K(8702f00),PE+0x30,8,v);
  value=pixel_format(h,PE+0x38,K(70afb04),0x40);
 }
 if((uint32_t)x[0])pending(h,K(8702e70),K(87026c4),args);
 initialize_dt(h,value);
}
int vm_pe_bootstrap_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,pe_bootstrap_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));H h={.b=b,.r=r,.sp=sp-0x80,.profile=profile,.invoke=invoke,.opaque=opaque};
 if(!setjmp(h.escape)){if(!x||entry!=K(8702e2c))halt(&h,4,entry,entry,0);if(profile!=7)halt(&h,3,entry,profile,0);run(&h,x);}
 (void)ret;return(int)r->status;
}
