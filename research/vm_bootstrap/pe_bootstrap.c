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
static void short_copy(H*h,U dst,U src,U n){
 if(dst-src<n)halt(h,4,K(7fc0b2c),K(7fc0b2c),0);
 if(n>=64)halt(h,4,K(7fc0a74),K(7fc0a74),0);
 U off=0;
 for(;n-off>=8;off+=8){U v=rd(h,K(7fc0af8),src+off,8);wr(h,K(7fc0afc),dst+off,8,v);}
 for(;off<n;off++){U v=rd(h,K(7fc0b10),src+off,1);wr(h,K(7fc0b14),dst+off,1,v);}
}
static void read_line(H*h,U pc,U a,U v[4]){
 for(unsigned i=0;i<4;i++)v[i]=rd(h,pc+(i/2)*4,a+8*i,8);
}
static void write_line(H*h,U pc,U a,const U v[4]){
 for(unsigned i=0;i<4;i++)wr(h,pc+(i/2)*4,a+8*i,8,v[i]);
}
/* Firmware version can occupy the full 128-byte destination. Preserve the
 * initial unaligned copy, aligned middle and overlapping final 32 bytes. */
static void property_copy(H*h,U dst,U src,U n){
 if(n<64){short_copy(h,dst,src,n);return;}
 if(dst-src<n)halt(h,4,K(7fc0b2c),K(7fc0b2c),0);
 U first[4],current[4],last[4],off=32-(dst&31);
 read_line(h,K(7fc0a7c),src,first);
 read_line(h,K(7fc0a8c),src+off,current);
 write_line(h,K(7fc0a9c),dst,first);
 while(off+64<n){
  write_line(h,K(7fc0aac),dst+off,current);
  off+=32;
  read_line(h,K(7fc0ab8),src+off,current);
 }
 read_line(h,K(7fc0ad0),src+n-32,last);
 write_line(h,K(7fc0ad8),dst+off,current);
 write_line(h,K(7fc0ae4),dst+n-32,last);
}
static U pixel_format(H*h,U dst,U src,U capacity){
 U len=length(h,src),n=len+1;int truncated=n>=capacity;
 if(truncated){if(!capacity)return len;n=capacity-1;}
 short_copy(h,dst,src,n);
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
static U dt_query(H*h,U entry,U x[31],U ret){
 secure_dt_result r;
 x[30]=ret;
 vm_secure_dt_reference(h->b,entry,x,h->sp,ret,h->profile,h->invoke,h->opaque,&r);
 h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
 if(r.status||!r.returned||r.stop!=ret){
  h->r->pending=r.pending;
  halt(h,r.status?r.status:4,r.stop,r.missing,r.width);
 }
 return r.value;
}

/* PE_init_platform after pe_identify_machine: two distinct root searches,
 * with 16- and 32-byte destinations. A missing property leaves its original
 * destination bytes alone. These calls share the caller's actual DT globals. */
static void platform_names(H*h,const U input[31]){
 U x[31];memcpy(x,input,sizeof x);
 U sp=h->sp,result=x[0];
 for(unsigned i=0;i<2;i++){
  U pc=K(8702f64)+i*0x94;
  if(!rd(h,pc,x[21]+0x3f0,4))break;
  U base=rd(h,pc+8,x[22]+0x3d8,8);
  if(!i)x[24]=K(abf8000);
  wr(h,i?K(8703004):K(8702f74),x[24]+0x468,8,base);
  x[0]=K(70afc9f);x[1]=K(70afb1d);x[2]=sp+0x38;
  U resume=i?K(8703020):K(8702f90);
  result=dt_query(h,K(8700834),x,resume);
  if(result!=1)continue;
  x[0]=rd(h,resume+8,sp+0x38,8);
  x[4]=rd(h,resume+12,x[22]+0x3d8,8);
  x[5]=rd(h,resume+16,x[23]+0x3e8,8)-x[4];
  x[1]=i?K(70afb35):K(70afb29);x[2]=sp+0x28;x[3]=sp+0x34;
  result=dt_query(h,K(8700d6c),x,resume+0x2c);
  if(result!=1)continue;
  U n=rd(h,resume+0x34,sp+0x34,4),capacity=i?32:16;
  if(n>capacity)n=capacity;
  x[19]=n;
  wr(h,resume+0x44,sp+0x34,4,n);
  U src=rd(h,resume+0x48,sp+0x28,8);
  U dst=i?K(aba4444):K(aba4434);
  x[20]=dst;
  short_copy(h,dst,src,n);
  result=dst;
  wr(h,resume+0x64,dst+(uint32_t)(n-1),1,0);
 }
 h->r->value=result;
 h->r->stop=K(8703088);
}
/* pe_init.c:465..511. The iPad image queries four properties, with no
 * macOS-only second-stage firmware version lookup. Stop at the epilogue. */
static void platform_chosen(H*h,const U input[31]){
 static const struct {U start,key,dst;unsigned capacity;} fields[]={
  {K(87030a8),K(70afb43),K(7ad549c),4},
  {K(87030f8),K(70afb51),K(aba43b0),128},
  {K(8703158),K(70afb62),K(aba4464),8},
  {K(87031a8),K(70afb71),K(aba446c),4}
 };
 U x[31];memcpy(x,input,sizeof x);
 U sp=h->sp;
 x[0]=0;x[1]=K(70afb3b);x[2]=sp+0x38;
 U result=dt_query(h,K(8700a50),x,K(870309c));
 if(result==1){
  x[19]=rd(h,K(87030a4),sp+0x38,8);
  for(unsigned i=0;i<4;++i){
   U pc=fields[i].start;
   x[4]=rd(h,pc,x[22]+0x3d8,8);
   x[5]=rd(h,pc+4,x[23]+0x3e8,8)-x[4];
   x[0]=x[19];x[1]=fields[i].key;x[2]=sp+0x28;x[3]=sp+0x34;
   result=dt_query(h,K(8700d6c),x,pc+0x24);
   if(result!=1)continue;
   U n=rd(h,pc+0x2c,sp+0x34,4);
   if(n>fields[i].capacity)n=fields[i].capacity;
   if(i!=3)wr(h,pc+0x3c,sp+0x34,4,n);
   U src=rd(h,pc+(i==3?0x3c:0x40),sp+0x28,8);
   U dst=fields[i].dst;
   property_copy(h,dst,src,n);
   if(i==1)wr(h,K(8703154),dst+(uint32_t)(n-1),1,0);
   result=dst;
  }
 }
 h->r->value=result;
 h->r->stop=K(87031f4);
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
 if(!setjmp(h.escape)){
  if(!x)halt(&h,4,entry,entry,0);
  if(profile!=7)halt(&h,3,entry,profile,0);
  if(entry==K(8702e2c))run(&h,x);
  else if(entry==K(8702f64)){h.sp=sp;platform_names(&h,x);}
  else if(entry==K(8703088)){h.sp=sp;platform_chosen(&h,x);}
  else halt(&h,4,entry,entry,0);
 }
 (void)ret;return(int)r->status;
}
