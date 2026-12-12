/* 21G93 strncmp7FC6950 and getsectbynamefromheader_64@85CF034.
 * Structured scalar/vector comparison and Mach-O record traversal. Every
 * Bus operation carries the original instruction PC; vector loads are
 * exposed as two ordered eight-byte beats. No native allocation or callee
 * result is supplied by this module. */
#include "macho_query.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;macho_query_result*r;unsigned profile;jmp_buf fault;} H;
static void stop(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;}
static void wr(H*h,U pc,U a,U v){if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,8,v))stop(h,2,pc,a,8);h->r->writes++;}
static void pair_save(H*h,U pc,U a,U first,U second){wr(h,pc,a,first);wr(h,pc,a+8,second);}
static void pair_load(H*h,U pc,U a){(void)rd(h,pc,a,8);(void)rd(h,pc,a+8,8);}
static void prologue(H*h,U pc){if(!(h->profile&4))stop(h,3,pc,UINT64_C(0xd503237f),8);}
static void vector_load(H*h,U pc,U a,unsigned char v[16]){for(unsigned j=0;j<16;j+=8){U w=rd(h,pc,a+j,8);for(unsigned k=0;k<8;k++)v[j+k]=(unsigned char)(w>>(k*8));}}
/* CMEQ / AND / UMINV reduce any unequal or zero byte to zero. */
static unsigned vector_compare(H*h,U apc,U bpc,U a,U b,unsigned char v[16]){
 unsigned char av[16],bv[16];unsigned good=1;vector_load(h,apc,a,av);vector_load(h,bpc,b,bv);
 for(unsigned j=0;j<16;j++){v[j]=av[j]==bv[j]?av[j]:0;if(!v[j])good=0;}return good;
}
static U vector_difference(H*h,U a,U b,const unsigned char v[16]){
 unsigned char index[16];vector_load(h,K(7fc6a8c),K(7fc6940),index);unsigned lowest=255;
 for(unsigned j=0;j<16;j++){unsigned q=(v[j]?255:0)|index[j];if(q<lowest)lowest=q;}
 U offset=(U)lowest-16;U av=rd(h,K(7fc6aa0),a+offset,1),bv=rd(h,K(7fc6aa4),b+offset,1);return av-bv;
}
static U compare(H*h,U a,U b,U n,U sp,U fp,U lr){
 unsigned char v[16];U value=0,epilogue=K(7fc698c);prologue(h,K(7fc6950));sp-=16;pair_save(h,K(7fc6954),sp,fp,lr);
 if(!n)goto done;
 while(a&15){
  U av=rd(h,K(7fc696c),a,1);a++;U bv=rd(h,K(7fc6970),b,1);b++;value=av-bv;
  if(value||!av)goto done;
  if(!--n)goto done;
 }
 if(b&15){
  U gap=(-b)&0xff0;
  for(;;){
   if(gap){
    if(n<=gap)break;
    U remaining=n-gap;
    do{unsigned good=vector_compare(h,K(7fc69bc),K(7fc69c0),a,b,v);a+=16;b+=16;if(!good)goto difference;gap-=16;}while(gap);
    n=remaining;
   }
   do{
    U av=rd(h,K(7fc69e4),a,1);a++;U bv=rd(h,K(7fc69e8),b,1);b++;value=av-bv;
    if(value||!av)goto done;
  if(!--n)goto done;
   }while(a&15);
   gap=0xff0;
  }
 }
 if(n<16){
  epilogue=K(7fc6ad4);
  do{U av=rd(h,K(7fc6ab4),a,1);a++;U bv=rd(h,K(7fc6ab8),b,1);b++;value=av-bv;if(value||!av)goto done;}while(--n);
  goto done;
 }
 {
  U remaining=n-16,end_a=a+remaining,end_b=b+remaining;
  for(;;){unsigned good=vector_compare(h,K(7fc6a30),K(7fc6a34),a,b,v);a+=16;b+=16;if(!good)goto difference;if(remaining<=16)break;remaining-=16;}
  a=end_a;b=end_b;unsigned good=vector_compare(h,K(7fc6a5c),K(7fc6a60),a,b,v);a+=16;b+=16;
  if(!good)goto difference;
  value=0;epilogue=K(7fc6a7c);goto done;
 }
 difference:value=vector_difference(h,a,b,v);epilogue=K(7fc6aac);
 done:pair_load(h,epilogue,sp);return value;
}
static U lookup(H*h,const U x[31],U sp){
 prologue(h,K(85cf034));sp-=0x50;
 pair_save(h,K(85cf038),sp,x[26],x[25]);pair_save(h,K(85cf03c),sp+0x10,x[24],x[23]);
 pair_save(h,K(85cf040),sp+0x20,x[22],x[21]);pair_save(h,K(85cf044),sp+0x30,x[20],x[19]);pair_save(h,K(85cf048),sp+0x40,x[29],x[30]);
 U header=x[0],segment=x[1],section=x[2],answer=0,count=rd(h,K(85cf050),header+0x10,4);
 if(count){
  U command=header+0x20,which=0;
  for(;;){
   if(rd(h,K(85cf088),command,4)==0x19){
    U same=compare(h,command+8,segment,16,sp,sp+0x40,K(85cf0a4));
    if(!(uint32_t)same||rd(h,K(85cf0a8),header+0xc,4)==1){
     U sections=rd(h,K(85cf0b4),command+0x40,4);
     if(sections){
      U record=command+0x48,index=0;
      for(;;){
       same=compare(h,record,section,16,sp,sp+0x40,K(85cf0ec));
       if(!(uint32_t)same){
        same=compare(h,record+0x10,segment,16,sp,sp+0x40,K(85cf100));
        if(!(uint32_t)same&&record){answer=record;goto done;}
       }
       record+=0x50;index++;sections=rd(h,K(85cf0d0),command+0x40,4);if(index>=sections)break;
      }
     }
    }
   }
   command+=rd(h,K(85cf070),command+4,4);which++;count=rd(h,K(85cf07c),header+0x10,4);if(which>=count)break;
  }
 }
 done:pair_load(h,K(85cf114),sp+0x40);pair_load(h,K(85cf118),sp+0x30);pair_load(h,K(85cf11c),sp+0x20);pair_load(h,K(85cf120),sp+0x10);pair_load(h,K(85cf124),sp);return answer;
}
int vm_macho_query_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,macho_query_result*r){
 (void)invoke;(void)opaque;memset(r,0,sizeof(*r));H h={.b=b,.r=r,.profile=profile};if(setjmp(h.fault))return (int)r->status;
 if(entry==K(7fc6950))r->value=compare(&h,x[0],x[1],x[2],sp,x[29],x[30]);
 else if(entry==K(85cf034))r->value=lookup(&h,x,sp);
 else stop(&h,4,entry,entry,0);
 r->stop=ret;r->returned=1;return 0;
}
