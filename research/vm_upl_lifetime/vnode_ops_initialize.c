#include "vnode_ops_initialize.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;vnode_ops_initialize_result*r;jmp_buf j;} S;
static void stop(S*s,unsigned c,U pc,U a,unsigned n){s->r->status=c;s->r->stop=pc;s->r->missing=a;s->r->width=n;longjmp(s->j,1);}
static U get(S*s,U pc,U a,unsigned n){U v=0;if(!s->b||!s->b->read||!s->b->read(s->b->opaque,pc,a,n,&v))stop(s,1,pc,a,n);s->r->reads++;return n==8?v:v&((UINT64_C(1)<<(8*n))-1);}
static void put(S*s,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;if(!s->b||!s->b->write||!s->b->write(s->b->opaque,pc,a,n,v))stop(s,2,pc,a,n);s->r->writes++;}
static U sext(U x){return(U)(int64_t)(int32_t)x;}
static void pending(S*s,U pc,U to,const U a[8],U mask,U ret){s->r->pending=(service_table_call){.pc=pc,.target=to,.return_pc=ret,.defined_argument_mask=mask};memcpy(s->r->pending.arguments,a,8*sizeof(U));stop(s,4,to,to,0);}
static void ordinals(S*s){
 U desc=get(s,K(81983ac),K(ab30740),8),cursor=K(ab30748);
 while(desc){U output=get(s,K(81983bc),desc,8);put(s,K(81983c0),output,8,0);desc=get(s,K(81983c4),cursor,8);cursor+=8;}
 put(s,K(81983d0),K(ab86b50),4,0);
 desc=get(s,K(81983d8),K(ab30a40),8);cursor=K(ab30a48);uint32_t n=0;
 while(desc){
  if(!(get(s,K(81983f8),desc+0x12,1)&1)){
   put(s,K(8198400),desc,4,n);if(desc==K(ab316e8))s->r->pageout_ordinal=n;
   n=(uint32_t)get(s,K(8198404),K(ab86b50),4)+1;put(s,K(819840c),K(ab86b50),4,n);
  }
  desc=get(s,K(81983f0),cursor,8);cursor+=8;
 }
 s->r->numops=n;
}
static void dynamic(S*s,const U*x){
 U base=x[0],vfstab=x[19],vfe=x[21],count=x[22];
 put(s,K(81d0408),vfstab+0x48,8,base);put(s,K(81d040c),vfstab+0x50,4,x[24]);put(s,K(81d0410),vfstab+0x58,8,0);
 if((int32_t)count<1)return;
 U n=sext(get(s,K(81d0420),x[23]+0xb50,4));s->r->numops=n;
 for(U index=0;index<count;index++){
  U arr=get(s,K(81d0440),vfe+0x10,8),desc=get(s,K(81d0448),arr+index*8,8);
  U output=get(s,K(81d044c),desc,8),vector=base+sext((uint32_t)n*(uint32_t)index)*8;
  put(s,K(81d0458),output,8,vector);s->r->vectors++;
  arr=get(s,K(81d045c),vfe+0x10,8);desc=get(s,K(81d0460),arr+index*8,8);
  U ops=get(s,K(81d0464),desc+8,8),op=get(s,K(81d0468),ops,8),offset=0;
  while(op){
   if(!(get(s,K(81d0490),op+0x12,1)&1)){
    U ordinal=sext(get(s,K(81d0498),op,4));
    if(!ordinal&&op!=K(ab37b30)){U a[8]={K(70641d9)};pending(s,K(81d0688),K(872d078),a,1,K(81d068c));}
    U implementation=get(s,K(81d04ac),ops+offset+8,8);
    put(s,K(81d04b0),vector+ordinal*8,8,implementation);s->r->entries++;
    if(op==K(ab316e8)){s->r->pageout_ordinal=ordinal;s->r->pageout_slot=vector+ordinal*8;s->r->pageout_implementation=implementation;}
    arr=get(s,K(81d04b4),vfe+0x10,8);
   }
   desc=get(s,K(81d0478),arr+index*8,8);ops=get(s,K(81d047c),desc+8,8);
   op=get(s,K(81d0484),ops+offset+0x10,8);offset+=0x10;
  }
  output=get(s,K(81d04bc),desc,8);vector=get(s,K(81d04c0),output,8);
  U def=sext(get(s,K(81d04c4),K(ab37b30),4));U implementation=get(s,K(81d04c8),vector+def*8,8);
  if(!implementation){U a[8]={K(7064203)};pending(s,K(81d06a8),K(872d078),a,1,K(81d06ac));}
  for(U j=0;(int64_t)j<(int64_t)n;j++){
   if(!get(s,K(81d04ec),vector+j*8,8)){
    def=sext(get(s,K(81d04f4),K(ab37b30),4));implementation=get(s,K(81d04f8),vector+def*8,8);
    put(s,K(81d04fc),vector+j*8,8,implementation);s->r->defaults++;
   }
  }
 }
 s->r->value=base;
}
static void builtin(S*s){
 U desc=get(s,K(81981b0),K(ab30740),8);if(!desc)return;
 U output=get(s,K(81981f4),desc,8),vector=get(s,K(81981f8),output,8);
 if(vector)stop(s,4,K(8198248),K(8198248),0);
 U bytes=sext(get(s,K(8198200),K(ab86b50),4))<<3;
 if(bytes<=4096){U a[8]={K(ab61000),bytes,7};pending(s,K(8198218),K(8085140),a,7,K(819821c));}
 U map=get(s,K(8198220),K(7ad2798),8),a[8]={map,bytes,7,0x1000141,0xd,0};pending(s,K(8198238),K(80c8148),a,63,K(819823c));
}
int vm_vnode_ops_initialize_reference(const mapper_bus*b,U entry,const U x[31],U ret,vnode_ops_initialize_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));S s={.b=b,.r=r};if(setjmp(s.j))return(int)r->status;
 if(entry==K(81983a8))ordinals(&s);
 else if(entry==K(81d0408))dynamic(&s,x);
 else if(entry==K(8198188))builtin(&s);
 else stop(&s,4,entry,entry,0);
 r->stop=ret;r->returned=1;return 0;
}
