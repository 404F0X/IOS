/* Target21G93 SIMD init_crc32 in nchinit; public vfs_cache.c:2990..3015. */
#include "vfs_crc_table.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;vfs_crc_table_result*r;vfs_crc_table_state*s;jmp_buf escape;} H;
static void fail(H*h,unsigned status,U pc,U address,unsigned width){
 h->r->status=status;h->r->stop=pc;h->r->missing=address;h->r->width=width;
 h->s->pc=pc;longjmp(h->escape,1);
}
static U get(H*h,U pc,U address){
 U value=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,address,8,&value))fail(h,1,pc,address,8);
 h->r->reads++;return value;
}
static void put(H*h,U pc,U address,U value){
 if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,address,8,value))fail(h,2,pc,address,8);
 h->r->writes++;
}
static uint32_t lane(const vfs_crc_table_state*s,unsigned q,unsigned n){
 return(uint32_t)(s->q[2*q+n/2]>>(32*(n%2)));
}
static void setlane(vfs_crc_table_state*s,unsigned q,unsigned n,uint32_t value){
 unsigned index=2*q+n/2,shift=32*(n%2);U mask=UINT64_C(0xffffffff)<<shift;
 s->q[index]=(s->q[index]&~mask)|((U)value<<shift);
}
int vfs_crc_table_reference(const mapper_bus*b,const vfs_crc_table_state*input,
 vfs_crc_table_result*r,vfs_crc_table_state*out){
 if(!r||!input||!out)return 4;
 memset(r,0,sizeof(*r));*out=*input;H h={.b=b,.r=r,.s=out};
 if(setjmp(h.escape))return(int)r->status;
 if(input->pc!=K(818d464)||input->nzcv>15)fail(&h,4,input->pc,input->pc,0);
 U*x=out->x;x[8]=0;x[9]=K(ab82970);x[10]=K(ab82980);
 put(&h,K(818d478),x[9],0);put(&h,K(818d478),x[9]+8,x[9]);
 put(&h,K(818d47c),x[10],0);put(&h,K(818d47c),x[10]+8,x[10]);
 x[9]=K(700e000);
 out->q[0]=get(&h,K(818d484),x[9]+0xd80);
 out->q[1]=get(&h,K(818d484),x[9]+0xd88);
 x[9]=UINT64_C(0x04c11db7);
 for(unsigned n=0;n<4;n++){
  setlane(out,1,n,(uint32_t)x[9]);setlane(out,2,n,0x80);setlane(out,3,n,4);
 }
 x[9]=K(abec3d8);
 do{
  /* SHL25, EOR, AND, CMEQ, BIF: first of the eight polynomial bits. */
  for(unsigned n=0;n<4;n++)setlane(out,4,n,lane(out,0,n)<<25);
  for(unsigned n=0;n<4;n++)setlane(out,5,n,lane(out,4,n)^lane(out,1,n));
  for(unsigned n=0;n<4;n++)setlane(out,6,n,lane(out,0,n)&lane(out,2,n));
  for(unsigned n=0;n<4;n++)setlane(out,6,n,lane(out,6,n)==0?UINT32_MAX:0);
  for(unsigned n=0;n<4;n++){
   uint32_t mask=lane(out,6,n);
   setlane(out,4,n,(lane(out,4,n)&mask)|(lane(out,5,n)&~mask));
  }
  /* Seven unrolled SHL/CMLT/EOR/BSL groups, preserving final SIMD lanes.
   * Their differing CMLT/EOR order has no intervening Bus access. */
  for(unsigned bit=1;bit<8;bit++){
   for(unsigned n=0;n<4;n++){
    uint32_t old=lane(out,4,n),shifted=old<<1,polynomial=shifted^lane(out,1,n);
    setlane(out,5,n,shifted);setlane(out,6,n,polynomial);
    setlane(out,4,n,(old&UINT32_C(0x80000000))?polynomial:shifted);
   }
  }
  put(&h,K(818d528),x[9]+x[8],out->q[8]);
  put(&h,K(818d528),x[9]+x[8]+8,out->q[9]);
  for(unsigned n=0;n<4;n++)setlane(out,0,n,lane(out,0,n)+lane(out,3,n));
  x[8]+=16;
  U difference=x[8]-0x400;
  out->nzcv=((difference>>63)<<3)|((difference==0)<<2)|((x[8]>=0x400)<<1);
  r->iterations++;r->items+=4;
 }while(x[8]!=0x400);
 out->pc=K(818d53c);r->stop=out->pc;r->reached_boundary=1;return 0;
}
