/* Public kalloc.c fixed-view parser operations, with target load/store PCs.
 * This source does not fabricate zones, statistics or permanent allocations. */
#include <stdint.h>
typedef uint64_t U;
typedef struct{void*ctx;int(*read)(void*,U,U,unsigned,U*);int(*write)(void*,U,U,unsigned,U);}Environment;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define LD(pc,a,n,v) do{if(!e->read(e->ctx,K(pc),(a),(n),&(v)))return 0;}while(0)
#define ST(pc,a,n,v) do{if(!e->write(e->ctx,K(pc),(a),(n),(v)))return 0;}while(0)
int sep_views(Environment*e,unsigned mode,U*args){
 U value,capacity,count,flags,size,index,buffer;
 if(mode==0){
  ST(872f09c,K(ac14b18),4,(uint32_t)args[0]);
  for(unsigned i=0;i<2048;i++){
   index=0;
   do{LD(872f0bc,K(7014838)+2*index,2,value);index++;}while(value<i*16);
   ST(872f0cc,K(ac14b9c)+i,1,index-1);
  }
  return 1;
 }
 if(mode!=1||args[0]!=1||args[4])return -3;
 LD(872ee64,args[3],8,count);LD(872ee6c,K(ac14b20),8,capacity);
 if(count+(args[2]-args[1])/64>=capacity)return -2;
 for(U view=args[1];view<args[2];view+=64){
  LD(872eef8,view+0x28,4,flags);
  if((flags&0x60)!=0x60)return -2;
  ST(872ef08,view+0x28,4,flags|0x8000);
  if(flags&0x10)continue;
  if(flags&8)return -2;
  LD(872ef14,view+0x2c,4,size);
  LD(872ef20,K(ac14b9c)+(((uint32_t)size+15)>>4),1,index);
  ST(872ef28,view+0x2c,4,(uint32_t)size|index<<24);
  LD(872ef30,K(ac14b10),8,buffer);LD(872ef34,args[3],8,count);
  ST(872ef38,buffer+8*count,8,view);
  LD(872ef3c,args[3],8,count);ST(872ef44,args[3],8,count+1);
 }
 return 1;
}
