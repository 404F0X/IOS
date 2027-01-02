/* VAR data-only ingestion from public kalloc.c, at actual target PCs.
 * The data-heap header is runtime input; no zero heap or stats is supplied. */
#include <stdint.h>
typedef uint64_t U;
typedef struct{void*ctx;int(*read)(void*,U,U,unsigned,U*);int(*write)(void*,U,U,unsigned,U);}Environment;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define LD(pc,a,n,v) do{if(!e->read(e->ctx,K(pc),(a),(n),&(v)))return 0;}while(0)
#define ST(pc,a,n,v) do{if(!e->write(e->ctx,K(pc),(a),(n),(v)))return 0;}while(0)
int ane_variable(Environment*e,const U*args,U incoming_sp){
 U count,capacity,flags,view=args[1],zone_start,options,next,sp=incoming_sp-0x90;
 if(args[0]!=2||args[4])return -3;
 LD(872ee64,args[3],8,count);LD(872ee6c,K(ac14b20),8,capacity);
 if(count+(args[2]-view)/0x50>=capacity)return -2;
 ST(872eea4,sp+0x20,8,sp+0x30);
 for(;view<args[2];view+=0x50){
  LD(872ef88,view+0x48,4,flags);
  if((flags&0x60)!=0x60)return -2;
  ST(872ef9c,view+0x48,4,flags|0x8000);
  if(flags&0x10)continue;
  if(!(flags&8))return -3;
  ST(872efdc,sp+0x28,8,view);
  U end;LD(872efe4,sp+0x20,8,end);
  if(sp+0x28>=end)return -3;
  LD(872d9e0,sp+0x28,8,view);
  LD(872d9e4,K(79d74b0),2,zone_start);
  ST(872d9e8,view+0x20,2,zone_start);
  LD(872d9ec,view+0x48,4,flags);
  if(flags&0x4000)return -3;
  if(flags&2)return -3;
  LD(872da28,K(79d1a18),1,options);
  if((options&1)&&(flags&1))return -3;
  LD(872da54,K(79d74c0),8,next);
  ST(872da58,view+0x18,8,next);
  ST(872da5c,K(79d74c0),8,view);
 }
 return 1;
}

/* Runtime consumer of a fully ingested data-only view. The real heap zone start
 * and later allocator inventories stay caller-owned runtime dependencies. */
int ane_variable_consumer(Environment*e,U tagged_view){
 U view=tagged_view&~UINT64_C(1),flags,stats,heap,start,heap_zone_start;
 if(!(tagged_view&1))return -3;
 LD(8026c88,view+0x48,4,flags);
 heap=(flags&0x8000)?K(79d6988):K(7a93b10);
 if(flags&8)heap=K(7ad5e60);
 LD(8026cb4,view+8,8,stats);
 LD(8026cbc,view+0x20,2,start);
 LD(8026cc0,heap+0x16,2,heap_zone_start);
 (void)stats;(void)start;(void)heap_zone_start;return -3;
}
