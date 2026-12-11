/* Readable continuation from the retained strlen call, followed by the real
   name copy and the lock-group startup-phase read. No queue is fabricated. */
#include <stdint.h>
typedef uint64_t U;
typedef struct {void*ctx;int(*read)(void*,U,U,unsigned,U*);
 int(*write)(void*,U,U,unsigned,U);int(*auth)(void*,U,unsigned,U,U,U*);
 int(*call)(void*,U,U,unsigned,const U*,U*);} Environment;
typedef struct {U x0,stop_pc;} Result;
#define K(x) (0xfffffe0000000000ULL+0x##x)
#define LOAD(pc,a,n,v) do{r->stop_pc=K(pc);if(!e->read(e->ctx,K(pc),a,n,&v))return 0;}while(0)
#define STORE(pc,a,n,v) do{r->stop_pc=K(pc);if(!e->write(e->ctx,K(pc),a,n,v))return 0;}while(0)
static int vector_read(Environment*e,Result*r,U pc,U a,unsigned char out[16])
{
 U lo,hi;r->stop_pc=pc;
 if(!e->read(e->ctx,pc,a,8,&lo)||!e->read(e->ctx,pc,a+8,8,&hi))return 0;
 for(unsigned n=0;n<8;n++){out[n]=(unsigned char)(lo>>(n*8));out[n+8]=(unsigned char)(hi>>(n*8));}
 return 1;
}

int lock_group_finish(Environment*e,U name,U destination,U limit,Result*r)
{
 unsigned char data[16],indices[16],mask[16];U aligned=name&~15ULL;
 if(!vector_read(e,r,K(7fc68d0),aligned,data))return 0;
 if(!vector_read(e,r,K(7fc68d8),K(7fc6800),indices))return 0;
 if(!vector_read(e,r,K(7fc68e4),K(7fc6810)-(name&15),mask))return 0;
 for(unsigned n=0;n<16;n++)data[n]|=mask[n];
 for(;;){
  unsigned minimum=255;for(unsigned n=0;n<16;n++)if(data[n]<minimum)minimum=data[n];
  if(!minimum)break;
  aligned+=16;if(!vector_read(e,r,K(7fc68f0),aligned,data))return 0;
 }
 unsigned first=255;
 for(unsigned n=0;n<16;n++){
  unsigned v=(data[n]?255:0)|indices[n];if(v<first)first=v;
 }
 U length=aligned-name+first;
 U count=length+1;int truncated=count>=limit;
 if(truncated)count=limit?limit-1:0;
 if(!truncated||limit){
  /* This continuation's actual 6-byte path is memcpy's forward byte loop.
     Other lengths/routes are left at their real copy entry. */
  if(count>=8||(destination-name)<count){r->stop_pc=K(7fc0a50);return 2;}
  for(U n=0;n<count;n++){
   U value;LOAD(7fc0b10,name+n,1,value);STORE(7fc0b14,destination+n,1,value);
  }
  if(truncated)STORE(812602c,destination+count,1,0);
 }
 U phase;LOAD(802b620,K(7a92e04),4,phase);
 /* Later registry/lock behavior requires this actual runtime phase. */
 (void)phase;r->x0=length;r->stop_pc=K(802b624);return 2;
}
