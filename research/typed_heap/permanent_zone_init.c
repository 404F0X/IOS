/* Independent public zone_create_find/defaults prefix. No usable zone fixture. */
#include <stdint.h>
typedef uint64_t U;
typedef struct{void*ctx;int(*read)(void*,U,U,unsigned,U*);int(*write)(void*,U,U,unsigned,U);} Environment;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define LD(pc,a,n,v) do{if(!e->read(e->ctx,K(pc),(a),(n),&(v)))return 0;}while(0)
#define ST(pc,a,n,v) do{if(!e->write(e->ctx,K(pc),(a),(n),(v)))return 0;}while(0)
int permanent_zone_defaults(Environment*e,U thread){
 U preempt,lock,count,flags,self,used,phase;
 LD(808a350,thread+0x1a8,4,preempt);ST(808a358,thread+0x1a8,4,(uint32_t)(preempt+1));
 LD(808a364,K(abe4398),8,lock);if(lock)return -2;
 LD(808a36c,K(abe4398),8,lock);if(lock)return -2;
 ST(808a36c,K(abe4398),8,thread);
 LD(808a37c,K(ab60f06),2,count);if(count)return -2;
 for(unsigned i=0;i<38;i++){
  U zone=K(ab60f40)+0xc0*i;
  ST(808a498,zone+0x84,4,UINT32_MAX);
  LD(808a49c,zone+0x3c,4,flags);ST(808a4a4,zone+0x3c,4,flags|0x400);
  ST(808a4a8,zone+0x80,4,0x144);ST(808a4ac,zone+0x60,4,0x144);
  ST(808a4b0,zone+0x50,8,0);ST(808a4b4,zone+0x48,8,0);ST(808a4b8,zone+0x58,8,zone+0x50);
 }
 ST(808a4dc,K(ab60f06),2,38);
 LD(808a3b4,K(ab61000),8,self);if(self)return -2;
 LD(808a640,K(abe4490),2,used);ST(808a648,K(abe4490),2,(uint16_t)(used+1));
 ST(802fb90,K(abe4398),8,0);LD(802fb98,thread+0x1a8,4,preempt);
 if(preempt<2)return -2;
 ST(802fba4,thread+0x1a8,4,(uint32_t)(preempt-1));
 LD(808a658,K(ab61000),8,self);if(self)return -2;
 LD(808a664,K(7a92e04),4,phase);return -3;
}
