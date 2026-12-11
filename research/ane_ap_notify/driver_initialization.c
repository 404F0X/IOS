/* Independent readable model for the actual new provider constructor and
 * start's real safeMetaCast -> +1f0 store component. */
#include <stdint.h>
typedef uint64_t U;
typedef struct {void*ctx;int(*read)(void*,U,U,unsigned,U*);
 int(*write)(void*,U,U,unsigned,U);int(*arch)(void*,U,U,U,U*);} Env;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define RD(pc,a,n,v) do{if(!e->read(e->ctx,K(pc),(a),(n),&(v)))return 0;}while(0)
#define ST(pc,a,n,v) do{if(!e->write(e->ctx,K(pc),(a),(n),(v)))return 0;}while(0)
#define ARCH(pc,a,b,v) do{if(!e->arch(e->ctx,K(pc),(a),(b),&(v)))return 0;}while(0)
#define MOD(a,d) (((a)&UINT64_C(0xffffffffffff))|((U)(d)<<48))
int ane_provider_construct(Env*e,U object){
 U signed_vptr,count;
 ST(86194cc,object+8,4,1);
 ARCH(86194e4,K(7ad4058),MOD(object,0xcda1),signed_vptr);
 ST(86194e8,object,8,signed_vptr);
 ARCH(88b09b8,K(7b3ed90),MOD(object,0xcda1),signed_vptr);
 ST(88b09bc,object,8,signed_vptr);
 RD(857ee38,K(ac85c6c),4,count);ST(857ee38,K(ac85c6c),4,(uint32_t)(count+1));
 return count?1:-2; /* first-instance parent is not provided in this ABI */
}
int ane_publish_provider(Env*e,U driver,U provider){
 U base,method,checked,expected,raw,table,slot;
 RD(8eb311c,K(7c26e38),8,base);RD(8eb3124,base+0x2c0,8,method);
 ARCH(8eb3138,method,MOD(base+0x2c0,0x3c68),checked);
 if(checked!=K(860acfc))return -3; /* actual complete IOService::start returns1 */
 RD(8eb3148,K(7c26dc8),8,expected);RD(8eb314c,expected,8,expected);
 if(provider){
  RD(857da30,provider,8,raw);ARCH(857da3c,raw,MOD(provider,0xcda1),table);
  RD(857da40,table+0x38,8,slot);ARCH(857da54,slot,MOD(table+0x38,0xfffc),checked);
  if(checked!=K(88b08ac))return -4;
  /* Original bound getMetaClass returns this exact class metadata. */
  if(expected!=K(ac85c48))return -5;
 }
 ST(8eb3158,driver+0x1f0,8,provider);
 if(!provider)return -6;
 /* Actual subsequent initializer prefix reaches a live guard read. */
 RD(8eb133c,K(7c26e40),8,raw);RD(8eb1340,raw,8,checked);
 return -7;
}
