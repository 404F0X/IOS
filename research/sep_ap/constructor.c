/* Actual non-allocating constructor chain, plus explicit allocator-return
 * continuation and cold static metaclass prefix. Every vptr uses PACDA
 * through the caller's architecture; no successful vptr bytes are inputs. */
#include <stdint.h>
typedef uint64_t U;
typedef struct{void*ctx;int(*read)(void*,U,U,unsigned,U*);int(*write)(void*,U,U,unsigned,U);
 int(*pac)(void*,U,U,U,U*);}Environment;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define ST(pc,a,n,v) do{if(!e->write(e->ctx,K(pc),(a),(n),(v)))return 0;}while(0)
static int vptr(Environment*e,U pc,U store,U object,U table){
 U token;if(!e->pac(e->ctx,pc,table,(object&UINT64_C(0xffffffffffff))|UINT64_C(0xcda1000000000000),&token))return 0;
 return e->write(e->ctx,store,object,8,token);
}
#define VP(pc,st,table) do{if(!vptr(e,K(pc),K(st),object,K(table)))return 0;}while(0)
static int inherited(Environment*e,U object){
 ST(86194cc,object+8,4,1);VP(86194e4,86194e8,7ad4058);
 VP(a143af4,a143af8,7e98b18);
 VP(8851334,8851338,7b1e430);ST(885133c,object+0x90,8,0);ST(8851340,object+0x98,4,0);
 VP(884cb14,884cb18,7b1cf38);ST(884cb1c,object+0x133,1,0);
 VP(8849f94,8849f98,7b1ad28);ST(8849f9c,object+0x178,4,0);ST(8849fa0,object+0x190,8,0);
 ST(8849fa4,object+0x198,2,0);ST(8849fa8,object+0x19c,4,0);ST(8849fac,object+0x1a0,8,0);
 return 1;
}
int constructor(Environment*e,U entry,U object){
 U value;
 if(entry==K(884b198)){
  if(!inherited(e,object))return 0;
  VP(884b1bc,884b1c0,7b1b4b8);return 1;
 }
 if(entry==K(884b2b0)){
  if(!inherited(e,object))return 0;
  VP(884b2d8,884b2dc,7b1b4b8);
  /* First read of actual LDADD. The metaclass was not initialized by any
   * instance constructor, so missing count storage remains a dependency. */
  if(!e->read(e->ctx,K(857ee38),K(ac845a4),4,&value))return 0;
  return -2;
 }
 if(entry==K(884b4fc)){
  object=K(ac84580);VP(857d8a4,857d8a8,7a90b00);
  ST(857d8ac,object+0x20,4,0x1a8);ST(857d8ac,object+0x24,4,0);
  ST(857d8b8,object+0x10,8,K(ac84558));
  if(!e->read(e->ctx,K(857d8bc),K(7ae47c8),4,&value))return 0;
  return -2;
 }
 return -3;
}
