/* H11ANEIn fresh postallocation constructor. Independent readable C: no
 * allocator success, metadata completion, native PAC key, or old Bus RAM. */
#include <stdint.h>
typedef uint64_t U;
typedef struct {void *ctx; int(*read)(void*,U,U,unsigned,U*);
 int(*write)(void*,U,U,unsigned,U); int(*pac)(void*,U,U,U,U*);} Env;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define ST(pc,a,n,v) do {if(!e->write(e->ctx,K(pc),(a),(n),(v)))return 0;} while(0)
static int vp(Env*e,U pc,U store,U object,U table){
 U token;if(!e->pac(e->ctx,pc,table,(object&UINT64_C(0xffffffffffff))|UINT64_C(0xcda1000000000000),&token))return 0;
 return e->write(e->ctx,store,object,8,token);
}
int ane_driver_constructor(Env*e,U entry,U object){
 if(entry==K(8eb1904)){
  U missing;ST(8eb193c,object+0x15c,4,0);ST(8eb1944,object+0xe120,4,0);
  ST(8eb1948,object+0xe118,4,0);
  return e->read(e->ctx,K(8eb194c),object+0x1f0,8,&missing)?-2:0;
 }
 if(entry!=K(8ea2338))return -3;
 ST(86194cc,object+8,4,1);
 if(!vp(e,K(86194e4),K(86194e8),object,K(7ad4058)))return 0;
 if(!vp(e,K(8ea2380),K(8ea2384),object,K(7c26f60)))return 0;
 ST(8ea238c,object+0x3b2a,8,0);ST(8ea2390,object+0x3b32,1,0);
 ST(8ea2394,object+0x3b40,8,0);ST(8ea2398,object+0x3b38,8,0);ST(8ea239c,object+0x3b48,8,0);
 for(U i=0;i<31;i++)ST(8ea23a8,object+0x3b50+i*8,8,0);
 ST(8ea23b4,object+0x3c80,1,0);
 for(U i=0;i<15;i++)ST(8ea23c0,object+0x3c81+i,1,0);
 /* Actual instanceConstructed: LDADD then propagate first-instance only. */
 U meta=K(acb9e08);
 for(;;){U previous;
  if(!e->read(e->ctx,K(857ee38),meta+0x24,4,&previous))return 0;
  ST(857ee38,meta+0x24,4,(uint32_t)(previous+1));
  if(previous)break;
  if(!e->read(e->ctx,K(857ee40),meta+0x10,8,&meta))return 0;
  if(!meta)break;
 }
 return 1;
}
