/* New same-Bus MetaClass path: consume produced flags and enter typed alloc. */
#include <stdint.h>
typedef uint64_t U;
typedef struct{void*ctx;int(*read)(void*,U,U,unsigned,U*);int(*write)(void*,U,U,unsigned,U);
 int(*pac)(void*,U,U,U,U*);}Environment;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define LD(pc,a,n,v) do{if(!e->read(e->ctx,K(pc),(a),(n),&(v)))return 0;}while(0)
#define ST(pc,a,n,v) do{if(!e->write(e->ctx,K(pc),(a),(n),(v)))return 0;}while(0)
int constructor(Environment*e,U entry,U object){
 U token,flags,zone;
 if(entry!=K(884b4fc))return -3;
 object=K(ac84580);
 if(!e->pac(e->ctx,K(857d8a4),K(7a90b00),
        (object&UINT64_C(0xffffffffffff))|UINT64_C(0xcda1000000000000),&token))return 0;
 ST(857d8a8,object,8,token);ST(857d8ac,object+0x20,4,0x1a8);ST(857d8ac,object+0x24,4,0);
 ST(857d8b8,object+0x10,8,K(ac84558));
 LD(857d8bc,K(7ae47c8),4,flags);
 /* target TST/CSEL gives 0x8004 for these produced non-VM flags. The
  * typed allocator first consumes view.zone; never synthesize a zone. */
 if(flags&0x10)return -2;
 LD(802711c,K(7ae47a0),8,zone);
 (void)zone;
 return -2;
}
