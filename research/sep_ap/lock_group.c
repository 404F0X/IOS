#include <stdint.h>
typedef uint64_t U;
typedef struct {void*ctx;int(*read)(void*,U,U,unsigned,U*);
 int(*write)(void*,U,U,unsigned,U);int(*auth)(void*,U,unsigned,U,U,U*);
 int(*call)(void*,U,U,unsigned,const U*,U*);} Environment;
typedef struct {U x0,stop_pc;} Result;
#define K(x) (0xfffffe0000000000ULL+0x##x)
#define LOAD(pc,a,n,v) do{r->stop_pc=K(pc);if(!e->read(e->ctx,K(pc),a,n,&v))return 0;}while(0)
#define STORE(pc,a,n,v) do{r->stop_pc=K(pc);if(!e->write(e->ctx,K(pc),a,n,v))return 0;}while(0)

int sep_iolib_group_prefix(Environment*e,Result*r)
{
 U guard,pair_low;
 LOAD(85ebfd0,K(abf7a00),1,guard);
 if(guard&1){r->stop_pc=K(85ec124);return 2;}
 /* Preserve the actual LDP's single 16-byte read/fault extent. No value
    from the pair is consumed by this strict prefix after that point. */
 LOAD(802760c,K(7ad6f20),16,pair_low);
 (void)pair_low;r->stop_pc=K(8027610);return 2;
}

int sep_group_init_prefix(Environment*e,U group,U name,U flags,Result*r)
{
 (void)flags;
 STORE(802b5ec,group+0x54,4,0);
 const U pcs[]={K(802b5f4),K(802b5f8),K(802b5fc),K(802b600),K(802b604)};
 const U offsets[]={0x44,0x34,0x24,0x14,4};
 for(unsigned i=0;i<5;i++){
  r->stop_pc=pcs[i];
  if(!e->write(e->ctx,pcs[i],group+offsets[i],8,0))return 0;
  if(!e->write(e->ctx,pcs[i],group+offsets[i]+8,8,0))return 0;
 }
 STORE(802b610,group,4,1);
 U args[]={name},ignored;r->stop_pc=K(8125ff0);
 if(!e->call(e->ctx,r->stop_pc,K(7fc68c0),1,args,&ignored))return 0;
 r->stop_pc=K(8125ff4);return 2;
}
