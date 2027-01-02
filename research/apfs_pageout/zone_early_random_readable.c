/* Independent digest-init / PE_get_random_seed prefix. No random output. */
#include <stdint.h>
#include <string.h>
typedef uint64_t u64;
typedef struct {void *context;int(*read)(void*,u64,void*,u64);int(*write)(void*,u64,const void*,u64);} services;
typedef struct {u64 pc,address,digest_context,seed_buffer,args,initial_state,state_size,block_size;} result;
#define TRY(x) do{int rc_=(x);if(rc_)return rc_;}while(0)
static int rd(services*s,u64 p,unsigned n,u64*v){uint8_t d[8]={0};*v=0;
 TRY(s->read(s->context,p,d,n));for(unsigned i=0;i<n;++i)*v|=(u64)d[i]<<(8*i);return 0;}
static int wr(services*s,u64 p,unsigned n,u64 v){uint8_t d[8];for(unsigned i=0;i<n;++i)d[i]=(uint8_t)(v>>(8*i));return s->write(s->context,p,d,n);}
int zone_early_random_missing_args(services*s,u64 base,u64 entry_sp,result*r){
 memset(r,0,sizeof(*r));u64 initialized,di=base+0x79d83f0;
 TRY(rd(s,base+0xabea7e0,1,&initialized));if(initialized&1)return -2;
 /* early_random has a 0x120B machine frame. Named live objects stay inside. */
 r->digest_context=entry_sp-0x120+0x30;r->seed_buffer=entry_sp-0x120+0xa0;
 for(unsigned i=0;i<112;i+=8)TRY(wr(s,r->digest_context+i,8,0));
 TRY(rd(s,di+0x28,8,&r->initial_state));TRY(rd(s,di+8,8,&r->state_size));
 if(r->state_size!=32)return -3;
 for(u64 i=0;i<r->state_size;i+=8){u64 v;TRY(rd(s,r->initial_state+i,8,&v));TRY(wr(s,r->digest_context+8+i,8,v));}
 TRY(wr(s,r->digest_context,8,0));
 TRY(rd(s,di+8,8,&r->state_size));TRY(rd(s,di+16,8,&r->block_size));
 TRY(wr(s,r->digest_context+r->state_size+r->block_size+8,4,0));
 for(unsigned i=0;i<64;i+=8)TRY(wr(s,r->seed_buffer+i,8,0));
 TRY(rd(s,base+0x7ad54b0,8,&r->args));r->pc=base+0x8701d58;r->address=r->args+0xb8;
 u64 length;return rd(s,r->address,8,&length);
}
int zone_early_random_args_copy(services*s,u64 base,u64 source,result*r){
 memset(r,0,sizeof(*r));
 /* This readable reference covers the checked missing-source branch. The
  * actual executable slice also contains the full memcpy0x188/publisher;
  * a successful full-source case requires its own readable-path extension. */
 if(source)return -4;
 r->pc=base+0x7fc0a7c;r->address=source;
 u64 v;return rd(s,source,8,&v);
}
