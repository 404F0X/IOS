/* Target21G93 prng_random.c: real bool-gen/KISS, plus independent semantic
 * SHA256/HMAC-DRBG producer. No random return, generator seed or cache is an
 * allocator input. Crypto helpers are reused code, never retained RAM. */
#include "early_map_prng.h"
#include <setjmp.h>
#include <string.h>
#define zone_random_loader early_prng_unused_loader
#define zone_random_publish early_prng_unused_publish
#define zone_random_consume early_prng_unused_consume
#define zone_random_reference early_prng_unused_reference
#include "../apfs_pageout/zone_random_seed_readable.c"
#undef zone_random_loader
#undef zone_random_publish
#undef zone_random_consume
#undef zone_random_reference
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;early_prng_result*r;unsigned profile;service_table_invoke_fn invoke;void*opaque;jmp_buf j;} State;
static void stop(State*s,unsigned status,U pc,U address,U n){s->r->status=status;s->r->stop=pc;s->r->missing=address;s->r->width=n;longjmp(s->j,1);}
static U get(State*s,U pc,U a,unsigned n){U v=0;if(!s->b||!s->b->read||!s->b->read(s->b->opaque,pc,a,n,&v))stop(s,1,pc,a,n);s->r->reads++;return n==8?v:v&((UINT64_C(1)<<(8*n))-1);}
static void put(State*s,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;if(!s->b||!s->b->write||!s->b->write(s->b->opaque,pc,a,n,v))stop(s,2,pc,a,n);s->r->writes++;}
static U action(State*s,unsigned kind,U pc,U value){U out=0;if(!s->b||!s->b->action||!s->b->action(s->b->opaque,kind,pc,value,&out))stop(s,3,pc,value,0);s->r->actions++;return out;}
static U invoke(State*s,U pc,U target,const U*x,unsigned mask,U ret){
 s->r->pending=(service_table_call){.pc=pc,.target=target,.return_pc=ret,.defined_argument_mask=mask};memcpy(s->r->pending.arguments,x,4*sizeof(U));
 service_table_callee_result r={0};
 if(!s->invoke||!s->invoke(s->opaque,&s->r->pending,&r)||!r.returned)stop(s,r.status?r.status:4,r.stop?r.stop:target,r.missing?r.missing:target,r.width);
 memset(&s->r->pending,0,sizeof(s->r->pending));return r.value;
}
static void unlocked(State*s,U lock){
 put(s,K(802fb90),lock,8,0);U thread=action(s,8,K(802fb94),UINT64_C(0xd538d088));
 U pre=get(s,K(802fb98),thread+0x1a8,4);if(!pre)stop(s,4,K(802fbc0),K(8736d80),0);
 put(s,K(802fba4),thread+0x1a8,4,pre-1);
 if(pre==1){U cpu=get(s,K(802fbac),thread+0x1a0,8),flags=get(s,K(802fbb0),cpu+0x44,1);if(flags&4)stop(s,4,K(802fbcc),K(815e44c),0);}
}
static U bits(State*s,U bg,U buffer,uint32_t count,uint32_t nbits){
 s->r->generator=bg;s->r->buffer=buffer;if(!nbits)return 0;
 U thread=action(s,8,K(8138d58),UINT64_C(0xd538d097));uint32_t index=0,result=0;
 for(uint32_t bitct=0;bitct<nbits;bitct++){
  while(index<count){U v=get(s,K(8138da8),buffer+(U)index*4,4);if(v)break;index++;}
  if(index==count){
   uint32_t pre=(uint32_t)get(s,K(8138dcc),thread+0x1a8,4);put(s,K(8138dd4),thread+0x1a8,4,pre+1);
   U lock=get(s,K(8138dd8),bg+0x18,8);
   if(lock)stop(s,3,K(8138e4c),UINT64_C(0xd503205f),0);
   if(s->profile!=1)stop(s,3,K(8138de0),UINT64_C(0xc8e87ed7),0);
   U old=get(s,K(8138de0),bg+0x18,8);if(!old)put(s,K(8138de0),bg+0x18,8,thread);
   if(old)stop(s,4,K(8138e5c),K(802f9cc),0);
   for(uint32_t j=0;j<count;j++){
    uint32_t z=(uint32_t)get(s,K(8138dfc),bg+8,4),w=(uint32_t)get(s,K(8138dfc),bg+12,4);
    uint32_t carry=(uint32_t)get(s,K(8138e00),bg+16,4),t=z+w+carry;
    uint32_t x=(uint32_t)get(s,K(8138e10),bg,4),y=(uint32_t)get(s,K(8138e10),bg+4,4);
    y^=y<<5;y^=y>>7;y^=y<<22;
    put(s,K(8138e24),bg+4,4,y);put(s,K(8138e24),bg+8,4,w);
    put(s,K(8138e28),bg+12,4,t&UINT32_C(0x7fffffff));put(s,K(8138e28),bg+16,4,t>>31);
    x+=UINT32_C(1411392427);put(s,K(8138e30),bg,4,x);
    put(s,K(8138e3c),buffer+(U)j*4,4,x+y+(t&UINT32_C(0x7fffffff)));s->r->generated_words++;
   }
   unlocked(s,bg+0x18);index=0;
  }
  if(index>=count)stop(s,4,K(8138d80),K(8138d80),0);
  uint32_t v=(uint32_t)get(s,K(8138d80),buffer+(U)index*4,4);put(s,K(8138d88),buffer+(U)index*4,4,v>>1);
  result=(result<<1)|(v&1);s->r->collected_bits++;
 }
 return result;
}
static void init(State*s,U bg){
 s->r->generator=bg;
 U ready=get(s,K(8138c50),K(79d83e8),4),args[4],target,pc;
 if(ready){
  U signed_target=get(s,K(8138c60),K(79d83d8),8),ctx=get(s,K(8138c68),K(abea808),8);
  U t=action(s,8,K(8138c6c),UINT64_C(0xd538d08a)),cpu=get(s,K(8138c70),t+0x1a0,8),number=get(s,K(8138c74),cpu,2);
  target=action(s,9,K(8138c88),signed_target);pc=K(8138c88);args[0]=ctx;args[1]=(U)(int64_t)(int16_t)number;args[2]=16;args[3]=bg;
  (void)invoke(s,pc,target,args,15,pc+4);
 }else{
  U signed_target=get(s,K(8138ca0),K(ab2f6b0),8);target=action(s,9,K(8138cc0),signed_target);pc=K(8138cc0);
  args[0]=K(ab2f590);args[1]=16;args[2]=bg;args[3]=0;
  U status=invoke(s,pc,target,args,15,pc+4);if((uint32_t)status)stop(s,4,K(8138d10),K(872d078),0);
 }
 put(s,K(8138cd4),bg+0x10,4,0);put(s,K(8138cdc),bg+0x20,8,17);put(s,K(8138ce0),bg+0x18,8,0);
}
int vm_early_prng_reference(const mapper_bus*b,U entry,const U x[31],U ret,unsigned profile,service_table_invoke_fn cb,void*opaque,early_prng_result*r){
 memset(r,0,sizeof(*r));State s={.b=b,.r=r,.profile=profile,.invoke=cb,.opaque=opaque};if(setjmp(s.j))return 0;
 if(entry==K(8138d14))r->value=bits(&s,x[0],x[1],(uint32_t)x[2],(uint32_t)x[3]);
 else if(entry==K(8138c34))init(&s,x[0]);
 else if(entry==K(8138c50)){if(get(&s,entry,x[8]+0x3e8,4))stop(&s,4,K(8138c58),K(8138c58),0);(void)get(&s,K(8138ca0),K(ab2f6b0),8);stop(&s,4,K(8138cc0),K(8138cc0),0);}
 else stop(&s,4,entry,entry,0);
 r->stop=ret;r->returned=1;return 1;
}
/* Semantic crypto producer for the explicit software entropy branch. These
 * helpers independently compute state; they do not consume original traces.
 * The raw oracle executes all SHA/HMAC/compression words, while this API is
 * compared at complete persistent-state/function boundaries, not their inner
 * crypto stack/read-beat granularity. */
static void readbytes(State*s,U pc,U a,uint8_t*out,unsigned n){for(unsigned i=0;i<n;i+=4){uint32_t v=(uint32_t)get(s,pc,a+i,4);memcpy(out+i,&v,4);}}
static void writebytes(State*s,U pc,U a,const uint8_t*in,unsigned n){for(unsigned i=0;i<n;i+=4){uint32_t v;memcpy(&v,in+i,4);put(s,pc,a+i,4,v);}}
int vm_early_prng_drbg_generate(const mapper_bus*b,U object,U bytes,U destination,U ret,early_prng_result*r){
 memset(r,0,sizeof(*r));State s={.b=b,.r=r};if(setjmp(s.j))return 0;
 if(bytes>65536)stop(&s,4,K(8137b20),bytes,0);
 U custom=get(&s,K(8137a18),object,8),di=get(&s,K(8137a1c),custom,8),digest=get(&s,K(8137a20),di,8);
 if(digest!=32)stop(&s,4,K(8137b68),digest,0);
 U strict=get(&s,K(8137a50),custom+8,4),counter=0;
 if(strict){counter=get(&s,K(8137a58),object+0x88,8);if(counter>UINT64_C(0x1000000000000))stop(&s,4,K(8137b20),counter,0);}
 uint8_t key[32],v[32],dummy[1]={0};readbytes(&s,K(7fc040c),object+8,key,32);readbytes(&s,K(7fc040c),object+0x48,v,32);
 U left=bytes,dst=destination;
 while(left){hmac(key,v,32,v);writebytes(&s,K(7fc040c),object+0x48,v,32);unsigned n=left<32?(unsigned)left:32;for(unsigned i=0;i<n;i+=4){uint32_t z;memcpy(&z,v+i,4);put(&s,K(7fc0a50),dst+i,n-i<4?(unsigned)(n-i):4,z);}dst+=n;left-=n;}
 update(key,v,dummy,0);writebytes(&s,K(8137cb4),object+8,key,32);writebytes(&s,K(8137cb4),object+0x48,v,32);
 counter=get(&s,K(8137b14),object+0x88,8);put(&s,K(8137b1c),object+0x88,8,counter+1);
 r->stop=ret;r->returned=1;return 1;
}
int vm_early_prng_entropy_derive(const uint8_t entropy[64],U nonce,early_prng_entropy_result*r){
 if(!entropy||!r)return 0;
 uint8_t seed[56],dummy[1]={0};memset(r,0,sizeof(*r));sha256(entropy,64,r->digest);
 memcpy(seed,r->digest,32);memcpy(seed+32,&nonce,8);memcpy(seed+40,"xnu early random",16);memset(r->value,1,32);
 update(r->key,r->value,seed,56);hmac(r->key,r->value,32,r->value);memcpy(r->early_random,r->value,8);update(r->key,r->value,dummy,0);r->reseed_counter=2;
 return 1;
}
static int drbg_invoke(void*opaque,const service_table_call*c,service_table_callee_result*out){
 State*s=opaque;early_prng_result r={0};
 if(c->target!=K(81379e4)||c->arguments[3])return 0;
 vm_early_prng_drbg_generate(s->b,c->arguments[0],c->arguments[1],c->arguments[2],c->return_pc,&r);
 s->r->reads+=r.reads;s->r->writes+=r.writes;s->r->actions+=r.actions;
 out->value=r.value;out->stop=r.stop;out->missing=r.missing;out->width=r.width;out->status=r.status;out->returned=r.returned;return r.returned;
}
int vm_early_prng_bootstrap_reference(const mapper_bus*b,U source,U generator,U ret,unsigned profile,early_prng_result*r){
 memset(r,0,sizeof(*r));State s={.b=b,.r=r,.profile=profile};if(setjmp(s.j))return 0;
 if(profile!=1)stop(&s,4,K(814f6f8),profile,0);
 /* Copy/publish complete0x188B Args, then PE_get_random_seed consumes and
  * clears its actual randseed payload. Neither read uses a recorded seed. */
 for(U i=0;i<0x188;i+=8){U v=get(&s,K(7fc0a50),source+i,8);put(&s,K(7fc0a50),K(79d8e68)+i,8,v);}
 put(&s,K(814f714),K(7ad54b0),8,K(79d8e68));
 (void)get(&s,K(81383e4),K(ab4d000),8);
 U ready=get(&s,K(81383f4),K(abea7e0),1);if(ready&1)stop(&s,4,K(81385cc),K(81385cc),0);
 U args=get(&s,K(8701d54),K(7ad54b0),8),n=get(&s,K(8701d58),args+0xb8,8);
 if(n<72)stop(&s,4,K(81386a4),K(872d078),0);
 U magic=get(&s,K(8701d74),args+0x6c,8);
 if(magic!=UINT64_C(0x64656573646e6172))stop(&s,4,K(8701d74),magic,0);
 uint8_t entropy[64];readbytes(&s,K(7fc0a50),args+0x74,entropy,64);
 for(U i=0;i<64;i+=8)put(&s,K(7fc0000),args+0x74+i,8,0);
 /* Original factory signs each callback using its own field/diversifier. */
 put(&s,K(81384b4),K(ab2f698),8,0xa0);
 static const U sites[]={K(81384b0),K(81384cc),K(81384e8),K(8138504),K(8138524)};
 static const U targets[]={K(8137904),K(81379e4),K(8137bc8),K(8137c48),K(8137c88)};
 static const U fields[]={K(ab2f6a0),K(ab2f6b0),K(ab2f6a8),K(ab2f6b8),K(ab2f6c8)};
 static const U writes[]={K(81384b4),K(81384d0),K(81384ec),K(813850c),K(8138528)};
 for(unsigned i=0;i<5;i++)put(&s,writes[i],fields[i],8,action(&s,10,sites[i],targets[i]));
 put(&s,K(813850c),K(ab2f6c0),8,K(ab2f6d0));
 U thread=action(&s,8,K(8138534),UINT64_C(0xd538d088)),cpu=get(&s,K(8138538),thread+0x1a0,8),offset=get(&s,K(813853c),cpu+0x50,8);
 U nonce=action(&s,8,K(8138544),UINT64_C(0xd53be0ca));
 U cpu2=get(&s,K(8138548),thread+0x1a0,8),offset2=get(&s,K(813854c),cpu2+0x50,8);
 if(offset!=offset2)stop(&s,4,K(8138554),K(8138540),0);
 early_prng_entropy_result derived;vm_early_prng_entropy_derive(entropy,nonce+offset,&derived);
 /* Existing compiler custom initializer remains an image/format8 input. */
 U di=get(&s,K(8137904),K(ab2f6d0),8);if(get(&s,K(8137904),di,8)!=32)stop(&s,4,K(8137904),di,0);
 put(&s,K(8137904),K(ab2f590),8,K(ab2f6d0));
 writebytes(&s,K(7fc0808),K(abea7e1),derived.digest,32);
 writebytes(&s,K(8137cb4),K(ab2f598),derived.key,32);writebytes(&s,K(8137cb4),K(ab2f5d8),derived.value,32);
 put(&s,K(8137b1c),K(ab2f618),8,derived.reseed_counter);put(&s,K(81385c8),K(abea7e0),1,1);
 s.invoke=drbg_invoke;s.opaque=&s;init(&s,generator);
 r->value=generator;r->stop=ret;r->returned=1;return 1;
}
