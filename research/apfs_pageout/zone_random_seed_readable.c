/* Independent semantic reference: seed identity and NIST HMAC-DRBG.
 * The target executes its own compression/HMAC routines. This implementation
 * never supplies their results to the target and has no target PC dispatcher.
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
typedef uint64_t U;
typedef struct {void *context;int(*read)(void*,U,void*,U);int(*write)(void*,U,const void*,U);} API;
int zone_random_loader(API *a,U base,U *pc,U *address){
 uint8_t prefix[8];U wrapper,dt,length;uint32_t properties;
 if(a->read(a->context,base+0xfb70,prefix,8)||
    a->write(a->context,base+0xa5084,prefix,8)||
    a->read(a->context,base+0x589a0,&wrapper,8)||
    a->read(a->context,wrapper,&dt,8)||
    a->read(a->context,wrapper+8,&length,8))return -1;
 /* SecureDTLookupEntry consumes the actual root node header. The mapped
  * checkpoint's loader DT storage is absent at this precise target read. */
 (void)length;*pc=base+0x7253c;*address=dt+4;
 return a->read(a->context,dt+4,&properties,4)?1:0;
}
int zone_random_publish(API *a,U base,U source){
 uint8_t args[0x188];U destination=base+0x79d8e68;
 if(a->read(a->context,source,args,sizeof args)||
    a->write(a->context,destination,args,sizeof args)||
    a->write(a->context,base+0x7ad54b0,&destination,8))return 1;
 return 0;
}
int zone_random_consume(API *a,U base,U destination,unsigned requested){
 U args,length;uint8_t prefix[8],seed[64],zero[64]={0};unsigned empty=0;
 if(a->read(a->context,base+0x7ad54b0,&args,8)||
    a->read(a->context,args+0xb8,&length,8))return -1;
 if(length<8)return 0;
 if(a->read(a->context,args+0x6c,prefix,8))return -1;
 if(memcmp(prefix,"randseed",8))return -2;
 unsigned count=(unsigned)(length-8);if(count>requested)count=requested;
 if(count>sizeof seed)return -3;
 if(a->read(a->context,args+0x74,seed,count))return -1;
 for(unsigned i=0;i<count;i++)empty+=seed[i]==0;
 if(a->write(a->context,destination,seed,count)||
    a->write(a->context,args+0x74,zero,count))return -1;
 return empty==count?0:(int)count;
}
static uint32_t rotate(uint32_t x,unsigned n){return(x>>n)|(x<<(32-n));}
static const uint32_t round_k[64]={
 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
static void sha256(const uint8_t *message,size_t length,uint8_t out[32]){
 uint32_t h[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
 size_t blocks=(length+9+63)/64;U bits=(U)length*8;
 for(size_t block=0;block<blocks;block++){
  uint32_t w[64]={0};
  for(unsigned i=0;i<64;i++){
   size_t pos=block*64+i;uint8_t byte=pos<length?message[pos]:pos==length?0x80:0;
   if(pos>=blocks*64-8)byte=(uint8_t)(bits>>((blocks*64-1-pos)*8));
   w[i/4]|=(uint32_t)byte<<(24-8*(i%4));
  }
  for(unsigned i=16;i<64;i++){
   uint32_t x=w[i-15],y=w[i-2];
   w[i]=w[i-16]+(rotate(x,7)^rotate(x,18)^(x>>3))+w[i-7]+(rotate(y,17)^rotate(y,19)^(y>>10));
  }
  uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],z=h[7];
  for(unsigned i=0;i<64;i++){
   uint32_t t1=z+(rotate(e,6)^rotate(e,11)^rotate(e,25))+((e&f)^(~e&g))+round_k[i]+w[i];
   uint32_t t2=(rotate(a,2)^rotate(a,13)^rotate(a,22))+((a&b)^(a&c)^(b&c));
   z=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;
  }
  h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=z;
 }
 for(unsigned i=0;i<32;i++)out[i]=(uint8_t)(h[i/4]>>(24-8*(i%4)));
}
static void hmac(const uint8_t key[32],const uint8_t *data,size_t n,uint8_t out[32]){
 uint8_t inner[256],outer[96],digest[32];
 for(unsigned i=0;i<64;i++){uint8_t k=i<32?key[i]:0;inner[i]=k^0x36;outer[i]=k^0x5c;}
 memcpy(inner+64,data,n);sha256(inner,n+64,digest);
 memcpy(outer+64,digest,32);sha256(outer,sizeof outer,out);
}
static void update(uint8_t key[32],uint8_t value[32],const uint8_t *seed,size_t n){
 uint8_t data[128];
 for(unsigned b=0;b<(n?2u:1u);b++){
  memcpy(data,value,32);data[32]=(uint8_t)b;memcpy(data+33,seed,n);
  hmac(key,data,33+n,key);hmac(key,value,32,value);
 }
}
typedef struct {uint8_t digest[32],key[32],value[32],random[8];} RandomResult;
void zone_random_reference(const uint8_t entropy[64],U nonce,RandomResult *r){
 uint8_t seed[56];sha256(entropy,64,r->digest);
 memcpy(seed,r->digest,32);memcpy(seed+32,&nonce,8);memcpy(seed+40,"xnu early random",16);
 memset(r->key,0,32);memset(r->value,1,32);
 update(r->key,r->value,seed,sizeof seed);
 hmac(r->key,r->value,32,r->value);memcpy(r->random,r->value,8);
 update(r->key,r->value,seed,0);
}
