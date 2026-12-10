/* Empty registry and APFS failure semantics. Logging/context release call
 * actual target kernel services; neither returns a fabricated result. */
#include <stdint.h>
typedef uint64_t U;
typedef struct {int(*read)(U,unsigned,U*);int(*write)(U,unsigned,U);int(*call)(U,U*,unsigned,U*);} API;
#define B UINT64_C(0xfffffe0000000000)
#define R(p,n,v) do{if(api->read((p),(n),&(v)))return 1;}while(0)
#define W(p,n,v) do{if(api->write((p),(n),(v)))return 1;}while(0)
static int clean_cache_allocate(API*api,U site,U thread,U expected,U*out){
 U cpu,cpuid,zone,stats,cache,count,slots,size,p;
 R(thread+0x1a0,8,cpu);R(cpu,2,cpuid);cpuid=(U)(int64_t)(int16_t)cpuid;
 R(site,8,zone);R(site+8,8,stats);stats+=cpuid<<14;
 R(stats+0x1c,4,p);if(!p)return 2;
 R(zone+0x34,2,size);if(size!=expected)return 2;
 R(zone+0x40,8,cache);cache+=cpuid<<14;R(cache+4,2,count);if(!count)return 2;
 R(cache+8,8,slots);R(slots+(count-1)*8,8,p);
 U allocated;R(stats,8,allocated);W(stats,8,allocated+size);
 W(cache+4,2,count-1);W(slots+(count-1)*8,8,0);*out=p;return 0;
}
int minor_registry_create(API*api,U thread,U*out){
 U p;int r=clean_cache_allocate(api,B+0x7e9f508,thread,16,&p);if(r)return r;
 W(p,8,0);W(p+8,4,0);W(B+0xadf6068,8,p);*out=p;return 0;
}
int apfs_device_prefix(API*api,U thread,U request,U output,U*out){
 U p,bytes,vnode,provider;
 W(output,8,0);
 int r=clean_cache_allocate(api,B+0x7f6b0b0,thread,0x568,&p);if(r)return r;
 R(B+0xae14de0,8,bytes);W(B+0xae14de0,8,bytes+0x568);
 R(request+0x10,8,bytes);if(bytes)return 2;W(p+0x560,8,0);
 R(request,8,vnode);W(p,8,vnode);R(request+8,8,provider);
 W(p+0x4d8,8,provider?provider:B+0x7f64ff0);W(p+0x4c0,1,!provider);W(p+0x4b8,8,0);
 *out=p;return 0;
}
int empty_minor_ioctl(API*api,U dev,U data,U*error){
 U registry,count;R(B+0xadf6068,8,registry);R(registry+8,4,count);
 if(count<=(dev&0xffffff)){*error=9;return 0;}return 2;
}
int apfs_blocksize_error(API*api,U device,U context,U sp,U error,U*fallback){
 U owner,ignored;R(device+8,8,owner);if(!error||owner)return 2;
 W(sp,8,B+0x795b05c);W(sp+8,8,0x59);
 U log[]={B+0x795b071};if(api->call(B+0xa737ec4,log,1,&ignored))return 1;
 W(sp+0x18,8,512);*fallback=512;
 U release[]={context};if(api->call(B+0x81d0db0,release,1,&ignored))return 1;
 return 2; /* Caller publishes geometry only after release returns. */
}
