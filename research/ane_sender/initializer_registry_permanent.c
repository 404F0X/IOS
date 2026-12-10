/* Public XNU zone_init_defaults/zone_create_ext and the retained permanent
 * allocation prefix. Machine save slots and LAB PAC encodings belong to the
 * original-word comparison, not these named data structures. No allocation,
 * random bytes, bucket pointer or successful SMR exit is supplied here. */
#include <stdint.h>
#include <string.h>
typedef uint64_t u64;
static u64 rd(const unsigned char *p,unsigned n){u64 v=0;for(unsigned i=0;i<n;i++)v|=(u64)p[i]<<(8*i);return v;}
static void wr(unsigned char *p,unsigned n,u64 v){for(unsigned i=0;i<n;i++)p[i]=(unsigned char)(v>>(8*i));}

typedef struct {u64 count,used,preemption,zone,stats,context,missing_pc,missing_address;} result;
int permanent_zone_construct(unsigned char *zones,unsigned char *security,u64 base,
    u64 name,u64 requested_size,u64 flags,u64 cpu_number,result *r){
    const u64 array=base+0xab60f40,id=1;unsigned char *z=zones+id*0xc0;
    /* Actual zone_init call block: vm.permanent, size1, reserved id1. */
    if(requested_size!=1||flags!=UINT64_C(0xe200000044000020)||r->count||r->used||rd(z,8))return -1;
    r->preemption++; /* acquire all_zones_lock */
    for(u64 i=r->count;i<38;i++){
        unsigned char *q=zones+i*0xc0;
        wr(q+0x84,4,UINT32_MAX);wr(q+0x3c,4,rd(q+0x3c,4)|0x400);
        wr(q+0x80,4,0x144);wr(q+0x60,4,0x144);
        wr(q+0x50,8,0);wr(q+0x48,8,0);wr(q+0x58,8,array+i*0xc0+0x50);
    }
    r->count=38;r->used++;r->preemption--; /* release all_zones_lock */
    r->zone=array+id*0xc0;r->stats=base+0xac167b8+id*32-(cpu_number<<14);
    wr(z+0x10,8,name);wr(z+8,8,r->stats);
    /* zone_elem_adjust_size rounds to the native pointer alignment. */
    const u64 size=(requested_size+7)&~UINT64_C(7),granule=16384;
    wr(z+0x34,2,size);wr(z+0x38,2,granule>>14);
    u64 magic=UINT32_MAX/size+1;
    wr(z+0x28,8,magic);wr(z+0x30,4,magic);
    wr(z+0x3a,2,granule/size);wr(z+0x36,2,granule%size);
    u64 bits=rd(z+0x3c,4);
    if(flags&(UINT64_C(1)<<5))bits|=0x200; /* ZC_NOCACHING */
    if(flags&(UINT64_C(1)<<26))bits&=~UINT64_C(0x400); /* ZC_NOGC */
    if(flags&(UINT64_C(1)<<30))bits|=0x800; /* ZC_NOCALLOUT */
    wr(z+0x3c,4,bits);
    if(flags&(UINT64_C(1)<<61))wr(security+id*4,2,rd(security+id*4+1,1)<<8); /* ZC_DATA */
    /* The target's actual global-block invoke: z_permanent=true, elem_size=1. */
    wr(z+0x3c,4,rd(z+0x3c,4)|0x100);wr(z+0x34,2,requested_size);
    r->preemption++;
    u64 lock=rd(z+0x80,4);if((lock>>24)!=((lock>>16)&255))return -2;
    wr(z+0x80,4,(uint32_t)(lock+0x1000000));
    wr(z,8,r->zone); /* zone_create_ext's final z_self publication */
    wr(z+0x82,1,(uint8_t)(rd(z+0x82,1)+1));r->preemption--;
    return 0;
}

int permanent_expand_prefix(unsigned char *zones,u64 base,u64 thread,u64 entry_sp,
    unsigned char *context,result *r){
    unsigned char *z=zones+0xc0;u64 lock=rd(z+0x80,4);
    if(rd(z,8)!=base+0xab61000||!(rd(z+0x3c,4)&0x100)||rd(z+0x9c,4)||rd(z+0xa4,4)||rd(z+0x20,8))return -3;
    if((lock>>24)!=((lock>>16)&255))return -4;
    wr(z+0x80,4,(uint32_t)(lock+0x1000000));
    /* Existing source Frame has already disabled preemption for this lock. */
    r->context=entry_sp-0xe0;
    memset(context,0,24);wr(context+8,8,thread);wr(z+0x20,8,r->context);
    wr(z+0x82,1,(uint8_t)(rd(z+0x82,1)+1));r->preemption--;
    r->missing_pc=base+0x81383c4;r->missing_address=0;return 0;
}

void permanent_digest_prefix(unsigned char *context,unsigned char *seed,result *r,u64 base){
    static const uint32_t iv[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    memset(context,0,112);
    for(unsigned i=0;i<8;i++)wr(context+8+i*4,4,iv[i]);
    memset(seed,0,64);
    r->missing_pc=base+0x8701d54;r->missing_address=base+0x7ad54b0;
}
