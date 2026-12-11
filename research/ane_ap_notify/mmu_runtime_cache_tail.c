/* Independent scalar/cache and software VM-inventory algorithms.
 * Writes are virtual address/value outputs; the caller translates them with
 * the retained target tables. No hardware CurrentEL value is provided. */
#include <stdint.h>
#include <string.h>

typedef struct { uint64_t address,value,width; } write_event;
typedef struct {
    uint64_t r[31],sp,nzcv,pc,count;
    write_event writes[20000];
} reference;

static uint32_t get32(const unsigned char *p) {
    return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;
}
static void put(reference *s,uint64_t address,uint64_t value,unsigned width) {
    if(s->count>=20000)return;
    s->writes[s->count++]=(write_event){address,value,width};
}
static void pair(reference *s,uint64_t address,uint64_t a,uint64_t b) {
    put(s,address,a,8);put(s,address+8,b,8);
}
static void begin(reference *s,const uint64_t initial[31],uint64_t sp,uint64_t nzcv) {
    memset(s,0,sizeof(*s));memcpy(s->r,initial,31*sizeof(uint64_t));s->sp=sp;s->nzcv=nzcv;
}

int rtkit_scalar_cache_tail(const uint64_t initial[31],uint64_t sp,uint64_t nzcv,
    uint64_t ctr,uint64_t loader_override,const unsigned char table[92],reference *s)
{
    begin(s,initial,sp,nzcv);
    const uint64_t base=initial[25];
    s->r[8]=4u<<(ctr&15);s->r[9]=4u<<((ctr>>16)&15);s->r[10]=4;
    put(s,base+16,s->r[9],4);put(s,base+24,s->r[8],4);
    s->r[9]=UINT64_C(0xda91b);s->r[8]=loader_override;put(s,base,loader_override,8);
    if(!loader_override){
        const uint32_t levels=get32(table+8);
        if(levels>3)return -1;
        s->r[10]=(uint64_t)levels*16;s->r[9]=0;s->r[11]=UINT64_C(0xd9000);
        while(s->r[8]!=s->r[10]){
            const unsigned offset=(unsigned)s->r[8];
            const uint32_t sets=get32(table+offset+32),ways=get32(table+offset+36),line=get32(table+offset+40);
            s->r[14]=sets;s->r[13]=(uint32_t)(sets*line);s->r[12]=(uint32_t)((uint32_t)s->r[13]*ways);
            if(s->r[12]>s->r[9]){s->r[9]=s->r[12];put(s,base,s->r[12],8);}
            s->r[8]+=16;
        }
        s->nzcv=6;
    }
    s->pc=UINT64_C(0x94c24);return 0;
}

/* env: arena_pages, range, VA_bits, page_shift, page_size, index_bits, TCR,
 * SCTLR. This reference follows the actual retained MMU-on/range1 branch. */
int rtkit_context_adoption(const uint64_t initial[31],uint64_t sp,uint64_t nzcv,
    const uint64_t env[8],reference *s)
{
    begin(s,initial,sp,nzcv);
    const uint64_t ctx=UINT64_C(0x50bf08),shift=env[3],page=env[4];
    if(initial[21] || env[1]!=1 || !(env[7]&1) || page!=16384 || env[2]>46)return -1;
    s->r[24]=UINT64_C(0xb4080);s->r[19]=UINT64_C(0xf8000);s->r[26]=env[0];
    s->r[27]=UINT64_C(0xeca78);s->r[25]=env[1];s->r[21]=page;
    s->r[0]=UINT64_C(0x40000000);s->r[23]=ctx;
    put(s,ctx+120,initial[22],8);pair(s,ctx,s->r[19],s->r[26]);put(s,ctx+16,0,8);
    const uint64_t t0sz=env[6]&63;
    s->r[10]=s->r[11]=s->r[14]=0;
    s->r[9]=shift+2*env[5];s->r[12]=ctx+24;
    s->r[26]=UINT64_C(0xeca70);s->r[2]=env[2];s->r[22]=shift;
    s->r[13]=1;s->r[8]=UINT64_C(1)<<((0-t0sz-shift)&63);
    pair(s,ctx+24,initial[20],s->r[9]);pair(s,ctx+40,0,s->r[8]);
    pair(s,ctx+136,0,0);put(s,ctx+152,0,8);
    s->r[19]=shift;s->r[30]=UINT64_C(0x94fc8);s->nzcv=8;s->pc=UINT64_C(0x9d770);
    return 0;
}

static void large_save(reference *s,uint64_t guard) {
    s->sp-=UINT64_C(0x140);
    pair(s,s->sp+240,s->r[28],s->r[27]);pair(s,s->sp+256,s->r[24],s->r[23]);
    pair(s,s->sp+272,s->r[22],s->r[21]);pair(s,s->sp+288,s->r[20],s->r[19]);
    pair(s,s->sp+304,s->r[29],s->r[30]);s->r[29]=s->sp+304;
    put(s,s->r[29]-72,guard,8);
}
static void register_save(reference *s,unsigned size,unsigned first,unsigned pairs) {
    s->sp-=size;
    for(unsigned j=0;j<pairs;j++){
        const unsigned reg=first-2*j;
        pair(s,s->sp+16*j,s->r[reg],s->r[reg-1]);
    }
    pair(s,s->sp+size-16,s->r[29],s->r[30]);s->r[29]=s->sp+size-16;
}
static void valid_page(reference *s,uint64_t base,uint64_t pages) {
    const uint64_t caller_fp=s->r[29],caller_lr=s->r[30];
    s->sp-=16;pair(s,s->sp,caller_fp,caller_lr);s->r[29]=s->sp;s->r[1]=1;s->r[30]=UINT64_C(0x9d278);
    s->r[8]=UINT64_C(0x50bf08);s->r[9]=base;s->r[10]=pages;s->r[11]=s->r[0]+1;
    s->r[9]+=pages;s->r[0]=s->r[8]+24;
    s->r[29]=caller_fp;s->r[30]=caller_lr;s->sp+=16;
    s->r[0]=1;s->nzcv=2;
}

/* env: guard, count, pool_base, old_head, region_pointer, first_type,
 * first_start, first_end, page_shift, page_size, context_base_page,
 * context_page_count, prior_inventory_status. */
int rtkit_inventory_to_currentel(const uint64_t initial[31],uint64_t sp,uint64_t nzcv,
    const uint64_t env[13],reference *s)
{
    begin(s,initial,sp,nzcv);
    if(!env[1] || env[1]>8192 || !env[4] || env[12] || env[6]>=env[7])return -1;
    large_save(s,env[0]);s->r[19]=UINT64_C(0x50a000);s->r[22]=UINT64_C(0xd9908);
    s->r[20]=UINT64_C(0xb4080);s->r[21]=UINT64_C(0xb4084);s->r[9]=env[4];s->r[8]=1;
    put(s,UINT64_C(0x50aae0),1,4);s->r[30]=UINT64_C(0x9d7e4);
    register_save(s,64,24,3);
    s->r[19]=UINT64_C(0xd9930);s->r[10]=UINT64_C(0x50a000);
    s->r[8]=s->r[9]=0;s->r[13]=40;s->r[12]=env[1]*40;s->r[11]=UINT64_C(0xd9938);s->r[14]=env[3];
    for(uint64_t i=0;i<env[1];i++){
        s->r[15]=env[2];s->r[16]=s->r[9]*40+s->r[15];s->r[15]+=s->r[8];++s->r[9];
        put(s,s->r[15]+24,s->r[14],8);put(s,UINT64_C(0x50aad0),s->r[15],8);
        s->r[8]+=40;s->r[14]=s->r[16];
    }
    s->r[21]=UINT64_C(0xd9908);s->r[20]=env[8];s->r[22]=env[9];s->r[23]=0;s->r[24]=24;
    s->r[9]=env[4];s->r[8]=~env[6];s->r[10]=env[7];
    s->r[1]=env[6]>>env[8];s->r[0]=(uint32_t)env[5];s->r[3]=UINT64_C(0x80000000);
    s->r[8]+=s->r[10];s->r[8]+=env[9];s->r[2]=s->r[8]>>env[8];s->r[30]=UINT64_C(0x9dc00);
    register_save(s,80,26,4);
    s->r[20]=s->r[3];s->r[21]=s->r[2];s->r[22]=s->r[1];s->r[23]=(uint32_t)s->r[0];
    s->r[30]=UINT64_C(0x9d54c);
    /* Recursive initialization sees status1, checks the existing canary,
     * restores only its actual preserved registers, and returns zero. */
    uint64_t recursive[31];memcpy(recursive,s->r,sizeof(recursive));const uint64_t caller_sp=s->sp;
    large_save(s,env[0]);s->r[0]=0;s->r[8]=s->r[9]=env[0];
    const unsigned saved[]={19,20,21,22,23,24,27,28,29,30};
    for(unsigned j=0;j<sizeof(saved)/sizeof(saved[0]);j++)s->r[saved[j]]=recursive[saved[j]];
    s->sp=caller_sp;s->nzcv=6;
    if(s->r[23]>8)return -2;
    s->r[0]=s->r[22];s->r[30]=UINT64_C(0x9d560);valid_page(s,env[10],env[11]);
    s->r[26]=s->r[21]+s->r[22];s->r[0]=s->r[26]-1;s->r[30]=UINT64_C(0x9d570);valid_page(s,env[10],env[11]);
    s->r[30]=UINT64_C(0x9d578);s->pc=UINT64_C(0x94754);
    return 0;
}
