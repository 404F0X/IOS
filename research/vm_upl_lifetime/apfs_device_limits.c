/* Third APFS device callback up to its first live IORegistry dependency. */
#include "apfs_device_limits.h"
#include <setjmp.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus *b;apfs_query_result *r;jmp_buf escape;} Host;
static _Noreturn void halt(Host *h,unsigned s,U pc,U a,U n){
    h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->escape,1);
}
static U rd(Host *h,U pc,U a,unsigned n){
    U v=0;if(!h->b || !h->b->read || !h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);
    h->r->reads++;return n==8?v:v&((UINT64_C(1)<<(8*n))-1);
}
static void wr(Host *h,U pc,U a,unsigned n,U v){
    if(n<8)v&=(UINT64_C(1)<<(8*n))-1;
    if(!h->b || !h->b->write || !h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);
    h->r->writes++;
}
static void merge(Host *h,const apfs_query_result *r){
    h->r->reads+=r->reads;h->r->writes+=r->writes;h->r->actions+=r->actions;
    if(r->status){h->r->pending=r->pending;halt(h,r->status,r->stop,r->missing,r->width);}
}
static void query(Host *h,U x[31],U *sp,const upl_context_free_cpu *cpu){
    apfs_query_result part;apfs_device_dispatch_reference(h->b,x,sp,cpu,&part);merge(h,&part);
    if(part.stop!=K(a15f35c))halt(h,4,part.stop,part.stop,0);
    apfs_device_media_reference(h->b,x,sp,cpu,&part);merge(h,&part);
    if(!part.returned || part.stop!=K(81dfd50))halt(h,4,part.stop,part.stop,0);
    apfs_device_dispatch_return(h->b,x,sp,cpu,&part);merge(h,&part);
    if(!part.returned)halt(h,4,part.stop,part.stop,0);
    h->r->stop=part.stop;h->r->value=part.value;h->r->returned=1;
}
int apfs_device_limits_query_reference(const mapper_bus *b,U x[31],U *sp,
    const upl_context_free_cpu *cpu,apfs_query_result *r){
    if(!r || !x || !sp)return 4;
    *r=(apfs_query_result){0};Host h={.b=b,.r=r};if(setjmp(h.escape))return (int)r->status;
    query(&h,x,sp,cpu);return 0;
}
int apfs_device_limits_reference(const mapper_bus *b,U x[31],U *sp,
    const upl_context_free_cpu *cpu,apfs_query_result *r){
    if(!r || !x || !sp)return 4;
    *r=(apfs_query_result){0};Host h={.b=b,.r=r};if(setjmp(h.escape))return (int)r->status;
    if(!x[0]){r->stop=K(a6fa80c);return 0;}
    x[8]=rd(&h,K(a6fa79c),x[19]+0x4d8,8);x[8]=rd(&h,K(a6fa7a0),x[8]+0x10,8);
    x[1]=x[29]-0x54;x[2]=x[29]-0x58;x[3]=x[29]-0x5c;x[4]=*sp+0x5c;
    x[0]=x[19];x[17]=0xbd41;x[30]=K(a6fa7c0);
    if(x[8]!=K(a6fa150))halt(&h,4,K(a6fa7bc),x[8],0);
    *sp-=0x80;
    const unsigned regs[]={26,24,22,20,29};
    for(unsigned j=0;j<5;j++){
        unsigned reg=regs[j];U pc=K(a6fa158)+j*4;
        wr(&h,pc,*sp+0x30+j*16,8,x[reg]);wr(&h,pc,*sp+0x38+j*16,8,x[reg==29?30:reg-1]);
    }
    x[29]=*sp+0x70;x[19]=x[4];x[20]=x[3];x[21]=x[2];x[22]=x[1];x[24]=x[0];
    wr(&h,K(a6fa184),*sp+0x28,8,0);x[25]=0x4004641d;wr(&h,K(a6fa190),*sp+0x24,4,0);
    x[0]=0;x[30]=K(a6fa19c);
    apfs_query_result part;apfs_device_context_reference(b,K(81d0c30),x,sp,cpu,&part);merge(&h,&part);
    if(!part.returned)halt(&h,4,part.stop,part.stop,0);
    x[23]=x[0];x[0]=rd(&h,K(a6fa1a0),x[24],8);x[1]=x[25]+0x2f;
    x[2]=*sp+0x2c;x[3]=0;x[4]=x[23];x[30]=K(a6fa1b8);
    query(&h,x,sp,cpu);
    /* A live registry producer is required before consuming this result or
     * performing the subsequent queries and four caller stores. */
    r->returned=0;halt(&h,4,K(a6fa1b8),K(a6fa1b8),0);
}

int apfs_device_limits_publish(const mapper_bus *b,U entry,U x[31],U *sp,
    U q[64],unsigned *nzcv,U end,apfs_query_result *r){
    (void)q;
    if(!r || !x || !sp || !nzcv)return 4;
    *r=(apfs_query_result){0};
    Host h={.b=b,.r=r};
    if(setjmp(h.escape))return (int)r->status;
    if(entry!=K(a6fa7c0))halt(&h,4,entry,entry,0);
    const U device=x[19],fp=x[29];
    /* The two destinations of LDP commit together. */
    const U writable=rd(&h,K(a6fa7c0),fp-0x58,4);
    const U features=rd(&h,K(a6fa7c0),fp-0x54,4);
    x[8]=writable;x[9]=features;
    wr(&h,K(a6fa7c4),device+0x4f8,4,features);
    wr(&h,K(a6fa7c8),device+0x4fc,4,writable);
    x[10]=rd(&h,K(a6fa7cc),fp-0x5c,4);
    wr(&h,K(a6fa7d0),device+0x500,4,x[10]);
    x[10]=rd(&h,K(a6fa7d4),*sp+0x5c,4);
    wr(&h,K(a6fa7d8),device+0x504,4,x[10]);

    if(writable && (features&16)){
        x[8]=rd(&h,K(a6fa7e4),device+0x4f0,4);
        x[9]=x[8]>>4;
        wr(&h,K(a6fa7ec),device+0x24,4,x[9]);
        x[0]=x[8]&~UINT64_C(15);
        x[30]=K(a6fa7f8);r->stop=K(85ed4c4);
    }else{
        wr(&h,K(a6fa8e4),*sp+0x50,8,x[20]);
        r->stop=K(a6fa960);
        if(writable){
            x[8]=0;x[21]=1;x[22]=0x4000;x[23]=0x28;x[24]=K(ae14000);
            x[9]=1;x[26]=K(ae14d50);x[27]=1;
            const uint32_t bytes=(uint32_t)rd(&h,K(a6fa910),device+0x4f4,4)<<2;
            const uint32_t delta=bytes-0x4000;
            const unsigned overflow=((bytes^0x4000u)&(bytes^delta))>>31;
            *nzcv=((delta>>31)<<3)|((delta==0)<<2)|((bytes>=0x4000)<<1)|overflow;
            x[9]=bytes;x[0]=bytes>0x4000?bytes:0x4000;
            x[28]=device;
            wr(&h,K(a6fa924),device+0x78,4,x[0]);
            x[28]+=0x78;x[20]=x[28]-0x10;
            x[30]=K(a6fa930);r->stop=K(85ed478);
        }
    }
    if(r->stop!=end)halt(&h,4,r->stop,r->stop,0);
    r->value=x[0];r->returned=1;return 0;
}

int apfs_device_property_publish(const mapper_bus *b,U entry,U x[31],U *sp,
    U q[64],unsigned *nzcv,U end,apfs_query_result *r){
    (void)q;
    if(!r || !x || !sp || !nzcv)return 4;
    *r=(apfs_query_result){0};
    Host h={.b=b,.r=r};
    if(setjmp(h.escape))return (int)r->status;
    if(entry!=K(a6fa9b4))halt(&h,4,entry,entry,0);
    x[8]=rd(&h,K(a6fa9b4),*sp+0x60,4);
    const uint32_t status=(uint32_t)x[0];
    *nzcv=((status>>31)<<3)|((status==0)<<2)|2u;
    if(status)x[8]=0;
    wr(&h,K(a6fa9c0),x[19]+0x508,4,x[8]);
    if(end!=K(a6fa9c4))halt(&h,4,K(a6fa9c4),K(a6fa9c4),0);
    r->stop=end;r->value=x[0];r->returned=1;return 0;
}

static unsigned compare_blocks(uint32_t a,uint32_t b){
    const uint32_t d=a-b;
    return ((d>>31)<<3)|((d==0)<<2)|((a>=b)<<1)|(((a^b)&(a^d))>>31);
}

int apfs_device_constructor_return(const mapper_bus *b,U entry,U x[31],U *sp,
    U q[64],unsigned *nzcv,U end,apfs_query_result *r){
    (void)q;
    if(!r || !x || !sp || !nzcv)return 4;
    *r=(apfs_query_result){0};
    Host h={.b=b,.r=r};
    if(setjmp(h.escape))return (int)r->status;
    if(entry!=K(a6fab24))halt(&h,4,entry,entry,0);
    x[0]=0;
    wr(&h,K(a6fab28),x[20],8,x[19]);
    const unsigned regs[]={29,20,22,24,26,28};
    for(unsigned j=0;j<6;j++){
        const U pc=K(a6fab2c)+4*j,slot=*sp+0xc0-16*j;
        const U first=rd(&h,pc,slot,8);
        const U second=rd(&h,pc,slot+8,8);
        x[regs[j]]=first;x[j?regs[j]-1:30]=second;
    }
    *sp+=0xd0;
    if(x[30]!=K(a7eb128))halt(&h,4,x[30],x[30],0);
    wr(&h,K(a7eb2e8),*sp+0x78,8,x[25]);
    wr(&h,K(a7eb2ec),*sp+0xb8,4,0);
    x[24]=rd(&h,K(a7eb2f0),x[29]-0xf8,8);
    x[20]=rd(&h,K(a7eb30c),x[24]+0x4f4,4);
    x[8]=rd(&h,K(a7eb310),x[24]+0x510,8);
    const uint32_t block=(uint32_t)x[20],unit=block>4096?block:4096;
    *nzcv=compare_blocks(block,4096);
    x[22]=unit;x[27]=x[8]*block;x[25]=K(ae14de0);
    /* UDIV returns zero for a zero divisor. MSUB then leaves unit. */
    x[9]=block?unit%block:unit;
    if(x[9]){
        r->stop=K(a7eb444);
    }else{
        x[21]=unit;
        *nzcv=compare_blocks(unit,block);
        if(unit>block){
            x[8]=x[27]/unit;
            wr(&h,K(a7eb34c),x[24]+0x4f4,4,unit);
            wr(&h,K(a7eb350),x[24]+0x510,8,x[8]);
        }
        x[0]=unit;x[30]=K(a7eb35c);r->stop=K(85ed478);
    }
    if(r->stop!=end)halt(&h,4,r->stop,r->stop,0);
    r->value=x[0];r->returned=1;return 0;
}
