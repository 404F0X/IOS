/* Ordinary empty property table.  No getObject or allocation return service. */
#include "apfs_dictionary.h"
#include "../typed_heap/iomalloc_allocator.h"
#include <setjmp.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus *b;apfs_query_result *r;jmp_buf j;} H;
static _Noreturn void stop(H *h,unsigned s,U pc,U a,U n){
    h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->j,1);
}
static U rd(H *h,U pc,U a,unsigned n){
    U v=0;if(!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);
    h->r->reads++;return n==8?v:v&((UINT64_C(1)<<(8*n))-1);
}
static void wr(H *h,U pc,U a,unsigned n,U v){
    if(n<8)v&=(UINT64_C(1)<<(8*n))-1;
    if(!h->b->write(h->b->opaque,pc,a,n,v))stop(h,2,pc,a,n);
    h->r->writes++;
}
static void pair(H *h,U pc,U a,U l,U r){wr(h,pc,a,8,l);wr(h,pc,a+8,8,r);}
static void restore(H *h,U pc,U a,U *l,U *r){*l=rd(h,pc,a,8);*r=rd(h,pc,a+8,8);}
static U disc(U p,U d){return (p&UINT64_C(0xffffffffffff))|(d<<48);}
static void alloc(H *h,U x[31],U ret){
    U a[4]={x[0],x[1],x[2],x[3]};iomalloc_allocator_result r;
    iomalloc_zone_cache_reference(h->b,K(8026c54),a,ret,0,0,&r);
    h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
    if(r.status || !r.returned)stop(h,r.status?r.status:4,r.stop,r.missing,r.width);
    x[0]=r.value;x[1]=r.value2;x[30]=ret;
}
int apfs_dictionary_reference(const mapper_bus *b,U entry,U x[31],U *sp,
    const upl_context_free_cpu *cpu,apfs_query_result *r){
    (void)cpu;if(!b || !r || !x || !sp)return 4;
    *r=(apfs_query_result){0};H h={.b=b,.r=r};if(setjmp(h.j))return (int)r->status;
    if(entry==K(8589d3c)){
        *sp-=0x20;pair(&h,K(8589d40),*sp,x[20],x[19]);pair(&h,K(8589d44),*sp+0x10,x[29],x[30]);x[29]=*sp+0x10;
        x[8]=rd(&h,K(8589d50),K(7a91428),8);
        if(x[8])stop(&h,4,K(8589d58),K(8589d58),0);
        x[0]=K(7a93b10);x[19]=0x28;x[1]=0x28;x[2]=0x401004;x[3]=0;
        alloc(&h,x,K(8589d88));x[8]=K(aba38c0);
        U old=rd(&h,K(8589d90),x[8],8);wr(&h,K(8589d90),x[8],8,old+x[19]);x[8]=old;
        x[8]=1;wr(&h,K(8589d98),x[0]+8,4,1);x[16]=K(7a912d0);x[17]=disc(x[0],0xcda1);
        wr(&h,K(8589db4),x[0],8,x[16]);x[9]=K(aba1720);x[10]=x[9]+0x24;
        old=rd(&h,K(8589dc4),x[10],4);wr(&h,K(8589dc4),x[10],4,old+1);x[10]=old;
        if(!old)stop(&h,4,K(8589dcc),K(8589dcc),0);
        restore(&h,K(8589dd4),*sp+0x10,&x[29],&x[30]);restore(&h,K(8589dd8),*sp,&x[20],&x[19]);*sp+=0x20;
    }else if(entry==K(8588eec)){
        *sp-=0x20;pair(&h,K(8588ef0),*sp,x[20],x[19]);pair(&h,K(8588ef4),*sp+0x10,x[29],x[30]);x[29]=*sp+0x10;
        x[19]=x[0];x[0]=0;wr(&h,K(8588f04),x[19]+0xc,4,0);x[8]=(uint32_t)x[1]>>28;
        if(x[8])stop(&h,4,K(8588f98),K(8588f98),0);
        x[20]=x[19]+0x20;x[1]=(U)(uint32_t)x[1]<<4;x[0]=K(7aef4b1);x[2]=0x4012c4;x[3]=0;
        alloc(&h,x,K(8588f34));x[8]=x[1]>>4;x[9]=UINT64_C(0xffffffff0);
        if(x[1]>=x[9])x[8]=UINT32_MAX;
        if(!x[0])stop(&h,4,K(8588f8c),K(8588f8c),0);
        x[16]=disc(x[20],0xa486);x[17]=x[0];wr(&h,K(8588f58),x[20],8,x[17]);
        x[9]=(U)(uint32_t)x[8]<<4;x[10]=K(aba38b8);
        U old=rd(&h,K(8588f6c),x[10],8);wr(&h,K(8588f6c),x[10],8,old+x[9]);x[9]=old;
        wr(&h,K(8588f70),x[19]+0x14,4,0);wr(&h,K(8588f70),x[19]+0x18,4,x[8]);
        x[9]=16;if(!(uint32_t)x[8])x[8]=x[9];wr(&h,K(8588f80),x[19]+0x1c,4,x[8]);x[0]=1;
        restore(&h,K(8588f98),*sp+0x10,&x[29],&x[30]);restore(&h,K(8588f9c),*sp,&x[20],&x[19]);*sp+=0x20;
    }else if(entry==K(85fa910)){
        x[0]=rd(&h,K(85fa910),x[20]+0x20,8);x[16]=rd(&h,K(85fa914),x[0],8);x[17]=0x128;x[16]+=x[17];
        x[8]=rd(&h,K(85fa92c),x[16],8);x[9]=x[16];x[1]=x[21];x[17]=disc(x[9],0x5837);x[30]=K(85fa944);
        if(x[8]!=K(8587dcc))stop(&h,4,K(85fa940),x[8],0);
        if(!x[1])stop(&h,4,K(8587dd0),K(8587dd0),0);
        x[8]=rd(&h,K(8587dd4),x[0]+0x14,4);
        if(x[8])stop(&h,4,K(8587dd8),K(8587dd8),0);
        x[0]=0; /* 8587E28 -> 8587E60: actual initialized count == zero. */
        x[21]=x[0];x[8]=rd(&h,K(85fa948),x[20]+0x10,8);x[0]=rd(&h,K(85fa94c),x[8],8);
        x[8]=(uint32_t)(rd(&h,K(85fa950),x[0]+0x20,4)-1);wr(&h,K(85fa958),x[0]+0x20,4,x[8]);
        if(!x[8]){
            wr(&h,K(85fa960),x[0]+0x18,8,0);x[8]=x[0]+8;x[9]=rd(&h,K(85fa968),x[19]+0x4a0,4);x[2]=x[9];
            U old=rd(&h,K(85fa970),x[8],4);wr(&h,K(85fa970),x[8],4,old==x[2]?0:old);x[2]=old;
            if(x[2]!=x[9])stop(&h,4,K(85fa9a4),K(85fa9a4),0);
        }
        x[0]=x[21];restore(&h,K(85fa980),*sp+0x20,&x[29],&x[30]);restore(&h,K(85fa984),*sp+0x10,&x[20],&x[19]);
        restore(&h,K(85fa988),*sp,&x[22],&x[21]);*sp+=0x30;
        x[19]=x[0];x[16]=rd(&h,K(85fa7e4),x[20],8);x[16]+=0x28;
        x[8]=rd(&h,K(85fa7f4),x[16],8);x[9]=x[16];x[0]=x[20];x[17]=disc(x[9],0x3a87);x[30]=K(85fa80c);
        if(x[8]!=K(8580b2c))stop(&h,4,K(85fa808),x[8],0);
        x[16]=rd(&h,K(8580b30),x[0],8);x[16]+=0x50;x[8]=rd(&h,K(8580b40),x[16],8);x[2]=x[16];x[16]=x[8];x[1]=0;x[17]=disc(x[2],0xbe60);
        if(x[16]!=K(85bfc48))stop(&h,4,K(8580b58),x[16],0);
        x[8]=rd(&h,K(85bfc4c),x[0]+0xc,1);
        if(x[8]&4)stop(&h,4,K(85bfc80),K(85bfc80),0);
        x[16]=rd(&h,K(85bfc54),x[0],8);x[16]+=0x58;x[8]=rd(&h,K(85bfc64),x[16],8);x[3]=x[16];x[16]=x[8];x[2]=1;x[17]=disc(x[3],0x32e5);
        if(x[16]!=K(85bfc34))stop(&h,4,K(85bfc7c),x[16],0);
        x[8]=rd(&h,K(85bfc38),x[0]+0xc,1);if(x[8]&4)stop(&h,4,K(85bfc44),K(85bfc44),0);
        *sp-=0x30;pair(&h,K(858077c),*sp+0x20,x[29],x[30]);x[29]=*sp+0x20;
        x[8]=UINT32_MAX;x[9]=0xfffe;x[10]=0xffff;x[11]=rd(&h,K(85807a0),x[0]+8,4);
        if(!((uint32_t)x[9]&~(uint32_t)x[11]))stop(&h,4,K(8580818),K(8580818),0);
        x[13]=(uint32_t)(x[11]+x[8]);x[14]=x[13]&0xffff;x[12]=x[14]<x[2]?x[10]:x[13];x[15]=x[0]+8;
        x[16]=rd(&h,K(85807c4),x[15],4);wr(&h,K(85807c4),x[15],4,x[16]==x[11]?x[12]:x[16]);
        if(x[16]!=x[11] || x[14]<(x[13]>>16) || x[12]==0xffff)stop(&h,4,K(85807c8),K(85807c8),0);
        x[8]=0xffff;restore(&h,K(8580818),*sp+0x20,&x[29],&x[30]);*sp+=0x30;
        x[0]=x[19];restore(&h,K(85fa810),*sp+0x10,&x[29],&x[30]);restore(&h,K(85fa814),*sp,&x[20],&x[19]);*sp+=0x20;
        x[24]=x[0];if(!x[21] || x[24] || !(x[20]&1))stop(&h,4,K(85fa190),K(85fa190),0);
        x[8]=rd(&h,K(85fa1a8),K(7ae56cc),4)&0xfffff0;
        if(x[8]<0x50)stop(&h,4,K(85fa1b8),K(85fa1b8),0);
        x[0]=K(7ae56a0);x[1]=4;x[30]=K(85fa1e8);
        *sp-=0x10;pair(&h,K(802710c),*sp,x[29],x[30]);x[29]=*sp;x[9]=0xd1000;
        x[8]=rd(&h,K(802711c),x[0],8);stop(&h,4,K(8027120),K(8027120),0);
    }else stop(&h,4,entry,entry,0);
    r->stop=x[30];r->value=x[0];r->returned=1;return 0;
}
