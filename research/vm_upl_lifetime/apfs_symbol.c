/* Normal OSSymbol objects and native cached-pool lookup for APFS properties.
 * Allocator, pool publication and registry inventory remain explicit inputs.
 * No symbol lookup, lock acquisition or property result is supplied as a call. */
#include "apfs_symbol.h"
#include <setjmp.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus *b;apfs_query_result *r;jmp_buf j;} H;
static _Noreturn void stop(H *h,unsigned s,U pc,U a,U n){
    h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->j,1);
}
static U rd(H *h,U pc,U a,unsigned n){
    U v=0;if(!h->b || !h->b->read || !h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);
    h->r->reads++;return n==8?v:v&((UINT64_C(1)<<(8*n))-1);
}
static void wr(H *h,U pc,U a,unsigned n,U v){
    if(n<8)v&=(UINT64_C(1)<<(8*n))-1;
    if(!h->b || !h->b->write || !h->b->write(h->b->opaque,pc,a,n,v))stop(h,2,pc,a,n);
    h->r->writes++;
}
static U action(H *h,unsigned kind,U pc,U operand){
    U v=0;if(!h->b || !h->b->action || !h->b->action(h->b->opaque,kind,pc,operand,&v))stop(h,3,pc,operand,0);
    h->r->actions++;return v;
}
static void pair(H *h,U pc,U a,U l,U r){wr(h,pc,a,8,l);wr(h,pc,a+8,8,r);}
static void restore(H *h,U pc,U a,U *l,U *r){*l=rd(h,pc,a,8);*r=rd(h,pc,a+8,8);}
int apfs_symbol_object_reference(const mapper_bus *b,U entry,U x[31],U *sp,
    const upl_context_free_cpu *cpu,apfs_query_result *r){
    (void)cpu;if(!r || !x || !sp)return 4;
    *r=(apfs_query_result){0};H h={.b=b,.r=r};if(setjmp(h.j))return (int)r->status;
    if(entry==K(85bfeb0)){
        x[8]=1;wr(&h,K(85bfeb4),x[0]+8,4,x[8]);x[16]=K(7a92ad0);
        x[17]=(x[0]&UINT64_C(0xffffffffffff))|UINT64_C(0xcda1000000000000);
        wr(&h,K(85bfed0),x[0],8,x[16]);x[9]=K(aba1968);
        x[10]=rd(&h,K(85bfee0),x[9]+0x24,4);wr(&h,K(85bfee0),x[9]+0x24,4,x[10]+1);
        if(!x[10])stop(&h,4,K(85bfee8),K(85bfee8),0);
        r->stop=K(85bfef0);
    }else if(entry==K(85c18a4)){
        wr(&h,K(85c18a4),*sp+0x28,8,x[0]);x[8]=1|((uint32_t)x[22]<<14);
        wr(&h,K(85c18b0),x[0]+0xc,4,x[8]);x[8]=x[0]+0x10;
        x[16]=(x[8]&UINT64_C(0xffffffffffff))|UINT64_C(0x1f0e000000000000);x[17]=x[19];
        wr(&h,K(85c18d4),x[8],8,x[17]);r->stop=K(85c18d8);
    }else if(entry==K(85c0bf0)){
        x[8]=rd(&h,K(85c0bf0),x[19],8);x[9]=rd(&h,K(85c0bf4),x[8]+0xc,4)|2;
        wr(&h,K(85c0bfc),x[8]+0xc,4,x[9]);
        if(x[21]){
            x[8]=rd(&h,K(85c0c04),x[19],8);x[9]=rd(&h,K(85c0c08),x[8]+0xc,4)|4;
            wr(&h,K(85c0c10),x[8]+0xc,4,x[9]);
        }
        r->stop=K(85c0c14);
    }else stop(&h,4,entry,entry,0);
    r->value=x[0];return 0;
}
/* Actual 7FC6820 vector loads, expressed as two ordered eight-byte beats. */
static void length(H *h,U x[31],U *sp){
    *sp-=16;pair(h,K(7fc6830),*sp,x[29],x[30]);x[29]=*sp;
    U start=x[0],a=start&~UINT64_C(15),words[2];
    words[0]=rd(h,K(7fc683c),a,8);words[1]=rd(h,K(7fc683c),a+8,8);
    (void)rd(h,K(7fc6844),K(7fc6800),8);(void)rd(h,K(7fc6844),K(7fc6808),8);
    U mask=K(7fc6810)-(start&15);
    (void)rd(h,K(7fc6850),mask,8);(void)rd(h,K(7fc6850),mask+8,8);
    for(;;){
        for(unsigned j=(unsigned)(start>a?start-a:0);j<16;j++)if(!((words[j/8]>>(8*(j%8)))&255)){
            x[0]=a+j-start;x[1]=j;x[2]=a;x[3]=j;x[4]=start&15;
            restore(h,K(7fc68b8),*sp,&x[29],&x[30]);*sp+=16;return;
        }
        a+=16;words[0]=rd(h,K(7fc6860),a,8);words[1]=rd(h,K(7fc6860),a+8,8);
        if(a-start>128)stop(h,4,K(7fc6860),K(7fc6860),0);
    }
}
static void copy(H *h,U x[31],U *sp){
    *sp-=16;pair(h,K(7fc0a54),*sp,x[29],x[30]);x[29]=*sp;x[3]=x[0];
    if(x[2]>=64)stop(h,4,K(7fc0a70),K(7fc0a70),0);
    while(x[2]>=8){x[6]=rd(h,K(7fc0af8),x[1],8);x[1]+=8;wr(h,K(7fc0afc),x[3],8,x[6]);x[3]+=8;x[2]-=8;}
    while(x[2]){x[6]=rd(h,K(7fc0b10),x[1]++,1);wr(h,K(7fc0b14),x[3]++,1,x[6]);x[2]--;}
    restore(h,K(7fc0b24),*sp,&x[29],&x[30]);*sp+=16;
}
int apfs_symbol_reference(const mapper_bus *b,U entry,U x[31],U *sp,
    const upl_context_free_cpu *cpu,apfs_query_result *r){
    (void)cpu;if(!r || !x || !sp)return 4;
    *r=(apfs_query_result){0};H h={.b=b,.r=r};if(setjmp(h.j))return (int)r->status;
    if(entry!=K(85c191c))stop(&h,4,entry,entry,0);
    *sp-=0x70;pair(&h,K(85c1924),*sp+0x30,x[24],x[23]);pair(&h,K(85c1928),*sp+0x40,x[22],x[21]);
    pair(&h,K(85c192c),*sp+0x50,x[20],x[19]);pair(&h,K(85c1930),*sp+0x60,x[29],x[30]);x[29]=*sp+0x60;
    x[19]=x[0];x[1]=0x3fffe;x[30]=K(85c1944);length(&h,x,sp);x[20]=x[0];
    x[0]=K(abf7878);x[1]=x[19];x[2]=x[20];x[30]=K(85c1974);
    *sp-=0xd0;pair(&h,K(85c0830),*sp+0x90,x[24],x[23]);pair(&h,K(85c0834),*sp+0xa0,x[22],x[21]);
    pair(&h,K(85c0838),*sp+0xb0,x[20],x[19]);pair(&h,K(85c083c),*sp+0xc0,x[29],x[30]);x[29]=*sp+0xc0;
    x[19]=x[2];x[24]=x[1];x[22]=x[0];x[8]=rd(&h,K(85c0858),K(ab4d000),8);wr(&h,K(85c085c),x[29]-0x38,8,x[8]);
    if(x[19]>=0x81)stop(&h,4,K(85c0930),K(85c0930),0);
    for(unsigned j=0;j<4;j++)for(unsigned k=0;k<4;k++)wr(&h,K(85c08bc)+4*j,*sp+0x60-0x20*j+8*k,8,0);
    x[23]=*sp;x[0]=*sp;x[1]=x[24];x[2]=x[19];x[30]=K(85c08e8);copy(&h,x,sp);x[20]=0;
    x[8]=action(&h,8,K(85c08ec),UINT64_C(0xd538d088));x[9]=rd(&h,K(85c08f0),x[8]+0x1a8,4)+1;
    wr(&h,K(85c08f8),x[8]+0x1a8,4,x[9]);x[8]=rd(&h,K(85c08fc),x[8]+0x1a0,8);
    x[8]=(U)(int64_t)(int16_t)rd(&h,K(85c0900),x[8],2);x[9]=K(ab3e188);
    x[10]=rd(&h,K(85c090c),x[9]+8,8);x[8]<<=7;x[9]=rd(&h,K(85c0914),x[9],8);
    wr(&h,K(85c0918),x[10]+x[8],8,x[9]);(void)action(&h,11,K(85c091c),UINT64_C(0xd5033bbf));
    x[8]=rd(&h,K(85c0920),x[22]+0x10,8);x[9]=0;x[10]=0;
    do{
        x[11]=rd(&h,K(85c099c),x[23]+x[9],1);
        x[10]=(uint32_t)(x[10]+x[11]);x[10]=(uint32_t)(x[10]+(x[10]<<10));x[10]=(uint32_t)(x[10]^(x[10]>>6));x[9]++;
    }while(x[9]!=x[19]);
    x[9]=(uint32_t)(x[10]+(x[10]<<3));U shift=x[8]>>48;
    x[10]=UINT64_MAX>>(shift&63);x[8]|=UINT64_C(0xffff000000000000);
    x[9]=(uint32_t)(x[9]^(x[9]>>11));x[9]=(uint32_t)(x[9]+(x[9]<<15));x[9]=(uint32_t)x[9]&(uint32_t)x[10];
    x[22]=rd(&h,K(85c09d8),x[8]+x[9]*8,8);
    if(!x[22])stop(&h,4,K(85c09e0),K(85c09e0),0);
    x[8]=x[22]-8;x[16]=rd(&h,K(85c0a78),x[8],8);x[21]=x[8]-0x10;
    x[17]=(x[8]&UINT64_C(0xffffffffffff))|UINT64_C(0x1f0e000000000000);
    x[8]=rd(&h,K(85c0a90),x[21]+0xc,4);x[8]=(uint32_t)((x[8]>>14)-1);
    if(x[19]!=x[8])stop(&h,4,K(85c0a6c),K(85c0a6c),0);
    x[0]=x[16];x[1]=x[23];x[2]=x[19];x[30]=K(85c0ab4);
    while(x[2]){
        x[8]=rd(&h,K(8125b5c),x[0],1);x[9]=rd(&h,K(8125b60),x[1],1);x[8]=(uint32_t)(x[8]-x[9]);
        if(x[8])stop(&h,4,K(8125b80),K(8125b80),0);
        x[1]++;x[0]++;x[2]--;
    }
    x[8]=0;x[0]=0;x[8]=rd(&h,K(85c0ab8),x[21]+0xc,1);
    if(!(x[8]&4)){
        x[8]=0xfffe;x[9]=rd(&h,K(85c0ac4),x[21]+8,4);
        if(!((uint32_t)x[8]&~(uint32_t)x[9]))stop(&h,4,K(85c0aec),K(85c0aec),0);
        x[10]=(uint32_t)(x[9]+1);x[11]=x[21]+8;x[12]=rd(&h,K(85c0adc),x[11],4);
        wr(&h,K(85c0adc),x[11],4,x[12]==x[9]?x[10]:x[12]);
        if(x[12]!=x[9])stop(&h,4,K(85c0ac4),K(85c0ac4),0);
    }
    x[8]=action(&h,8,K(85c09e4),UINT64_C(0xd538d088));x[9]=rd(&h,K(85c09e8),x[8]+0x1a0,8);
    x[9]=(U)(int64_t)(int16_t)rd(&h,K(85c09ec),x[9],2);x[10]=rd(&h,K(85c09f4),K(ab3e190),8);
    x[9]=x[10]+(x[9]<<7);wr(&h,K(85c09fc),x[9],8,0);x[9]=rd(&h,K(85c0a00),x[8]+0x1a8,4);
    if(!x[9])stop(&h,4,K(85c0b98),K(85c0b98),0);
    x[9]=(uint32_t)(x[9]-1);wr(&h,K(85c0a0c),x[8]+0x1a8,4,x[9]);
    if(!x[9])stop(&h,4,K(85c0a14),K(85c0a14),0);
    x[8]=rd(&h,K(85c0a38),x[29]-0x38,8);x[9]=rd(&h,K(85c0a44),K(ab4d000),8);
    if(x[8]!=x[9])stop(&h,4,K(85c0ba8),K(85c0ba8),0);
    x[0]=x[21];
    restore(&h,K(85c0a54),*sp+0xc0,&x[29],&x[30]);restore(&h,K(85c0a58),*sp+0xb0,&x[20],&x[19]);
    restore(&h,K(85c0a5c),*sp+0xa0,&x[22],&x[21]);restore(&h,K(85c0a60),*sp+0x90,&x[24],&x[23]);*sp+=0xd0;
    restore(&h,K(85c1978),*sp+0x60,&x[29],&x[30]);restore(&h,K(85c197c),*sp+0x50,&x[20],&x[19]);
    restore(&h,K(85c1980),*sp+0x40,&x[22],&x[21]);restore(&h,K(85c1984),*sp+0x30,&x[24],&x[23]);*sp+=0x70;
    x[20]=x[0];x[16]=rd(&h,K(85fa7ac),x[19],8);x[17]=0x108;x[16]+=x[17];
    x[8]=rd(&h,K(85fa7c4),x[16],8);x[9]=x[16];x[0]=x[19];x[1]=x[20];
    x[17]=(x[9]&UINT64_C(0xffffffffffff))|UINT64_C(0x82eb000000000000);x[30]=K(85fa7e0);
    if(x[8]!=K(85fa8ac))stop(&h,4,K(85fa7dc),x[8],0);
    *sp-=0x30;pair(&h,K(85fa8b0),*sp,x[22],x[21]);pair(&h,K(85fa8b4),*sp+0x10,x[20],x[19]);pair(&h,K(85fa8b8),*sp+0x20,x[29],x[30]);
    x[29]=*sp+0x20;x[21]=x[1];x[20]=x[0];x[8]=rd(&h,K(85fa8c8),x[0]+0x10,8);x[22]=rd(&h,K(85fa8cc),x[8],8);
    x[8]=rd(&h,K(85fa8d0),x[22]+0x18,8);x[19]=action(&h,8,K(85fa8d4),UINT64_C(0xd538d093));
    if(x[8]==x[19])stop(&h,4,K(85fa904),K(85fa904),0);
    x[8]=0;x[9]=rd(&h,K(85fa8e4),x[19]+0x4a0,4);x[10]=x[22]+8;x[8]=rd(&h,K(85fa8ec),x[10],8);
    wr(&h,K(85fa8ec),x[10],8,x[8]?x[8]:x[9]);if(x[8])stop(&h,4,K(85fa990),K(85fa990),0);
    wr(&h,K(85fa8f8),x[22]+0x18,8,x[19]);x[8]=1;wr(&h,K(85fa90c),x[22]+0x20,4,x[8]);
    x[0]=rd(&h,K(85fa910),x[20]+0x20,8);stop(&h,4,K(85fa914),K(85fa914),0);
}
