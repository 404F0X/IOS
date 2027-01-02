/* Normal registry iterator: native allocation, shared locks, empty parent map,
 * destruction and the ordinary device-property miss return. */
#include "apfs_iterator.h"
#include "../typed_heap/iomalloc_allocator.h"
#include <setjmp.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus *b;apfs_query_result *r;jmp_buf j;} H;
static _Noreturn void stop(H *h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->j,1);}
static U rd(H *h,U pc,U a,unsigned n){U v=0;if(!h->b->read(h->b->opaque,pc,a,n,&v)){stop(h,1,pc,a,n);}h->r->reads++;return n==8?v:v&((UINT64_C(1)<<(8*n))-1);}
static void wr(H *h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;if(!h->b->write(h->b->opaque,pc,a,n,v)){stop(h,2,pc,a,n);}h->r->writes++;}
static U mrs(H *h,U pc,U word){U v=0;if(!h->b->action(h->b->opaque,8,pc,word,&v)){stop(h,3,pc,word,0);}h->r->actions++;return v;}
static void pair(H *h,U p,U a,U l,U r){wr(h,p,a,8,l);wr(h,p,a+8,8,r);}
static void restore(H *h,U p,U a,U *l,U *r){*l=rd(h,p,a,8);*r=rd(h,p,a+8,8);}
static U disc(U p,U d){return (p&UINT64_C(0xffffffffffff))|(d<<48);}
static void vc(H *h,U x[31],U object,U slot,U first,U load,U d,U expected,U ret){
    x[16]=rd(h,first,object,8);x[17]=disc(object,0xcda1);x[16]+=slot;
    x[8]=rd(h,load,x[16],8);x[9]=x[16];x[17]=disc(x[9],d);
    if(x[8]!=expected){stop(h,4,load+0x14,x[8],0);}if(ret)x[30]=ret;
}
static void enter3(H *h,U x[31],U *sp,U p){*sp-=0x30;pair(h,p,*sp,x[22],x[21]);pair(h,p+4,*sp+0x10,x[20],x[19]);pair(h,p+8,*sp+0x20,x[29],x[30]);x[29]=*sp+0x20;}
static void leave3(H *h,U x[31],U *sp,U p){restore(h,p,*sp+0x20,&x[29],&x[30]);restore(h,p+4,*sp+0x10,&x[20],&x[19]);restore(h,p+8,*sp,&x[22],&x[21]);*sp+=0x30;}
static void shared(H *h,U x[31],U *sp){
    *sp-=0x20;pair(h,K(802dcc4),*sp+0x10,x[29],x[30]);x[29]=*sp+0x10;x[8]=x[0]+8;
    x[10]=rd(h,K(802dcd0),x[0]+0xa,2);x[9]=mrs(h,K(802dcd4),UINT64_C(0xd538d089));
    if(x[10]&0x40){x[10]=(uint32_t)(rd(h,K(802dd00),x[9]+0x204,4)+1);wr(h,K(802dd08),x[9]+0x204,4,x[10]);}
    else if(!rd(h,K(802dcdc),x[9]+0x1a8,4)){stop(h,4,K(802dce4),K(802dce4),0);}
    x[9]=rd(h,K(802dd0c),x[8],4);x[10]=0xd0000;if(x[9]&x[10]){stop(h,4,K(802dd3c),K(802dd3c),0);}
    x[10]=(uint32_t)(x[9]+1);x[11]=rd(h,K(802dd24),x[8],4);wr(h,K(802dd24),x[8],4,x[11]==x[9]?x[10]:x[11]);
    if(x[11]!=x[9]){stop(h,4,K(802dd0c),K(802dd0c),0);}
    restore(h,K(802dd30),*sp+0x10,&x[29],&x[30]);*sp+=0x20;
}
static void unlock(H *h,U x[31],U *sp){
    *sp-=0x40;pair(h,K(802e734),*sp+0x10,x[22],x[21]);pair(h,K(802e738),*sp+0x20,x[20],x[19]);pair(h,K(802e73c),*sp+0x30,x[29],x[30]);x[29]=*sp+0x30;
    x[19]=x[0];x[11]=0;x[8]=x[0]+8;x[9]=0xffdfffff;x[10]=0xffcfffff;x[21]=rd(h,K(802e760),x[8],4);
    if((x[21]&0x10000) || !(x[21]&0xffff)){stop(h,4,K(802e764),K(802e764),0);}
    x[20]=x[21]&0xffff;x[12]=(uint32_t)(x[21]-1);
    if(!(x[12]&0xffff)){
        x[13]=x[12]&0xffefffff;x[14]=(x[21]&0x20000)?x[9]:x[10];x[12]&=x[14];if(!(x[21]&0x200000))x[12]=x[13];
    }
    x[13]=rd(h,K(802e7e4),x[8],4);wr(h,K(802e7e4),x[8],4,x[13]==x[21]?x[12]:x[13]);
    if(x[13]!=x[21]){stop(h,4,K(802e760),K(802e760),0);}x[22]=x[21]>>16;
    if(x[22]&0x70){stop(h,4,K(802e7fc),K(802e7fc),0);}
    if(!(x[21]&0xfffe)){x[8]=1;x[9]=!(x[21]&0x20000);}
    x[8]=1;x[0]=x[20]?1:2;
    restore(h,K(802e870),*sp+0x30,&x[29],&x[30]);restore(h,K(802e874),*sp+0x20,&x[20],&x[19]);restore(h,K(802e878),*sp+0x10,&x[22],&x[21]);*sp+=0x40;
}
static void retain(H *h,U x[31],U *sp){
    /* OSObject::retain -> taggedRetain, normal one-reference owner. */
    x[16]=rd(h,K(8580b60),x[0],8);x[16]+=0x48;x[8]=rd(h,K(8580b70),x[16],8);x[2]=x[16];x[16]=x[8];x[1]=0;x[17]=disc(x[2],0x5635);
    if(x[16]!=K(85808f4)){stop(h,4,K(8580b88),x[16],0);}
    *sp-=0x20;pair(h,K(85808fc),*sp+0x10,x[29],x[30]);x[29]=*sp+0x10;x[8]=1;x[9]=0xfffe;
    x[10]=rd(h,K(858091c),x[0]+8,4);if(!((uint32_t)x[9]&~(uint32_t)x[10])){stop(h,4,K(8580944),K(8580944),0);}
    x[11]=(uint32_t)(x[10]+1);x[12]=x[0]+8;x[13]=rd(h,K(8580934),x[12],4);wr(h,K(8580934),x[12],4,x[13]==x[10]?x[11]:x[13]);
    if(x[13]!=x[10]){stop(h,4,K(858091c),K(858091c),0);}
    restore(h,K(8580948),*sp+0x10,&x[29],&x[30]);*sp+=0x20;
}
static void isvalid(H *h,U x[31],U *sp){
    enter3(h,x,sp,K(85f7b58));x[19]=x[0];x[21]=rd(h,K(85f7b6c),x[0]+0x28,8);
    x[0]=K(aba21a0);x[30]=K(85f7b7c);shared(h,x,sp);x[8]=rd(h,K(85f7b7c),x[19]+0x48,4);
    x[9]=(uint32_t)~x[8];x[20]=(uint32_t)x[9]>>31;
    if((x[8]&0x80000000)||!x[21]){stop(h,4,K(85f7bdc),K(85f7bdc),0);}
    x[8]=rd(h,K(85f7b90),x[19]+0x28,8);x[0]=rd(h,K(85f7b94),x[8]+0x10,8);
    if(x[0]){stop(h,4,K(85f7b9c),K(85f7b9c),0);}x[20]=1;
    x[21]=rd(h,K(85f7bd4),x[21],8);if(x[21]){stop(h,4,K(85f7b90),K(85f7b90),0);}
    x[0]=K(aba21a0);x[30]=K(85f7be8);unlock(h,x,sp);x[0]=x[20];leave3(h,x,sp,K(85f7bec));
}
static void exitentry(H *h,U x[31],U *sp){
    enter3(h,x,sp,K(85f7548));x[20]=x[0];x[19]=rd(h,K(85f755c),x[0]+0x28,8);x[0]=rd(h,K(85f7560),x[19]+0x10,8);
    if(x[0]){stop(h,4,K(85f7568),K(85f7568),0);}x[21]=x[20]+0x10;
    if(x[19]!=x[21]){stop(h,4,K(85f75d4),K(85f75d4),0);}x[0]=0;leave3(h,x,sp,K(85f7620));
}
static void release(H *,U[31],U *,const upl_context_free_cpu *);
static void reset(H *h,U x[31],U *sp){
    *sp-=0x20;pair(h,K(85f7c00),*sp,x[20],x[19]);pair(h,K(85f7c04),*sp+0x10,x[29],x[30]);x[29]=*sp+0x10;x[19]=x[0];
    vc(h,x,x[19],0xb8,K(85f7c10),K(85f7c20),0xaeaf,K(85f7544),K(85f7c38));x[0]=x[19];exitentry(h,x,sp);
    if(x[0]){stop(h,4,K(85f7c10),K(85f7c10),0);}x[0]=rd(h,K(85f7c3c),x[19]+0x38,8);
    if(x[0]){stop(h,4,K(85f7c44),K(85f7c44),0);}
    x[9]=rd(h,K(85f7c6c),x[19]+0x28,8);x[8]=rd(h,K(85f7c6c),x[19]+0x30,8);wr(h,K(85f7c70),x[9]+8,8,x[8]);
    x[8]=rd(h,K(85f7c74),x[19]+0x48,4)&0x7fffffff;wr(h,K(85f7c7c),x[19]+0x48,4,x[8]);
    restore(h,K(85f7c80),*sp+0x10,&x[29],&x[30]);restore(h,K(85f7c84),*sp,&x[20],&x[19]);*sp+=0x20;
}
static void destroy(H *h,U x[31],U *sp,const upl_context_free_cpu *cpu){
    *sp-=0x20;pair(h,K(85f7c90),*sp,x[20],x[19]);pair(h,K(85f7c94),*sp+0x10,x[29],x[30]);x[29]=*sp+0x10;x[19]=x[0];
    vc(h,x,x[0],0x78,K(85f7ca0),K(85f7cb0),0x783e,K(85f7bfc),K(85f7cc4));reset(h,x,sp);
    x[0]=rd(h,K(85f7cc4),x[19]+0x30,8);if(x[0]){
        vc(h,x,x[0],0x28,K(85f7ccc),K(85f7cdc),0x3a87,K(8580b2c),K(85f7cf0));release(h,x,sp,cpu);
    }
    vc(h,x,x[19],0x38,K(85f7cf0),K(85f7d00),0xfffc,K(85f7d58),K(85f7d18));x[0]=K(aba21c8);
    x[30]=K(85f7d20);*sp-=0x40;pair(h,K(857ee54),*sp+0x10,x[22],x[21]);pair(h,K(857ee58),*sp+0x20,x[20],x[19]);pair(h,K(857ee5c),*sp+0x30,x[29],x[30]);x[29]=*sp+0x30;
    x[19]=x[0];x[8]=x[0]+0x24;x[9]=UINT32_MAX;U old=rd(h,K(857ee70),x[8],4);wr(h,K(857ee70),x[8],4,old-1);x[8]=old;
    if(old==1){stop(h,4,K(857ee7c),K(857ee7c),0);}x[8]=rd(h,K(857ee88),x[19]+0x24,4);if(x[8]&0x80000000){stop(h,4,K(857ee90),K(857ee90),0);}
    restore(h,K(857eee8),*sp+0x30,&x[29],&x[30]);restore(h,K(857eeec),*sp+0x20,&x[20],&x[19]);restore(h,K(857eef0),*sp+0x10,&x[22],&x[21]);*sp+=0x40;
    vc(h,x,x[19],8,K(85f7d20),K(85f7d30),0x56b7,K(85f7d68),0);x[1]=x[16];x[16]=x[8];x[0]=x[19];
    restore(h,K(85f7d40),*sp+0x10,&x[29],&x[30]);restore(h,K(85f7d44),*sp,&x[20],&x[19]);*sp+=0x20;x[17]=disc(x[1],0x56b7);
    x[1]=x[0];x[8]=UINT64_MAX;wr(h,K(85f7d74),x[0],8,x[8]);x[0]=K(7ae56a0);x[2]=0x50;
    *sp-=0x20;pair(h,K(85812b0),*sp,x[20],x[19]);pair(h,K(85812b4),*sp+0x10,x[29],x[30]);x[29]=*sp+0x10;x[19]=x[2];
    x[8]=rd(h,K(85812c0),x[0]+0x2c,4);x[2]=x[8]&0xffffff;if(x[2]<x[19]){stop(h,4,K(85812d0),K(85812d0),0);}
    x[8]=rd(h,K(85812e0),x[0],8);if(!x[8]){stop(h,4,K(85812f0),K(85812f0),0);}
    U a[4]={x[0],x[1],x[2],x[3]};upl_context_free_result f;x[30]=K(85812ec);
    upl_context_free_reference_cpu(h->b,K(808d6a0),a,x[30],cpu,0,0,&f);h->r->reads+=f.reads;h->r->writes+=f.writes;h->r->actions+=f.actions;
    if(f.status||!f.returned){stop(h,f.status?f.status:4,f.stop,f.missing,f.width);}
    x[8]=-x[19];x[9]=K(aba38c0);old=rd(h,K(8581308),x[9],8);wr(h,K(8581308),x[9],8,old+x[8]);x[8]=old;
    restore(h,K(858130c),*sp+0x10,&x[29],&x[30]);restore(h,K(8581310),*sp,&x[20],&x[19]);*sp+=0x20;
}
static void release(H *h,U x[31],U *sp,const upl_context_free_cpu *cpu){
    x[16]=rd(h,K(8580b30),x[0],8);x[16]+=0x50;x[8]=rd(h,K(8580b40),x[16],8);x[2]=x[16];x[16]=x[8];x[1]=0;x[17]=disc(x[2],0xbe60);
    if(x[16]!=K(85808c4)){stop(h,4,K(8580b58),x[16],0);}
    x[16]=rd(h,K(85808c8),x[0],8);x[16]+=0x58;x[8]=rd(h,K(85808d8),x[16],8);x[3]=x[16];x[16]=x[8];x[2]=1;x[17]=disc(x[3],0x32e5);
    if(x[16]!=K(8580774)){stop(h,4,K(85808f0),x[16],0);}
    *sp-=0x30;pair(h,K(858077c),*sp+0x20,x[29],x[30]);x[29]=*sp+0x20;x[8]=UINT32_MAX;x[9]=0xfffe;x[10]=0xffff;
    x[11]=rd(h,K(85807a0),x[0]+8,4);if(!((uint32_t)x[9]&~(uint32_t)x[11])){stop(h,4,K(8580818),K(8580818),0);}
    x[13]=(uint32_t)(x[11]-1);x[14]=x[13]&0xffff;x[12]=x[14]<x[2]?x[10]:x[13];x[15]=x[0]+8;
    x[16]=rd(h,K(85807c4),x[15],4);wr(h,K(85807c4),x[15],4,x[16]==x[11]?x[12]:x[16]);
    if(x[16]!=x[11] || x[14]<(x[13]>>16)){stop(h,4,K(85807c8),K(85807c8),0);}x[8]=0xffff;
    if(x[12]!=x[8]){restore(h,K(8580818),*sp+0x20,&x[29],&x[30]);*sp+=0x30;return;}
    vc(h,x,x[0],0x70,K(85807e4),K(85807f4),0xedc5,K(85f7c8c),0);x[1]=x[16];x[16]=x[8];
    restore(h,K(8580800),*sp+0x20,&x[29],&x[30]);*sp+=0x30;x[17]=disc(x[1],0xedc5);destroy(h,x,sp,cpu);
}
int apfs_iterator_reference(const mapper_bus *b,U entry,U x[31],U *sp,const upl_context_free_cpu *cpu,apfs_query_result *r){
    if(!b||!x||!sp||!r){return 4;}*r=(apfs_query_result){0};H h={.b=b,.r=r};if(setjmp(h.j))return (int)r->status;
    if(entry==K(802711c)){
        x[8]=rd(&h,entry,x[0],8);if(!x[8]){stop(&h,4,K(802716c),K(802716c),0);}x[10]=x[1]&7;x[1]=rd(&h,K(8027128),x[0]+8,8);
        x[11]=mrs(&h,K(802712c),UINT64_C(0xd538d08b));x[11]=rd(&h,K(8027130),x[11]+0x1a0,8);x[11]=(U)(uint32_t)(int32_t)(int16_t)rd(&h,K(8027134),x[11],2)<<14;
        x[11]=rd(&h,K(8027140),x[1]+x[11]+0x1c,4);if(!x[11]){stop(&h,4,K(8027154),K(8027154),0);}x[9]=0xd1000;x[2]=x[10]|x[9];x[0]=x[8];
        U a[4]={x[0],x[1],x[2],x[3]};iomalloc_allocator_result f;iomalloc_zone_cache_reference(b,K(8088eb0),a,K(8027164),0,0,&f);
        r->reads+=f.reads;r->writes+=f.writes;r->actions+=f.actions;if(f.status||!f.returned){stop(&h,f.status?f.status:4,f.stop,f.missing,f.width);}x[0]=f.value;
        restore(&h,K(8027164),*sp,&x[29],&x[30]);*sp+=0x10;x[22]=x[0];x[8]=K(aba38c0);x[9]=0x50;
        U old=rd(&h,K(85fa1f8),x[8],8);wr(&h,K(85fa1f8),x[8],8,old+x[9]);x[8]=1;wr(&h,K(85fa200),x[0]+8,4,x[8]);x[16]=K(7a93e88);x[17]=disc(x[0],0xcda1);wr(&h,K(85fa21c),x[0],8,x[16]);
        x[9]=K(aba21c8);x[10]=x[9]+0x24;old=rd(&h,K(85fa22c),x[10],4);wr(&h,K(85fa22c),x[10],4,old+1);x[10]=old;if(!old){stop(&h,4,K(85fa234),K(85fa234),0);}
        vc(&h,x,x[22],0x68,K(85fa23c),K(85fa24c),0x4a6a,K(8580768),K(85fa264));x[0]=1;
        vc(&h,x,x[23],0x20,K(85fa268),K(85fa278),0x2e4a,K(8580b5c),K(85fa290));x[0]=x[23];retain(&h,x,sp);
        x[8]=x[22]+0x10;pair(&h,K(85fa294),x[22]+0x28,x[8],x[23]);wr(&h,K(85fa298),x[22]+0x18,8,x[23]);wr(&h,K(85fa29c),x[22]+0x40,8,x[21]);x[8]=(uint32_t)x[20]&0x7fffffff;wr(&h,K(85fa2a4),x[22]+0x48,4,x[8]);
        vc(&h,x,x[22],0x88,K(85fa2a8),K(85fa2b8),0x1ac8,K(85f7b14),K(85fa2d0));x[0]=x[22];
        x[16]=rd(&h,K(85f7b18),x[0],8);x[1]=x[16];x[8]=rd(&h,K(85f7b2c),x[0]+0x48,1);if(!(x[8]&1)){stop(&h,4,K(85f7b34),K(85f7b34),0);}
        x[1]+=0x98;x[16]=rd(&h,K(85f7b44),x[1],8);x[17]=disc(x[1],0xaac7);if(x[16]!=K(85f772c)){stop(&h,4,K(85f7b50),x[16],0);}
        enter3(&h,x,sp,K(85f7730));x[19]=x[0];vc(&h,x,x[19],0x90,K(85f7744),K(85f7754),0x82b7,K(85f78b8),K(85f776c));x[0]=x[19];
        enter3(&h,x,sp,K(85f78bc));x[19]=x[0];r->stop=K(85f78d0);
    }else if(entry==K(85f78d0)){
        x[0]=K(aba21a0);x[30]=K(85f78dc);shared(&h,x,sp);x[8]=rd(&h,K(85f78dc),x[19]+0x28,8);x[9]=rd(&h,K(85f78e0),x[8]+0x10,8);if(x[9]){stop(&h,4,K(85f78e8),K(85f78e8),0);}
        vc(&h,x,x[19],0x80,K(85f7918),K(85f7928),0x6653,K(85f7b54),K(85f7940));x[0]=x[19];isvalid(&h,x,sp);
        if(!x[0]){stop(&h,4,K(85f7940),K(85f7940),0);}x[8]=rd(&h,K(85f7944),x[19]+0x28,8);x[8]=rd(&h,K(85f7948),x[8]+8,8);if(!x[8]){stop(&h,4,K(85f794c),K(85f794c),0);}
        x[9]=rd(&h,K(85f7950),x[19]+0x40,8);x[10]=rd(&h,K(85f7954),x[19]+0x48,1);if(!(x[10]&2)||!x[9]){stop(&h,4,K(85f796c),K(85f796c),0);}
        x[0]=rd(&h,K(85f7970),x[8]+0x18,8);stop(&h,4,K(85f7974),K(85f7974),0);
    }else if(entry==K(85f7970)){
        x[0]=rd(&h,entry,x[8]+0x18,8);x[1]=rd(&h,K(85f7974),x[9]+0x18,8);
        vc(&h,x,x[0],0x128,K(85f7978),K(85f7990),0x5837,K(8587dcc),K(85f79a4));
        if(!x[1]){stop(&h,4,K(8587dd0),K(8587dd0),0);}x[8]=rd(&h,K(8587dd4),x[0]+0x14,4);if(x[8]){stop(&h,4,K(8587dd8),K(8587dd8),0);}x[0]=0;x[20]=0;
        x[8]=rd(&h,K(85f7a44),x[19]+0x28,8);x[0]=rd(&h,K(85f7a48),x[8]+0x10,8);if(x[0]){stop(&h,4,K(85f7a50),K(85f7a50),0);}x[20]=0;
        x[8]=rd(&h,K(85f7aec),x[19]+0x28,8);wr(&h,K(85f7af0),x[8]+8,8,x[20]);x[0]=K(aba21a0);x[30]=K(85f7b00);unlock(&h,x,sp);x[0]=x[20];leave3(&h,x,sp,K(85f7b04));
        vc(&h,x,x[19],0xb8,K(85f7770),K(85f7780),0xaeaf,K(85f7544),K(85f7798));x[0]=x[19];exitentry(&h,x,sp);if(x[0]){stop(&h,4,K(85f7744),K(85f7744),0);}
        x[20]=0;x[0]=x[20];leave3(&h,x,sp,K(85f78a8));x[24]=0;r->stop=K(85fa314);
    }else if(entry==K(85fa314)){
        vc(&h,x,x[22],0x28,K(85fa314),K(85fa324),0x3a87,K(8580b2c),K(85fa33c));x[0]=x[22];release(&h,x,sp,cpu);
        x[0]=x[24];restore(&h,K(85fa340),*sp+0x30,&x[29],&x[30]);restore(&h,K(85fa344),*sp+0x20,&x[20],&x[19]);restore(&h,K(85fa348),*sp+0x10,&x[22],&x[21]);restore(&h,K(85fa34c),*sp,&x[24],&x[23]);*sp+=0x40;
        U ret=x[30];if(ret!=K(a15db7c)&&ret!=K(a15de3c)){stop(&h,4,ret,ret,0);}
        U pc=ret;x[8]=rd(&h,pc+4,K(7e9a1a8),8);x[1]=rd(&h,pc+8,x[8],8);x[30]=pc+0x10;
        *sp-=0x20;pair(&h,K(857da18),*sp,x[20],x[19]);pair(&h,K(857da1c),*sp+0x10,x[29],x[30]);x[29]=*sp+0x10;x[19]=x[0];
        if(x[0]){stop(&h,4,K(857da2c),K(857da2c),0);}
        /* Null cast epilogue, followed by the driver's real zero writer. */
        restore(&h,K(857da70),*sp+0x10,&x[29],&x[30]);restore(&h,K(857da74),*sp,&x[20],&x[19]);*sp+=0x20;
        wr(&h,pc+0x10,x[19],4,0);x[21]=0;x[8]=rd(&h,K(a15d318),x[29]-0x60,8);x[9]=rd(&h,K(a15d320),K(7e9a218),8);x[9]=rd(&h,K(a15d324),x[9],8);
        if(x[9]!=x[8]){stop(&h,4,K(a15f200),K(a15f200),0);}x[0]=x[21];
        restore(&h,K(a15d334),*sp+0x120,&x[29],&x[30]);restore(&h,K(a15d338),*sp+0x110,&x[20],&x[19]);restore(&h,K(a15d33c),*sp+0x100,&x[22],&x[21]);restore(&h,K(a15d340),*sp+0xf0,&x[24],&x[23]);restore(&h,K(a15d344),*sp+0xe0,&x[26],&x[25]);restore(&h,K(a15d348),*sp+0xd0,&x[28],&x[27]);*sp+=0x130;
        r->stop=x[30];r->returned=1;
    }else if(entry==K(81dfd50)){
        return apfs_device_dispatch_return(b,x,sp,cpu,r);
    }else stop(&h,4,entry,entry,0);
    r->value=x[0];return 0;
}
