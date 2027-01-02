/* APFS's default logical-block-size callback, real specfs and ordinary
 * IOMediaBSDClient minor-table read, followed by publication in the wrapper. */
#include "apfs_device.h"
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
static void context(Host *h,U pc,U x[31],U *sp,const upl_context_free_cpu *cpu){
    apfs_query_result r;apfs_device_context_reference(h->b,pc,x,sp,cpu,&r);merge(h,&r);
    if(!r.returned)halt(h,4,r.stop,r.stop,0);
}
/* The callback and a saved getter frame share the same driver epilogue. */
static void writable_return(Host *h,U x[31],U *sp,unsigned *nzcv){
    x[0]=rd(h,K(a15997c),x[0]+0x9d,1);
    x[21]=0;wr(h,K(a15e160),x[19],4,x[0]);
    x[8]=rd(h,K(a15d318),x[29]-0x60,8);x[9]=K(7e9a000);
    x[9]=rd(h,K(a15d320),x[9]+0x218,8);
    x[9]=rd(h,K(a15d324),x[9],8);
    if(nzcv){
        U d=x[9]-x[8];
        *nzcv=(unsigned)((d>>63)<<3)|(!d<<2)|((x[9]>=x[8])<<1)
            |(unsigned)(((x[9]^x[8])&(x[9]^d))>>63);
    }
    if(x[9]!=x[8])halt(h,4,K(a15f200),K(a15f200),0);
    x[0]=x[21];
    x[29]=rd(h,K(a15d334),*sp+0x120,8);x[30]=rd(h,K(a15d334),*sp+0x128,8);
    x[20]=rd(h,K(a15d338),*sp+0x110,8);x[19]=rd(h,K(a15d338),*sp+0x118,8);
    x[22]=rd(h,K(a15d33c),*sp+0x100,8);x[21]=rd(h,K(a15d33c),*sp+0x108,8);
    x[24]=rd(h,K(a15d340),*sp+0xf0,8);x[23]=rd(h,K(a15d340),*sp+0xf8,8);
    x[26]=rd(h,K(a15d344),*sp+0xe0,8);x[25]=rd(h,K(a15d344),*sp+0xe8,8);
    x[28]=rd(h,K(a15d348),*sp+0xd0,8);x[27]=rd(h,K(a15d348),*sp+0xd8,8);*sp+=0x130;
}
/* Generic IOMedia ioctl: the property queries require the live service-plane
 * object. Its missing global is retained as an exact Bus read boundary. */
static void media_info(Host *h,U x[31],U *sp){
    *sp-=0x130;
    const unsigned regs[]={28,26,24,22,20,29};
    for(unsigned j=0;j<6;j++){
        unsigned reg=regs[j];U pc=K(a15d1f4)+j*4;
        wr(h,pc,*sp+0xd0+j*16,8,x[reg]);wr(h,pc,*sp+0xd8+j*16,8,x[reg==29?30:reg-1]);
    }
    x[29]=*sp+0x120;x[8]=rd(h,K(a15d214),K(7e9a218),8);
    x[8]=rd(h,K(a15d218),x[8],8);wr(h,K(a15d21c),x[29]-0x60,8,x[8]);
    x[8]=(uint32_t)x[0]&0xffffff;x[22]=K(adf6000);
    x[9]=rd(h,K(a15d228),x[22]+0x68,8);x[10]=rd(h,K(a15d22c),x[9]+8,4);
    if(x[10]<=x[8])halt(h,4,K(a15d314),K(a15d314),0);
    x[21]=x[0];x[9]=rd(h,K(a15d23c),x[9],8);x[8]>>=6;
    x[27]=rd(h,K(a15d244),x[9]+x[8]*8,8);x[28]=(uint32_t)x[0]&0x3f;
    x[23]=x[27]+x[28]*0x50;x[8]=rd(h,K(a15d254),x[23],1);x[9]=x[8]&5;
    if(x[9]!=1)halt(h,4,K(a15d314),K(a15d314),0);
    x[20]=x[4];x[4]=x[3];x[19]=x[2];x[2]=x[1];
    U pc,branch;
    if(x[2]==0x4004641d){
        x[16]=x[2]-0x40046417;x[17]=K(a15f20c);
        x[16]=(U)(int64_t)(int32_t)rd(h,K(a15d4d8),x[17]+x[16]*4,4);x[17]=K(a15d4dc);x[16]+=x[17];
        if(x[16]!=K(a15dae8))halt(h,4,K(a15d4e4),x[16],0);
        x[8]=x[27]+x[28]*0x50;x[0]=rd(h,K(a15daf4),x[8]+0x10,8);
        x[16]=rd(h,K(a15daf8),x[0],8);x[17]=(x[0]&UINT64_C(0xffffffffffff))|UINT64_C(0xcda1000000000000);
        x[17]=0x5d0;x[16]+=x[17];x[8]=rd(h,K(a15db10),x[16],8);x[9]=x[16];
        x[17]=(x[9]&UINT64_C(0xffffffffffff))|UINT64_C(0x4391000000000000);x[30]=K(a15db24);
        if(x[8]!=K(a159978))halt(h,4,K(a15db20),x[8],0);
        writable_return(h,x,sp,NULL);
        return;
    }
    x[16]=x[2]-0x40046448;x[17]=K(a15f228);
    x[16]=(U)(int64_t)(int32_t)rd(h,K(a15d388),x[17]+x[16]*4,4);x[17]=K(a15d38c);x[16]+=x[17];
    if(x[2]==0x4004644c){pc=K(a15db28);branch=K(a15db40);}
    else if(x[2]==0x4004644f){pc=K(a15dde8);branch=K(a15de00);}
    else if(x[2]==0x40046456){pc=K(a15ded0);branch=K(a15dee8);}
    else {halt(h,4,K(a15d394),x[16],0);}
    if(x[16]!=pc)halt(h,4,K(a15d394),x[16],0);
    x[8]=x[27]+x[28]*0x50;x[9]=rd(h,pc+0x10,K(7e9a238),8);
    x[0]=rd(h,pc+0x14,x[8]+0x10,8);x[2]=rd(h,branch,x[9],8);
    /* A supplied service-plane object must next enter the actual registry
     * property method; this slice never fabricates an absent property. */
    halt(h,4,branch+4,branch+4,0);
}
/* DKIOCGETBLOCKSIZE reads the minor entry's configured block size;
 * DKIOCGETBLOCKCOUNT divides the actual getSize field by that block size.
 * Every saved register is read back from the actual driver frame. */
static void media(Host *h,U x[31],U *sp){
    *sp-=0x50;
    const unsigned regs[]={26,24,22,20,29};
    for(unsigned j=0;j<5;j++){
        unsigned r=regs[j];U pc=K(a15f360)+4*j;
        wr(h,pc,*sp+16*j,8,x[r]);wr(h,pc,*sp+16*j+8,8,x[r==29?30:r-1]);
    }
    x[29]=*sp+0x40;x[8]=(uint32_t)x[0]&0xffffff;
    x[9]=rd(h,K(a15f380),K(adf6068),8);x[10]=rd(h,K(a15f384),x[9]+8,4);
    if(x[10]<=x[8])goto inactive;
    x[9]=rd(h,K(a15f390),x[9],8);x[8]>>=6;
    x[24]=rd(h,K(a15f398),x[9]+x[8]*8,8);x[25]=(uint32_t)x[0]&0x3f;
    x[8]=rd(h,K(a15f3a8),x[24]+x[25]*0x50,1);x[9]=5;x[8]&=5;
    if(x[8]!=1)goto inactive;
    x[20]=x[4];x[19]=x[2];
    if(x[1]==0x4004644c || x[1]==0x4004641d || x[1]==0x4004644f || x[1]==0x40046456){
        x[2]=x[19];x[4]=x[20];
        x[29]=rd(h,K(a15f760),*sp+0x40,8);x[30]=rd(h,K(a15f760),*sp+0x48,8);
        x[20]=rd(h,K(a15f764),*sp+0x30,8);x[19]=rd(h,K(a15f764),*sp+0x38,8);
        x[22]=rd(h,K(a15f768),*sp+0x20,8);x[21]=rd(h,K(a15f768),*sp+0x28,8);
        x[24]=rd(h,K(a15f76c),*sp+0x10,8);x[23]=rd(h,K(a15f76c),*sp+0x18,8);
        x[26]=rd(h,K(a15f770),*sp,8);x[25]=rd(h,K(a15f770),*sp+8,8);*sp+=0x50;
        media_info(h,x,sp);return;
    }
    if(x[1]==0x40086419){
        x[8]=0x50;x[21]=x[24]+x[25]*x[8]+0x20;
        x[8]=rd(h,K(a15f62c),x[21],8);
        if(!x[8]){
            x[20]=0;wr(h,K(a15f78c),x[19],8,0);goto restore;
        }
        x[8]=x[24]+x[25]*0x50;
        x[0]=rd(h,K(a15f63c),x[8]+0x10,8);
        x[16]=rd(h,K(a15f640),x[0],8);
        x[17]=(x[0]&UINT64_C(0xffffffffffff))|UINT64_C(0xcda1000000000000);
        x[17]=0x5a8;x[16]+=x[17];x[8]=rd(h,K(a15f658),x[16],8);x[9]=x[16];
        x[17]=(x[9]&UINT64_C(0xffffffffffff))|UINT64_C(0x6a9c000000000000);
        x[30]=K(a15f66c);
        if(x[8]!=K(a15992c)){
            h->r->pending=(service_table_call){.pc=K(a15f668),.target=x[8],
                .return_pc=x[30],.defined_argument_mask=1,.arguments={x[0]}};
            halt(h,4,x[8],x[8],0);
        }
        x[0]=rd(h,K(a159930),x[0]+0xa8,8);
        x[20]=0;x[8]=rd(h,K(a15f670),x[21],8);
        x[8]=x[8]?x[0]/x[8]:0;
        wr(h,K(a15f678),x[19],8,x[8]);goto restore;
    }
    if(x[1]!=0x40046418)halt(h,4,K(a15f46c),K(a15f46c),0);
    x[20]=0;x[8]=x[24]+x[25]*0x50;
    x[8]=rd(h,K(a15f47c),x[8]+0x20,8);wr(h,K(a15f480),x[19],4,x[8]);
    goto restore;
inactive:
    x[20]=9;
restore:
    x[0]=x[20];
    x[29]=rd(h,K(a15f428),*sp+0x40,8);x[30]=rd(h,K(a15f428),*sp+0x48,8);
    x[20]=rd(h,K(a15f42c),*sp+0x30,8);x[19]=rd(h,K(a15f42c),*sp+0x38,8);
    x[22]=rd(h,K(a15f430),*sp+0x20,8);x[21]=rd(h,K(a15f430),*sp+0x28,8);
    x[24]=rd(h,K(a15f434),*sp+0x10,8);x[23]=rd(h,K(a15f434),*sp+0x18,8);
    x[26]=rd(h,K(a15f438),*sp,8);x[25]=rd(h,K(a15f438),*sp+8,8);*sp+=0x50;
    if(x[30]!=K(81dfd50))halt(h,4,K(a15f43c),x[30],0);
}
int apfs_device_media_reference(const mapper_bus *b,U x[31],U *sp,
    const upl_context_free_cpu *cpu,apfs_query_result *r){
    (void)cpu;
    if(!r || !x || !sp)return 4;
    *r=(apfs_query_result){0};Host h={.b=b,.r=r};if(setjmp(h.escape))return (int)r->status;
    media(&h,x,sp);r->value=x[0];r->stop=x[30];r->returned=1;return 0;
}
int apfs_media_writable_reference(const mapper_bus *b,U entry,U x[31],U *sp,
    U q[64],unsigned *nzcv,U end,apfs_query_result *r){
    (void)q;
    if(!r || !x || !sp || !nzcv)return 4;
    *r=(apfs_query_result){0};Host h={.b=b,.r=r};
    if(setjmp(h.escape))return (int)r->status;
    if(entry!=K(a15997c) || end!=K(a6fa344) || x[30]!=K(a15db24))
        halt(&h,4,entry,entry,0);
    writable_return(&h,x,sp,nzcv);
    if(x[30]!=K(81dfd50))halt(&h,4,x[30],x[30],0);
    apfs_query_result part;
    apfs_device_dispatch_return(b,x,sp,NULL,&part);merge(&h,&part);
    if(!part.returned || part.stop!=K(a6fa28c))halt(&h,4,part.stop,part.stop,0);
    if(x[8]!=0x4004641d)halt(&h,4,part.stop,x[8],0);
    *nzcv=8; /* cmp x8, x9 at 81DFD60, 0x4004641d < 0x80046418 */
    if((uint32_t)x[0])halt(&h,4,K(a6fa290),K(a6fa290),0);
    x[0]=rd(&h,K(a6fa330),x[24],8);x[1]=x[25]+0x32;
    x[2]=*sp+0x24;x[3]=0;x[4]=x[23];
    r->stop=end;r->value=x[0];r->returned=1;return 0;
}
int apfs_device_geometry_reference(const mapper_bus *b,U x[31],U *sp,
    const upl_context_free_cpu *cpu,apfs_query_result *r){
    if(!r || !x || !sp)return 4;
    *r=(apfs_query_result){0};Host h={.b=b,.r=r};if(setjmp(h.escape))return (int)r->status;
    x[8]=rd(&h,K(a6fa73c),x[21],8);wr(&h,K(a6fa740),x[19],8,x[8]);
    x[8]=rd(&h,K(a6fa744),x[21]+8,8);x[9]=K(7f64ff0);x[10]=!x[8];
    if(!x[8])x[8]=x[9];
    wr(&h,K(a6fa75c),x[19]+0x4d8,8,x[8]);wr(&h,K(a6fa760),x[19]+0x4c0,1,x[10]);
    wr(&h,K(a6fa764),x[19]+0x4b8,8,0);x[8]=rd(&h,K(a6fa768),x[8],8);
    x[0]=x[19];x[17]=0x307a;x[30]=K(a6fa778);
    if(x[8]!=K(a6fa598))halt(&h,4,K(a6fa774),x[8],0);
    *sp-=0x40;
    wr(&h,K(a6fa5a0),*sp+0x20,8,x[20]);wr(&h,K(a6fa5a0),*sp+0x28,8,x[19]);
    wr(&h,K(a6fa5a4),*sp+0x30,8,x[29]);wr(&h,K(a6fa5a4),*sp+0x38,8,x[30]);
    x[29]=*sp+0x30;x[20]=x[0];wr(&h,K(a6fa5b0),*sp+0x18,8,0);
    x[0]=0;x[30]=K(a6fa5bc);context(&h,K(81d0c30),x,sp,cpu);x[19]=x[0];
    x[0]=rd(&h,K(a6fa5c0),x[20],8);x[2]=*sp+0x18;x[1]=0x40046418;x[3]=0;x[4]=x[19];x[30]=K(a6fa5dc);
    apfs_query_result part;apfs_device_dispatch_reference(b,x,sp,cpu,&part);merge(&h,&part);
    if(part.stop!=K(a15f35c))halt(&h,4,part.stop,part.stop,0);
    media(&h,x,sp);apfs_device_dispatch_return(b,x,sp,cpu,&part);merge(&h,&part);
    if(part.stop!=K(a6fa5dc) || !part.returned)halt(&h,4,part.stop,part.stop,0);
    if((uint32_t)x[0]){
        x[8]=rd(&h,K(a6fa5e0),x[20]+8,8);
        if(x[8])halt(&h,4,K(a6fa5e8),K(a6fa5e8),0);
        x[8]=K(795b05c);x[9]=0x59;
        wr(&h,K(a6fa61c),*sp,8,x[8]);wr(&h,K(a6fa61c),*sp+8,8,x[9]);
        x[0]=K(795b071);x[30]=K(a6fa62c);
        r->pending=(service_table_call){.pc=K(a6fa628),.target=K(a737ec4),.return_pc=x[30],
            .defined_argument_mask=1,.arguments={x[0]}};
        halt(&h,4,K(a737ec4),K(a737ec4),0);
    }
    x[0]=x[19];x[30]=K(a6fa63c);context(&h,K(81d0db0),x,sp,cpu);
    x[0]=rd(&h,K(a6fa63c),*sp+0x18,4);
    x[29]=rd(&h,K(a6fa640),*sp+0x30,8);x[30]=rd(&h,K(a6fa640),*sp+0x38,8);
    x[20]=rd(&h,K(a6fa644),*sp+0x20,8);x[19]=rd(&h,K(a6fa644),*sp+0x28,8);*sp+=0x40;
    if(x[30]!=K(a6fa778))halt(&h,4,K(a6fa64c),x[30],0);
    wr(&h,K(a6fa778),x[19]+0x4f4,4,x[0]);wr(&h,K(a6fa77c),x[19]+0x4f0,4,x[0]);
    r->value=x[0];r->stop=K(a6fa780);return 0;
}
