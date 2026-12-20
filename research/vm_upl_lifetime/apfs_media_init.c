/* Ordinary IOMedia::init field publication from the target KC.
 * X6 is the caller's explicit writable argument. Allocation and first-init
 * dependencies remain instruction boundaries; no call result is supplied. */
#include "apfs_media_init.h"
#include <setjmp.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000) + UINT64_C(0x##x))

typedef struct {const mapper_bus *b;apfs_query_result *r;jmp_buf escape;} Host;

static _Noreturn void halt(Host *h,unsigned status,U pc,U address,U width){
    h->r->status=status;h->r->stop=pc;h->r->missing=address;h->r->width=width;
    longjmp(h->escape,1);
}
static U rd(Host *h,U pc,U address,unsigned width){
    U value=0;
    if(!h->b->read(h->b->opaque,pc,address,width,&value))
        halt(h,1,pc,address,width);
    h->r->reads++;
    return width==8?value:value&((UINT64_C(1)<<(width*8))-1);
}
static void wr(Host *h,U pc,U address,unsigned width,U value){
    if(width<8)value&=(UINT64_C(1)<<(width*8))-1;
    if(!h->b->write(h->b->opaque,pc,address,width,value))
        halt(h,2,pc,address,width);
    h->r->writes++;
}
/* NZCV uses the same low nibble representation as apfs_parent_reference. */
static unsigned compare(U left,U right,unsigned bits){
    U mask=bits==64?UINT64_MAX:UINT64_C(0xffffffff);
    U sign=UINT64_C(1)<<(bits-1);
    left&=mask;right&=mask;
    U difference=(left-right)&mask;
    return (!!(difference&sign)<<3)|(!difference<<2)|((left>=right)<<1)
        |!!((left^right)&(left^difference)&sign);
}

int apfs_media_init_reference(const mapper_bus *b,U entry,U x[31],U *sp,
    U q[64],unsigned *nzcv,U end,apfs_query_result *r){
    (void)q;
    *r=(apfs_query_result){0};
    Host state={.b=b,.r=r},*h=&state;
    volatile U p=entry;
    volatile unsigned f=*nzcv;
    if(setjmp(state.escape)){*nzcv=f;return (int)r->status;}
    for(unsigned budget=0;budget<30000;budget++){
        if(p==end){r->stop=p;r->value=x[0];r->returned=1;*nzcv=f;return 0;}
        switch(p){
        /* Return PAC is opaque, matching the saved-frame execution ABI. */
        case K(a159ad0):break;                         /* pacibsp */
        case K(a159ad4):*sp-=0x70;break;
        case K(a159ad8):
            wr(h,p,*sp+0x10,8,x[28]);wr(h,p,*sp+0x18,8,x[27]);break;
        case K(a159adc):
            wr(h,p,*sp+0x20,8,x[26]);wr(h,p,*sp+0x28,8,x[25]);break;
        case K(a159ae0):
            wr(h,p,*sp+0x30,8,x[24]);wr(h,p,*sp+0x38,8,x[23]);break;
        case K(a159ae4):
            wr(h,p,*sp+0x40,8,x[22]);wr(h,p,*sp+0x48,8,x[21]);break;
        case K(a159ae8):
            wr(h,p,*sp+0x50,8,x[20]);wr(h,p,*sp+0x58,8,x[19]);break;
        case K(a159aec):
            wr(h,p,*sp+0x60,8,x[29]);wr(h,p,*sp+0x68,8,x[30]);break;
        case K(a159af0):x[29]=*sp+0x60;break;
        case K(a159af4):x[24]=x[7];break;
        case K(a159af8):x[28]=x[6];break;
        case K(a159afc):x[21]=x[5];break;
        case K(a159b00):x[25]=x[4];break;
        case K(a159b04):x[23]=x[3];break;
        case K(a159b08):x[20]=x[2];break;
        case K(a159b0c):x[27]=x[1];break;
        case K(a159b10):x[19]=x[0];break;
        case K(a159b14):x[8]=rd(h,p,x[0]+0x90,8);break;
        case K(a159b18):p=x[8]?K(a159b1c):K(a159b6c);continue;
        case K(a159b1c):x[8]=rd(h,p,x[19]+0xb8,8);break;
        case K(a159b20):p=x[8]?K(a159b24):K(a159bac);continue;
        case K(a159b24):x[8]=rd(h,p,x[19]+0xa0,8);break;
        case K(a159b28):f=compare(x[8],x[27],64);break;
        case K(a159b2c):p=(f&4)?K(a159b30):K(a159b60);continue;
        case K(a159b30):x[8]=rd(h,p,x[19]+0xa8,8);break;
        case K(a159b34):f=compare(x[8],x[20],64);break;
        case K(a159b38):p=(f&4)?K(a159b3c):K(a159b60);continue;
        case K(a159b3c):x[8]=rd(h,p,x[19]+0xc8,8);break;
        case K(a159b40):f=compare(x[8],x[23],64);break;
        case K(a159b44):p=(f&4)?K(a159b48):K(a159b60);continue;
        case K(a159b48):x[8]=rd(h,p,x[19]+0x9d,1);break;
        case K(a159b4c):f=compare(x[8],x[28],32);break;
        case K(a159b50):p=(f&4)?K(a159b54):K(a159b60);continue;
        case K(a159b54):x[8]=0;break;
        case K(a159b58):x[22]=0;break;
        case K(a159b5c):p=K(a159be0);continue;
        case K(a159b60):x[8]=0;break;
        case K(a159b64):x[22]=1;break;
        case K(a159b68):p=K(a159be0);continue;
        case K(a159b6c):x[0]=K(7e9f000);break;
        case K(a159b70):x[0]+=0x448;break;
        /* A159B74 is the first allocation call; A159BAC starts super init.
         * They succeed as checkpoints only when explicitly passed as end. */
        case K(a159b74):case K(a159bac):halt(h,4,p,p,0);
        case K(a159be0):x[26]=(uint32_t)x[25]&1;break;
        case K(a159be4):x[9]=(uint32_t)x[25]|((uint32_t)x[26]<<1);break;
        case K(a159be8):wr(h,p,x[19]+0x98,4,x[9]);break;
        case K(a159bec):wr(h,p,x[19]+0x9c,1,x[21]);break;
        case K(a159bf0):wr(h,p,x[19]+0x9d,1,x[28]);break;
        case K(a159bf4):wr(h,p,x[19]+0xc8,8,x[23]);break;
        case K(a159bf8):
            wr(h,p,x[19]+0xa0,8,x[27]);wr(h,p,x[19]+0xa8,8,x[20]);break;
        default:halt(h,4,p,p,0);
        }
        p+=4;
    }
    halt(h,4,p,p,0);
}
