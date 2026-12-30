/* Independent scalar C transcription support for the saved normal parent
 * inheritance slices. The generated cases contain only KC instructions;
 * storage and architectural inputs still cross the strict Bus. */
#include "apfs_device.h"
#include <setjmp.h>
#ifndef APFS_STOP_ORDINAL
#define APFS_STOP_ORDINAL 1
#endif
typedef mapper_word U;
typedef struct {const mapper_bus *b;apfs_query_result *r;jmp_buf j;} H;
static _Noreturn void stop(H *h,unsigned s,U p,U a,U n){h->r->status=s;h->r->stop=p;h->r->missing=a;h->r->width=n;longjmp(h->j,1);}
static U rd(H *h,U p,U a,unsigned n){U v=0;if(!h->b->read(h->b->opaque,p,a,n,&v)){stop(h,1,p,a,n);}h->r->reads++;return n==8?v:v&((UINT64_C(1)<<(8*n))-1);}
static void wr(H *h,U p,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;if(!h->b->write(h->b->opaque,p,a,n,v)){stop(h,2,p,a,n);}h->r->writes++;}
static U mrs(H *h,U p,U w){U v=0;if(!h->b->action(h->b->opaque,8,p,w,&v)){stop(h,3,p,w,0);}h->r->actions++;return v;}
static U sx(U v,unsigned n){return n==64?v:(U)((int64_t)(v<<(64-n))>>(64-n));}
static U mask(unsigned n){return n==64?UINT64_MAX:(UINT64_C(1)<<n)-1;}
static unsigned flags(U a,U b,unsigned sub,unsigned bits){
    U m=mask(bits),s=UINT64_C(1)<<(bits-1);a&=m;b&=m;U z=(sub?a-b:a+b)&m;
    unsigned c=sub?a>=b:(bits==64?z<a:a+b>m);
    unsigned v=!!(((sub?(a^b):~(a^b))&(a^z))&s);
    return (!!(z&s)<<3)|(!z<<2)|(c<<1)|v;
}
static int cond(unsigned f,unsigned c){
    unsigned n=f>>3,z=(f>>2)&1,k=(f>>1)&1,v=f&1;
    switch(c){case 1:return z;case 2:return !z;case 3:return k;case 4:return !k;
    case 5:return n;case 6:return !n;case 7:return v;case 8:return !v;
    case 9:return k&&!z;case 10:return !k||z;case 11:return n==v;case 12:return n!=v;
    case 13:return !z&&n==v;case 14:return z||n!=v;default:return 1;}
}
int apfs_parent_reference(const mapper_bus *b,U entry,U x[31],U *sp,U q[64],
    unsigned *nzcv,U end,apfs_query_result *r){
    (void)q;(void)sp;
    *r=(apfs_query_result){0};H state={.b=b,.r=r},*h=&state;volatile U p=entry;volatile unsigned f=*nzcv;
    if(setjmp(state.j)){*nzcv=f;return (int)r->status;}
    unsigned left=APFS_STOP_ORDINAL;
    for(unsigned budget=0;budget<30000;budget++){
        if(p==end && !--left){r->stop=p;r->value=x[0];r->returned=1;*nzcv=f;return 0;}
        switch(p){
#include APFS_PARENT_TRANSLATION
        default:stop(h,4,p,p,0);
        }
    }
    stop(h,4,p,p,0);
}
