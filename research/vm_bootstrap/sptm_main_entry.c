/* Structured main prologue and the target's in-place chained relocation.
 * Metadata, every raw node and all stores use this recipient's own Bus. */
#include "sptm_main_entry.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define S(x) (h->base+UINT64_C(0x##x))
typedef struct {
    const mapper_bus *bus;
    sptm_main_entry_result *r;
    service_table_invoke_fn invoke;
    void *opaque;
    U base;
    jmp_buf escape;
} H;

static void halt(H *h, unsigned status, U pc, U address, U width) {
    h->r->status=status; h->r->pc=pc; h->r->stop=pc;
    h->r->missing=address; h->r->width=width;
    longjmp(h->escape,1);
}
static U get(H *h,U pc,U a,unsigned n) {
    U value=0;
    if(!h->bus || !h->bus->read || !h->bus->read(h->bus->opaque,pc,a,n,&value))
        halt(h,1,pc,a,n);
    h->r->reads++;
    return n==8 ? value : value&((UINT64_C(1)<<(8*n))-1);
}
static void put(H *h,U pc,U a,U value) {
    if(!h->bus || !h->bus->write || !h->bus->write(h->bus->opaque,pc,a,8,value))
        halt(h,2,pc,a,8);
    h->r->writes++;
}
static U adds(H *h,U a,U b) {
    U result=a+b;
    h->r->nzcv=((result>>63)<<3)|((result==0)<<2)|((result<a)<<1)|
        (((~(a^b)&(a^result))>>63)&1);
    return result;
}
static void compare(H *h,U a,U b,unsigned bits) {
    U mask=bits==32 ? UINT32_MAX : UINT64_MAX;
    a&=mask; b&=mask; U result=(a-b)&mask;
    h->r->nzcv=((result>>(bits-1))<<3)|((result==0)<<2)|((a>=b)<<1)|
        ((((a^b)&(a^result))>>(bits-1))&1);
}
static void pending(H *h,U pc,U target,U argument) {
    sptm_main_entry_result *r=h->r; r->x[0]=argument; r->x[30]=pc+4;
    r->pending=(service_table_call){.pc=pc,.target=target,.arguments={argument},
        .defined_argument_mask=1,.return_pc=pc+4};
    service_table_callee_result child={.status=4,.stop=target,.missing=target};
    if(h->invoke)h->invoke(h->opaque,&r->pending,&child);
    halt(h,child.status ? child.status : 4,child.stop ? child.stop : target,
         child.missing ? child.missing : target,child.width);
}
static void unsupported_bind(H *h) {
    h->r->x[8]=1; put(h,S(73afc),h->r->sp,1);
    pending(h,S(73b08),S(94a84),S(6bac));
}
static void authenticate(H *h) {
    sptm_main_entry_result *r=h->r; U *x=r->x;
    x[16]=(x[15]>>49)&3;
    if(x[16]) {
        put(h,S(73b28),r->sp,x[16]); pending(h,S(73b34),S(94a44),S(6bc8));
    }
    if(x[15]&(UINT64_C(1)<<48)) {
        x[8]=1; put(h,S(73b3c),r->sp,1); pending(h,S(73b48),S(94a44),S(6be8));
    }
    x[17]=x[13]+(uint32_t)x[15]; x[16]=(x[15]>>32)&UINT16_MAX;
    r->target=x[17]; r->modifier=x[16]; r->actions++;
    U signed_pointer=x[16];
    if(!h->bus || !h->bus->action ||
       !h->bus->action(h->bus->opaque,VM_SPTM_MAIN_PACIA,S(73850),x[17],&signed_pointer))
        halt(h,3,S(73850),UINT64_C(0xd503211f),0);
    x[17]=signed_pointer;
    put(h,S(73854),x[14],x[17]); r->fixed++; r->authenticated++;
    x[15]=(x[15]>>51)&0x7ff;
}
static void chains(H *h) {
    sptm_main_entry_result *r=h->r; U *x=r->x;
    x[11]=0; x[10]=get(h,S(73790),x[8],4); r->format=x[10];
    x[12]=(uint32_t)x[10]&UINT32_C(0xfffffffe); x[13]=S(4000);
    for(;;) {
        r->chain_index=x[11];
        x[14]=x[8]+(x[11]<<2); x[14]=get(h,S(737b4),x[14]+8,4);
        x[14]=adds(h,x[14],x[13]);
        if(x[14]) {
            compare(h,x[12],6,32);
            if(x[12]!=6) {
                put(h,S(74b90),r->sp,x[10]); pending(h,S(74b9c),S(94a44),S(6c0c));
            }
            for(;;) {
                r->slot=x[14]; x[15]=get(h,S(737dc),x[14],8);
                r->raw=x[15]; r->nodes++; compare(h,x[10],6,32);
                if(x[10]==6) {
                    if(x[15]>>63)unsupported_bind(h);
                    x[16]=x[15]&UINT64_C(0xfffffffff);
                    x[17]=(x[15]<<20)&UINT64_C(0xff00000000000000);
                    x[16]+=x[13]; x[16]+=x[17];
                    put(h,S(73800),x[14],x[16]); r->fixed++;
                    x[16]=x[15]>>51;
                    if(!x[16])break;
                    x[15]=(x[15]>>49)&0x7ffc;
                    x[14]=adds(h,x[15],x[14]);
                    if(!x[14])break;
                    continue;
                }
                if(x[15]&(UINT64_C(1)<<62))unsupported_bind(h);
                if(x[15]>>63)authenticate(h);
                else {
                    x[16]=x[15]&UINT64_C(0x7ffffffffff);
                    x[17]=(x[15]<<13)&UINT64_C(0xff00000000000000);
                    x[16]+=x[13]; x[16]+=x[17];
                    put(h,S(7382c),x[14],x[16]); r->fixed++;
                    x[15]=(x[15]>>51)&0x7ff;
                }
                if(!x[15])break;
                x[15]<<=2; x[14]=adds(h,x[15],x[14]);
                if(!x[14])break;
            }
        }
        x[11]++; compare(h,x[11],x[9],64);
        if(x[11]==x[9])break;
    }
}
int vm_sptm_main_entry_reference(const mapper_bus *bus,U entry,const U input[31],
    U sp,U nzcv,unsigned profile,service_table_invoke_fn invoke,void *opaque,
    sptm_main_entry_result *r) {
    if(!r)return 4;
    memset(r,0,sizeof(*r)); if(input)memcpy(r->x,input,sizeof(r->x));
    r->sp=sp; r->nzcv=nzcv&15; r->pc=entry;
    H state={.bus=bus,.r=r,.invoke=invoke,.opaque=opaque,.base=entry-0x73638};
    H *h=&state;
    if(!setjmp(h->escape)) {
        if(profile!=7 && profile!=8)halt(h,3,entry,profile,0);
        if(profile==8) {
            U signed_return=r->sp; r->actions++;
            if(!bus || !bus->action || !bus->action(bus->opaque,
               VM_SPTM_MAIN_PACIBSP,S(73638),r->x[30],&signed_return))
                halt(h,3,S(73638),UINT64_C(0xd503237f),0);
            r->x[30]=signed_return;
        }
        /* Profile7 alone uses the previous opaque caller-return ABI. */
        r->sp-=0xd0;
        for(unsigned pair=0;pair<6;pair++) {
            unsigned a=pair==5 ? 29 : 28-2*pair,b=pair==5 ? 30 : a-1;
            U address=r->sp+0x70+16*pair,pc=S(73640)+4*pair;
            put(h,pc,address,r->x[a]); put(h,pc,address+8,r->x[b]);
        }
        r->x[29]=r->sp+0xc0; r->x[1]=r->x[0]; r->x[8]=S(fb24);
        r->x[9]=get(h,S(73668),r->x[8]+4,4); r->chain_count=r->x[9];
        if(r->x[9])chains(h);
        r->pc=r->stop=S(73670);
    }
    r->value=r->x[0];
    return (int)r->status;
}
