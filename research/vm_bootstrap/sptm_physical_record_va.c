/* Actual T8132 physical I/O-summary resolver8D558..8D670.
 * The phase11 path calls the existing shared6CF54 binary search with its
 * authenticated8D520 leaf; search and signature semantics are not copied. */
#include "sptm_physical_record_va.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    U base, pc, caller_sp, caller_lr, caller_known;
    sptm_boot_allocate_state *s;
    sptm_io_ranges_result *r;
    sptm_physical_record_bsearch_fn bsearch;
    jmp_buf fault;
} Context;
#define S(off) (h->base + UINT64_C(0x##off))
#define BIT(n) (UINT64_C(1) << (n))

static void halt(Context *h, unsigned status, U pc, U missing, U width) {
    h->r->status=status; h->r->stop=pc; h->r->missing=missing;
    h->r->width=width; h->r->value=h->s->x[0];
    longjmp(h->fault,1);
}
static U reg(Context *h, unsigned n) {
    if(n==31){if(!h->s->sp_known)halt(h,5,h->pc,31,8);return h->s->sp;}
    if(!(h->s->known_mask&BIT(n)))halt(h,5,h->pc,n,8);
    return h->s->x[n];
}
static void set(Context *h, unsigned n, U value) {
    if(n==31){h->s->sp=value;h->s->sp_known=1;}
    else{h->s->x[n]=value;h->s->known_mask|=BIT(n);}
}
static void move(Context *h, unsigned to, unsigned from) {
    h->s->x[to]=h->s->x[from];
    h->s->known_mask=(h->s->known_mask&~BIT(to))|(((h->s->known_mask>>from)&1)<<to);
}
static U get(Context *h, U address, unsigned width) {
    U value=0;
    if(!h->bus->read||!h->bus->read(h->bus->opaque,h->pc,address,width,&value))
        halt(h,1,h->pc,address,width);
    h->r->reads++;return width<8?value&(BIT(width*8)-1):value;
}
static void put(Context *h, U address, unsigned width, U value) {
    if(width<8)value&=BIT(width*8)-1;
    if(!h->bus->write||!h->bus->write(h->bus->opaque,h->pc,address,width,value))
        halt(h,2,h->pc,address,width);
    h->r->writes++;
}
static void spill(Context *h,U address,unsigned a,unsigned b) {
    put(h,address,8,h->s->x[a]);put(h,address+8,8,h->s->x[b]);
}
static void restore(Context *h,U address,unsigned a,unsigned b) {
    U first=get(h,address,8),second=get(h,address+8,8),mask=BIT(a)|BIT(b);
    set(h,a,first);set(h,b,second);
    h->s->known_mask=(h->s->known_mask&~mask)|(h->caller_known&mask);
}
static U subtract(Context *h,U a,U b,unsigned bits) {
    U mask=bits==32?UINT64_C(0xffffffff):UINT64_MAX;
    unsigned shift=bits-1;a&=mask;b&=mask;U value=(a-b)&mask;
    h->s->nzcv=((value>>shift)<<3)|(!value?4:0)|(a>=b?2:0)|
        ((((a^b)&(a^value))>>shift)&1);
    h->s->nzcv_known=1;return value;
}
static unsigned hi(Context *h) {
    if(!h->s->nzcv_known)halt(h,5,h->pc,32,4);
    return(h->s->nzcv&6)==2;
}
static void pending(Context *,U,unsigned);
static void search(Context *h) {
    U expected=h->pc+4;
    set(h,30,expected);
    if(!h->bsearch)pending(h,S(6cf54),0x1f);
    sptm_boot_allocate_state state;
    sptm_io_ranges_result result;
    h->bsearch(h->bus,h->base,h->s,S(8d520),
        vm_sptm_physical_record_comparator_reference,&result,&state);
    *h->s=state;
    h->r->reads+=result.reads;h->r->writes+=result.writes;h->r->actions+=result.actions;
    if(result.status||!result.returned||result.stop!=expected){
        h->r->pending=result.pending;
        halt(h,result.status?result.status:4,result.stop,result.missing,result.width);
    }
}
static U action(Context *h,unsigned kind,U word,U operand,U modifier) {
    U value=modifier;
    if(!h->bus->action||!h->bus->action(h->bus->opaque,kind,h->pc,operand,&value))
        halt(h,3,h->pc,word,0);
    h->r->actions++;return value;
}
static void pending(Context *h,U target,unsigned mask) {
    h->r->pending=(service_table_call){.pc=h->pc,.target=target,
        .return_pc=h->pc+4,.defined_argument_mask=mask};
    memcpy(h->r->pending.arguments,h->s->x,sizeof(h->r->pending.arguments));
    set(h,30,h->pc+4);halt(h,4,target,target,0);
}

/* State/result/context are outside this setjmp frame. */
static void execute(Context *h) {
    if(setjmp(h->fault))return;
    for(;;){U next=h->pc+4;
        switch(h->pc-h->base){
        case 0x8d520:break; /* BTI C; caller already authenticated BLRAA. */
        case 0x8d524:set(h,8,get(h,reg(h,1)+8,4));break;
        case 0x8d528:set(h,10,get(h,reg(h,1)+0xc,2));break;
        case 0x8d52c:set(h,9,get(h,reg(h,0)+8,4));break;
        case 0x8d530:set(h,10,(uint32_t)(reg(h,8)+reg(h,10)));break;
        case 0x8d534:(void)subtract(h,reg(h,10),reg(h,9),32);break;
        case 0x8d538:if(!hi(h))next=S(8d550);break;
        case 0x8d53c:set(h,10,get(h,reg(h,0)+0xc,2));break;
        case 0x8d540:set(h,9,(uint32_t)(reg(h,9)+reg(h,10)));break;
        case 0x8d544:(void)subtract(h,reg(h,9),reg(h,8),32);break;
        case 0x8d548:set(h,0,!hi(h)?UINT64_C(0xffffffff):0);break;
        case 0x8d550:set(h,0,1);break;
        case 0x8d54c:case 0x8d554:
            h->r->value=reg(h,0);h->r->stop=reg(h,30);h->r->returned=1;return;
        case 0x8d558:
            h->caller_sp=reg(h,31);h->caller_lr=reg(h,30);h->caller_known=h->s->known_mask;
            set(h,30,action(h,17,UINT64_C(0xd503237f),h->caller_lr,h->caller_sp));break;
        case 0x8d55c:set(h,31,reg(h,31)-0x40);break;
        case 0x8d560:spill(h,reg(h,31)+0x20,20,19);break;
        case 0x8d564:spill(h,reg(h,31)+0x30,29,30);break;
        case 0x8d568:set(h,29,reg(h,31)+0x30);break;
        case 0x8d56c:move(h,19,0);break;
        case 0x8d570:set(h,8,reg(h,0)>>46);break;
        case 0x8d574:if(reg(h,8))next=S(8d644);break;
        case 0x8d578:set(h,9,S(59000));break;
        case 0x8d57c:set(h,8,get(h,reg(h,9)+0x4c8,4));break;
        case 0x8d580:if(!(uint32_t)reg(h,8))next=S(8d644);break;
        case 0x8d584:set(h,8,reg(h,19)>>14);break;
        case 0x8d588:put(h,reg(h,31)+0x10,8,0);break;
        case 0x8d58c:set(h,10,1);break;
        case 0x8d590:put(h,reg(h,31)+0x18,4,reg(h,8));put(h,reg(h,31)+0x1c,4,reg(h,10));break;
        case 0x8d594:set(h,10,S(a53f8));break;
        case 0x8d598:case 0x8d5a4:case 0x8d5b4:case 0x8d5e0:
        case 0x8d608:case 0x8d614:case 0x8d648:case 0x8d654:
        case 0x8d660:case 0x8d66c:break;
        case 0x8d59c:set(h,10,get(h,reg(h,10),8));break;
        case 0x8d5a0:if(!(reg(h,10)&0x800))next=S(8d608);break;
        case 0x8d5a8:set(h,1,get(h,S(594d0),8));break;
        case 0x8d5ac:set(h,2,get(h,reg(h,9)+0x4c8,4));break;
        case 0x8d5b0:set(h,16,S(8d520));break;
        case 0x8d5b8:set(h,17,0xe4fe);break;
        case 0x8d5bc:set(h,16,action(h,21,UINT64_C(0xdac10230),reg(h,16),reg(h,17)));break;
        case 0x8d5c0:move(h,4,16);break;
        case 0x8d5c4:set(h,0,reg(h,31)+0x10);break;
        case 0x8d5c8:set(h,3,0x10);break;
        case 0x8d5cc:search(h);break;
        case 0x8d5d0:if(!reg(h,0))next=S(8d644);break;
        case 0x8d5d4:set(h,8,get(h,reg(h,0)+2,1));break;
        case 0x8d5d8:(void)subtract(h,reg(h,8),0x36,32);break;
        case 0x8d5dc:if(h->s->nzcv&4)next=S(8d65c);break;
        case 0x8d5e4:set(h,8,get(h,S(594d8),8));break;
        case 0x8d5e8:{U address=reg(h,0)+4;set(h,10,get(h,address,4));set(h,9,get(h,address+4,4));break;}
        case 0x8d5ec:set(h,8,reg(h,8)+reg(h,19));break;
        case 0x8d5f0:set(h,8,reg(h,8)-(reg(h,9)<<14));break;
        case 0x8d5f4:set(h,0,reg(h,8)+(reg(h,10)<<14));break;
        case 0x8d5f8:restore(h,reg(h,31)+0x30,29,30);break;
        case 0x8d5fc:restore(h,reg(h,31)+0x20,20,19);break;
        case 0x8d600:set(h,31,reg(h,31)+0x40);break;
        case 0x8d604:{U target=action(h,18,UINT64_C(0xd65f0fff),reg(h,30),reg(h,31));
            if(target!=h->caller_lr||h->s->sp!=h->caller_sp)halt(h,4,target,target,0);
            h->r->returned=1;h->r->stop=target;h->r->value=reg(h,0);return;}
        case 0x8d60c:set(h,9,get(h,S(a7e38),4));break;
        case 0x8d610:if(!(uint32_t)reg(h,9))next=S(8d644);break;
        case 0x8d618:set(h,0,get(h,S(594d0),8));break;
        case 0x8d61c:set(h,10,(uint32_t)(reg(h,8)+1));break;
        case 0x8d620:set(h,11,get(h,reg(h,0)+8,4));break;
        case 0x8d624:set(h,12,get(h,reg(h,0)+0xc,2));break;
        case 0x8d628:set(h,12,(uint32_t)(reg(h,11)+reg(h,12)));break;
        case 0x8d62c:(void)subtract(h,reg(h,10),reg(h,11),32);break;
        case 0x8d630:
            if(hi(h))(void)subtract(h,reg(h,12),reg(h,8),32);
            else{h->s->nzcv=0;h->s->nzcv_known=1;}break;
        case 0x8d634:if(hi(h))next=S(8d5d0);break;
        case 0x8d638:set(h,0,reg(h,0)+0x10);break;
        case 0x8d63c:set(h,9,subtract(h,reg(h,9),1,64));break;
        case 0x8d640:if(!(h->s->nzcv&4))next=S(8d620);break;
        case 0x8d644:case 0x8d65c:set(h,8,S(dc8d));break;
        case 0x8d64c:case 0x8d664:spill(h,reg(h,31),8,19);break;
        case 0x8d650:set(h,0,S(dc6a));break;
        case 0x8d668:set(h,0,S(dc9f));break;
        case 0x8d658:case 0x8d670:pending(h,S(94a84),1);break;
        default:halt(h,4,h->pc,h->pc,0);
        }
        h->pc=next;
    }
}

int vm_sptm_physical_record_va_reference(const mapper_bus *bus,U base,
    const sptm_boot_allocate_state *input,sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out) {
    if(!result||!out)return 4;
    memset(result,0,sizeof(*result));
    if(input)*out=*input;else memset(out,0,sizeof(*out));
    if(!bus||!input){result->status=4;result->stop=result->missing=base+UINT64_C(0x8d558);return 4;}
    Context context={.bus=bus,.base=base,.pc=base+UINT64_C(0x8d558),.s=out,.r=result};
    execute(&context);return(int)result->status;
}

int vm_sptm_physical_record_comparator_reference(const mapper_bus *bus,U base,
    const sptm_boot_allocate_state *input,sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out) {
    if(!result||!out)return 4;
    memset(result,0,sizeof(*result));
    if(input)*out=*input;else memset(out,0,sizeof(*out));
    if(!bus||!input){result->status=4;result->stop=result->missing=base+UINT64_C(0x8d520);return 4;}
    Context context={.bus=bus,.base=base,.pc=base+UINT64_C(0x8d520),.s=out,.r=result};
    execute(&context);return(int)result->status;
}

int vm_sptm_physical_record_va_with_bsearch_reference(const mapper_bus *bus,U base,
    const sptm_boot_allocate_state *input,sptm_physical_record_bsearch_fn bsearch,
    sptm_io_ranges_result *result,sptm_boot_allocate_state *out) {
    if(!result||!out)return 4;
    memset(result,0,sizeof(*result));
    if(input)*out=*input;else memset(out,0,sizeof(*out));
    if(!bus||!input){result->status=4;result->stop=result->missing=base+UINT64_C(0x8d558);return 4;}
    Context context={.bus=bus,.base=base,.pc=base+UINT64_C(0x8d558),.s=out,.r=result,.bsearch=bsearch};
    execute(&context);return(int)result->status;
}
