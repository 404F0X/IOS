/* Fixed T8132 first owner runtime-dispatch publication and real caller return. */
#include "sptm_sart_dispatch.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    U base, pc, saved_known, child_known, child_return, child_sp, caller_return;
    sptm_boot_allocate_state *s;
    sptm_io_ranges_result *r;
    jmp_buf fault;
} Context;
#define S(off) (h->base + UINT64_C(0x##off))
#define BIT(n) (UINT64_C(1) << (n))
static void halt(Context *h,unsigned status,U pc,U missing,U width) {
    h->r->status=status;h->r->stop=pc;h->r->missing=missing;h->r->width=width;
    longjmp(h->fault,1);
}
static U reg(Context *h,unsigned n) {
    if(n==31){if(!h->s->sp_known)halt(h,5,h->pc,31,8);return h->s->sp;}
    if(!(h->s->known_mask&BIT(n)))halt(h,5,h->pc,n,8);
    return h->s->x[n];
}
static void set(Context *h,unsigned n,U v) {
    if(n==31){h->s->sp=v;h->s->sp_known=1;}
    else{h->s->x[n]=v;h->s->known_mask|=BIT(n);}
}
static void move(Context *h,unsigned to,unsigned from,unsigned bits) {
    U v=h->s->x[from],known=h->s->known_mask&BIT(from);
    set(h,to,bits==32?(uint32_t)v:v);
    if(!known)h->s->known_mask&=~BIT(to);
}
static U read_word(Context *h,U a,unsigned n) {
    U v=0;if(!h->bus->read||!h->bus->read(h->bus->opaque,h->pc,a,n,&v))halt(h,1,h->pc,a,n);
    h->r->reads++;return n<8?v&(BIT(n*8)-1):v;
}
static void write_word(Context *h,U a,unsigned n,U v) {
    if(n<8)v&=BIT(n*8)-1;
    if(!h->bus->write||!h->bus->write(h->bus->opaque,h->pc,a,n,v))halt(h,2,h->pc,a,n);
    h->r->writes++;
}
static U action(Context *h,unsigned kind,U word,U operand,U modifier) {
    U value=modifier;h->r->actions++;
    if(!h->bus->action||!h->bus->action(h->bus->opaque,kind,h->pc,operand,&value))halt(h,3,h->pc,word,0);
    return value;
}
static void pair_load(Context *h,U off,unsigned a,unsigned b,U known) {
    U address=reg(h,31)+off;
    U first=read_word(h,address,8),second=read_word(h,address+8,8);
    set(h,a,first);set(h,b,second);
    U mask=BIT(a)|BIT(b);h->s->known_mask=(h->s->known_mask&~mask)|(known&mask);
}
static void compare32(Context *h,U a,U b) {
    uint32_t x=(uint32_t)a,y=(uint32_t)b,v=x-y;
    h->s->nzcv=((U)(v>>31)<<3)|(!v?4:0)|(x>=y?2:0)|(((x^y)&(x^v))>>31);
    h->s->nzcv_known=1;
}
static unsigned cond(Context *h,unsigned hi) {
    if(!h->s->nzcv_known)halt(h,5,h->pc,32,0);
    return hi?(h->s->nzcv&6)==2:!(h->s->nzcv&2);
}
static void execute(Context *h) {
    if(setjmp(h->fault))return;
    for(;;){U next=h->pc+4;
        switch(h->pc-h->base){
        case 0x8e570:set(h,8,read_word(h,reg(h,20)+0x28,8));break;
        case 0x8e574:if(!reg(h,8))next=S(8e634);break;
        case 0x8e578:move(h,21,0,64);break;
        case 0x8e57c:set(h,0,read_word(h,reg(h,20)+0x20,1));break;
        case 0x8e580:case 0x8e5ac:set(h,16,S(8efc8));break;
        case 0x8e584:case 0x8e5b0:case 0x8ed50:case 0x8ed60:case 0x8ed80:break;
        case 0x8e588:case 0x8e5b4:
            set(h,16,action(h,21,UINT64_C(0xdac123f0),reg(h,16),0));break;
        case 0x8e58c:case 0x8e5b8:move(h,1,16,64);break;
        case 0x8e590:set(h,2,2);break;
        case 0x8e594:case 0x8e5c0:set(h,30,next);next=S(8ed24);break;
        case 0x8e598:set(h,8,read_word(h,reg(h,20)+0x30,8));break;
        case 0x8e59c:if(!reg(h,8))next=S(8e5c4);break;
        case 0x8e5a0:set(h,8,read_word(h,reg(h,20)+0x20,1));break;
        case 0x8e5a4:set(h,8,(uint32_t)((uint32_t)reg(h,8)+1));break;
        case 0x8e5a8:set(h,0,(uint32_t)reg(h,8)&0xff);break;
        case 0x8e5bc:set(h,2,8);break;
        case 0x8e5c4:set(h,8,read_word(h,reg(h,22),8));break;
        case 0x8e5c8:if((uint32_t)reg(h,8)&0x80)next=S(8e600);break;
        case 0x8e5cc:case 0x8ed34:
            set(h,8,action(h,12,UINT64_C(0xd53ef808),UINT64_C(0xd53ef808),0));break;
        case 0x8e5d0:if(!reg(h,8))next=S(8e650);break;
        case 0x8e5d4:case 0x8ed3c:
            set(h,8,action(h,12,UINT64_C(0xd53efb28),UINT64_C(0xd53efb28),0));break;
        case 0x8e5d8:set(h,9,8);break;
        case 0x8e5dc:write_word(h,reg(h,8)+0x418,8,reg(h,9));break;
        case 0x8e5e0:if((uint32_t)reg(h,21))next=S(8e658);break;
        case 0x8e5e4:pair_load(h,0x50,29,30,h->saved_known);break;
        case 0x8e5e8:pair_load(h,0x40,20,19,h->saved_known);break;
        case 0x8e5ec:pair_load(h,0x30,22,21,h->saved_known);break;
        case 0x8e5f0:pair_load(h,0x20,24,23,h->saved_known);break;
        case 0x8e5f4:pair_load(h,0x10,26,25,h->saved_known);break;
        case 0x8e5f8:set(h,31,reg(h,31)+0x60);break;
        case 0x8e5fc:{
            U target=action(h,18,UINT64_C(0xd65f0fff),reg(h,30),reg(h,31));
            if(target!=h->caller_return)halt(h,4,target,target,0);
            h->r->value=reg(h,0);h->r->stop=target;h->r->returned=1;return;
        }
        case 0x8e650:case 0x8ee18:
            set(h,8,action(h,12,UINT64_C(0xd53cd048),UINT64_C(0xd53cd048),0));break;
        case 0x8e654:next=S(8e5d8);break;
        case 0x8ed24:{
            U lr=reg(h,30),sp=reg(h,31);
            U signed_lr=action(h,17,UINT64_C(0xd503237f),lr,sp);
            h->child_return=lr;h->child_sp=sp;set(h,30,signed_lr);
            h->child_known=h->s->known_mask;break;
        }
        case 0x8ed28:set(h,31,reg(h,31)-0x70);break;
        case 0x8ed2c:{U address=reg(h,31)+0x60;
            write_word(h,address,8,h->s->x[29]);write_word(h,address+8,8,h->s->x[30]);break;}
        case 0x8ed30:set(h,29,reg(h,31)+0x60);break;
        case 0x8ed38:if(!reg(h,8))next=S(8ee18);break;
        case 0x8ed40:set(h,8,read_word(h,reg(h,8)+0x410,1));break;
        case 0x8ed44:compare32(h,reg(h,0),0xf);break;
        case 0x8ed48:if(cond(h,1))next=S(8edb8);break;
        case 0x8ed4c:set(h,9,S(a53f8));break;
        case 0x8ed54:set(h,9,read_word(h,reg(h,9),8));break;
        case 0x8ed58:if((uint32_t)reg(h,9)&0x20000)next=S(8edb8);break;
        case 0x8ed5c:set(h,10,(uint32_t)((uint32_t)reg(h,8)-1));break;
        case 0x8ed64:set(h,11,read_word(h,S(59af0),8));break;
        case 0x8ed68:move(h,9,0,32);break;
        case 0x8ed6c:set(h,12,reg(h,8)+(reg(h,8)<<1));break;
        case 0x8ed70:set(h,12,reg(h,12)<<7);break;
        case 0x8ed74:set(h,13,reg(h,9)+((U)(uint32_t)reg(h,0)<<1));break;
        case 0x8ed78:set(h,13,reg(h,13)<<3);break;
        case 0x8ed7c:set(h,14,S(594f0));break;
        case 0x8ed84:set(h,11,reg(h,11)+reg(h,12));break;
        case 0x8ed88:set(h,11,reg(h,11)+reg(h,13));break;
        case 0x8ed8c:set(h,12,reg(h,14)+reg(h,12));break;
        case 0x8ed90:set(h,12,reg(h,12)+reg(h,13));break;
        case 0x8ed94:compare32(h,reg(h,10),2);break;
        case 0x8ed98:if(cond(h,0))move(h,10,11,64);else move(h,10,12,64);break;
        case 0x8ed9c:set(h,11,read_word(h,reg(h,10),8));break;
        case 0x8eda0:if(reg(h,11))next=S(8ee20);break;
        case 0x8eda4:set(h,1,action(h,24,UINT64_C(0xdac143e1),reg(h,1),0));break;
        case 0x8eda8:{U address=reg(h,10);
            write_word(h,address,8,reg(h,1));write_word(h,address+8,8,reg(h,2));break;}
        case 0x8edac:pair_load(h,0x60,29,30,h->child_known);break;
        case 0x8edb0:set(h,31,reg(h,31)+0x70);break;
        case 0x8edb4:{
            U target=action(h,18,UINT64_C(0xd65f0fff),reg(h,30),reg(h,31));
            if(target!=h->child_return||h->s->sp!=h->child_sp)halt(h,4,target,target,0);
            next=target;break;
        }
        case 0x8ee1c:next=S(8ed40);break;
        default:halt(h,4,h->pc,h->pc,0);
        }
        h->pc=next;
    }
}
int vm_sptm_io_owner_dispatch_reference(const mapper_bus *bus,U base,
    const sptm_boot_allocate_state *input,U caller_return,U saved_known_mask,
    sptm_io_ranges_result *result,sptm_boot_allocate_state *out) {
    if(!result||!out)return 4;
    memset(result,0,sizeof(*result));
    if(input)*out=*input;else memset(out,0,sizeof(*out));
    if(!bus||!input){result->status=4;result->stop=result->missing=base+UINT64_C(0x8e570);return 4;}
    Context context={.bus=bus,.base=base,.pc=base+UINT64_C(0x8e570),
        .saved_known=saved_known_mask,.caller_return=caller_return,.s=out,.r=result};
    execute(&context);return(int)result->status;
}

int vm_sptm_sart_dispatch_reference(const mapper_bus *bus,U base,
    const sptm_boot_allocate_state *input,U saved_known_mask,
    sptm_io_ranges_result *result,sptm_boot_allocate_state *out) {
    return vm_sptm_io_owner_dispatch_reference(bus,base,input,
        base+UINT64_C(0x8a3f8),saved_known_mask,result,out);
}
