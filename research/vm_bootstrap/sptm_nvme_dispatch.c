/* Fixed T8132 ordinary owner tail and its next main descriptor selection. */
#include "sptm_nvme_dispatch.h"
#include "sptm_sart_dispatch.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    U base,pc;
    sptm_boot_allocate_state *s;
    sptm_io_ranges_result *r;
    jmp_buf fault;
} Context;
#define S(off) (h->base+UINT64_C(0x##off))
#define BIT(n) (UINT64_C(1)<<(n))
static void halt(Context *h,unsigned status,U missing,U width) {
    h->r->status=status;h->r->stop=h->pc;
    h->r->missing=missing;h->r->width=width;
    longjmp(h->fault,1);
}
static U reg(Context *h,unsigned n) {
    if(n==31){if(!h->s->sp_known)halt(h,5,31,8);return h->s->sp;}
    if(!(h->s->known_mask&BIT(n)))halt(h,5,n,8);
    return h->s->x[n];
}
static void set(Context *h,unsigned n,U value) {
    h->s->x[n]=value;h->s->known_mask|=BIT(n);
}
static U read_word(Context *h,U address,unsigned width) {
    U value=0;
    if(!h->bus->read||!h->bus->read(h->bus->opaque,h->pc,address,width,&value))
        halt(h,1,address,width);
    h->r->reads++;return width==4?(uint32_t)value:value;
}
static void write_word(Context *h,U address,unsigned width,U value) {
    if(width==4)value=(uint32_t)value;
    if(!h->bus->write||!h->bus->write(h->bus->opaque,h->pc,address,width,value))
        halt(h,2,address,width);
    h->r->writes++;
}
static void compare32(Context *h,U a,U b) {
    uint32_t x=(uint32_t)a,y=(uint32_t)b,v=x-y;
    h->s->nzcv=((U)(v>>31)<<3)|(!v?4:0)|(x>=y?2:0)|(((x^y)&(x^v))>>31);
    h->s->nzcv_known=1;
}
static unsigned unequal(Context *h) {
    if(!h->s->nzcv_known)halt(h,5,32,0);
    return !(h->s->nzcv&4);
}
static void child(Context *h,unsigned property,U return_pc) {
    sptm_io_ranges_result r;
    sptm_boot_allocate_state state;
    set(h,30,return_pc);
    if(property)vm_sptm_io_property_state_reference(h->bus,h->base,h->s,&r,&state);
    else vm_sptm_io_lookup_state_reference(h->bus,h->base,h->s,&r,&state);
    *h->s=state;
    h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
    if(r.status||r.stop!=return_pc||!r.returned){
        h->r->pending=r.pending;h->r->status=r.status?r.status:4;
        h->r->stop=r.stop;h->r->missing=r.missing;h->r->width=r.width;
        longjmp(h->fault,1);
    }
}
static void pending(Context *h,U target,U return_pc) {
    set(h,30,return_pc);
    h->r->pending.pc=h->pc;h->r->pending.target=target;
    for(unsigned n=0;n<8;n++)h->r->pending.arguments[n]=h->s->x[n];
    h->r->pending.defined_argument_mask=h->s->known_mask&0xff;
    h->r->pending.return_pc=return_pc;
    h->r->value=reg(h,0);h->pc=target;halt(h,4,h->pc,0);
}
static void execute(Context *h) {
    if(setjmp(h->fault))return;
    for(;;){U next=h->pc+4;
        switch(h->pc-h->base){
        case 0x8a408:set(h,22,read_word(h,reg(h,23)+0x9a0,8));break;
        case 0x8a40c:if(!reg(h,22))next=S(8ae04);break;
        case 0x8a410:write_word(h,reg(h,29)-0x58,8,0);break;
        case 0x8a414:set(h,2,S(e14f));break;
        case 0x8a418:case 0x8a448:case 0x8a47c:case 0x8a48c:break;
        case 0x8a41c:set(h,3,reg(h,29)-0x58);break;
        case 0x8a420:set(h,0,reg(h,22));break;
        case 0x8a424:set(h,1,0);break;
        case 0x8a428:child(h,0,next);break;
        case 0x8a42c:case 0x8a458:compare32(h,reg(h,0),1);break;
        case 0x8a430:if(unequal(h))next=S(8ae1c);break;
        case 0x8a434:write_word(h,reg(h,31)+0x68,8,0);break;
        case 0x8a438:write_word(h,reg(h,29)-0x5c,4,0);break;
        case 0x8a43c:set(h,0,read_word(h,reg(h,29)-0x58,8));break;
        case 0x8a440:{U address=reg(h,22);
            U a=read_word(h,address,8),b=read_word(h,address+8,8);
            set(h,4,a);set(h,5,b);break;}
        case 0x8a444:set(h,1,S(e177));break;
        case 0x8a44c:set(h,2,reg(h,31)+0x68);break;
        case 0x8a450:set(h,3,reg(h,29)-0x5c);break;
        case 0x8a454:child(h,1,next);break;
        case 0x8a45c:if(unequal(h))next=S(8a478);break;
        case 0x8a460:set(h,8,read_word(h,reg(h,29)-0x5c,4));break;
        case 0x8a464:compare32(h,reg(h,8),4);break;
        case 0x8a468:if(unequal(h))next=S(8ae94);break;
        case 0x8a46c:set(h,8,read_word(h,reg(h,31)+0x68,8));break;
        case 0x8a470:set(h,8,read_word(h,reg(h,8),4));break;
        case 0x8a474:if(!(uint32_t)reg(h,8))next=S(8a488);break;
        case 0x8a478:set(h,1,S(5b6f0));break;
        case 0x8a480:set(h,0,3);break;
        case 0x8a484:pending(h,S(8e4c0),next);break;
        case 0x8a488:set(h,1,S(5b478));break;
        case 0x8a490:set(h,0,5);break;
        case 0x8a494:pending(h,S(8e4c0),next);break;
        case 0x8ae04:case 0x8ae1c:case 0x8ae98:set(h,8,S(e13a));break;
        case 0x8ae08:case 0x8ae14:case 0x8ae20:case 0x8ae2c:
        case 0x8ae9c:case 0x8aeac:break;
        case 0x8ae0c:write_word(h,reg(h,31),8,reg(h,8));break;
        case 0x8ae10:set(h,0,S(e11f));break;
        case 0x8ae24:{U address=reg(h,31);
            write_word(h,address,8,reg(h,8));write_word(h,address+8,8,reg(h,0));break;}
        case 0x8ae28:set(h,0,S(e157));break;
        case 0x8ae94:write_word(h,reg(h,31)+0x10,8,reg(h,8));break;
        case 0x8aea0:set(h,9,4);break;
        case 0x8aea4:{U address=reg(h,31);
            write_word(h,address,8,reg(h,8));write_word(h,address+8,8,reg(h,9));break;}
        case 0x8aea8:set(h,0,S(e181));break;
        case 0x8ae18:case 0x8ae30:case 0x8aeb0:pending(h,S(94a84),next);break;
        default:halt(h,4,h->pc,0);
        }
        h->pc=next;
    }
}
int vm_sptm_nvme_dispatch_reference(const mapper_bus *bus,U base,
    const sptm_boot_allocate_state *input,U saved_known_mask,
    sptm_io_ranges_result *result,sptm_boot_allocate_state *out) {
    return vm_sptm_io_owner_dispatch_reference(bus,base,input,
        base+UINT64_C(0x8a408),saved_known_mask,result,out);
}
int vm_sptm_nvme_next_owner_reference(const mapper_bus *bus,U base,
    const sptm_boot_allocate_state *input,sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out) {
    if(!result||!out)return 4;
    memset(result,0,sizeof(*result));
    if(input)*out=*input;else memset(out,0,sizeof(*out));
    if(!bus||!input){result->status=4;result->stop=result->missing=base+UINT64_C(0x8a408);return 4;}
    Context context={.bus=bus,.base=base,.pc=base+UINT64_C(0x8a408),.s=out,.r=result};
    execute(&context);return(int)result->status;
}
