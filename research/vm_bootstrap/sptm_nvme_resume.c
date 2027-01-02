/* Ordinary first NVMe queue request after the real formatter returned. */
#include "sptm_nvme_resume.h"
#include "sptm_io_owner.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    U base,pc,saved_known;
    sptm_boot_allocate_state *s;
    sptm_io_ranges_result *r;
    jmp_buf fault;
} Context;
#define S(off) (h->base+UINT64_C(0x##off))
#define BIT(n) (UINT64_C(1)<<(n))
static void halt(Context*h,unsigned status,U pc,U missing,U width) {
    h->r->status=status;h->r->stop=pc;h->r->missing=missing;h->r->width=width;
    longjmp(h->fault,1);
}
static U reg(Context*h,unsigned n) {
    if(n==31){if(!h->s->sp_known)halt(h,5,h->pc,31,8);return h->s->sp;}
    if(!(h->s->known_mask&BIT(n)))halt(h,5,h->pc,n,8);
    return h->s->x[n];
}
static void set(Context*h,unsigned n,U value) {
    if(n==31){h->s->sp=value;h->s->sp_known=1;}
    else{h->s->x[n]=value;h->s->known_mask|=BIT(n);}
}
static U read_word(Context*h,U address,unsigned n) {
    U value=0;
    if(!h->bus->read||!h->bus->read(h->bus->opaque,h->pc,address,n,&value))halt(h,1,h->pc,address,n);
    h->r->reads++;return n<8?value&(BIT(n*8)-1):value;
}
static void write_word(Context*h,U address,unsigned n,U value) {
    if(n<8)value&=BIT(n*8)-1;
    if(!h->bus->write||!h->bus->write(h->bus->opaque,h->pc,address,n,value))halt(h,2,h->pc,address,n);
    h->r->writes++;
}
static void compare32(Context*h,U a,U b) {
    uint32_t x=(uint32_t)a,y=(uint32_t)b,v=x-y;
    h->s->nzcv=((U)(v>>31)<<3)|(!v?4:0)|(x>=y?2:0)|(((x^y)&(x^v))>>31);
    h->s->nzcv_known=1;
}
static unsigned cond(Context*h,unsigned code) {
    if(!h->s->nzcv_known)halt(h,5,h->pc,32,0);
    unsigned f=(unsigned)h->s->nzcv;
    switch(code){case 1:return!(f&4);case 2:return(f>>1)&1;case 8:return(f&6)==2;
    default:halt(h,4,h->pc,code,0);return 0;}
}
static void property(Context*h) {
    U expected=h->pc+4;set(h,30,expected);
    sptm_io_ranges_result child;sptm_boot_allocate_state state;
    vm_sptm_io_property_state_reference(h->bus,h->base,h->s,&child,&state);
    *h->s=state;h->r->reads+=child.reads;h->r->writes+=child.writes;h->r->actions+=child.actions;
    if(child.status||!child.returned||child.stop!=expected){h->r->pending=child.pending;
        h->r->value=child.value;halt(h,child.status?child.status:4,child.stop,child.missing,child.width);}
}
static void queue_request(Context*h) {
    set(h,30,h->pc+4);
    sptm_entry_slot_cpu_map_result child;sptm_boot_allocate_state state;
    vm_sptm_io_owner_reference(h->bus,h->base,S(8d674),h->s,S(87334),&child,&state);
    *h->s=state;h->r->reads+=child.reads;h->r->writes+=child.writes;h->r->actions+=child.actions;
    if(child.status||child.stop!=S(87334))halt(h,child.status?child.status:4,child.stop,child.missing,child.width);
    for(unsigned i=0;i<3;i++)(void)reg(h,i);
    h->r->pending=(service_table_call){.pc=S(8d6c8),.target=S(87334),
        .return_pc=S(8d6cc),.defined_argument_mask=7};
    memcpy(h->r->pending.arguments,h->s->x,sizeof(h->r->pending.arguments));
    h->r->value=h->s->x[0];halt(h,4,S(87334),S(87334),0);
}
static void execute(Context*h) {
    if(setjmp(h->fault))return;
    for(;;){U next=h->pc+4;
        switch(h->pc-h->base){
        case 0x788a8:{
            U address=reg(h,31)+0x10;
            U fp=read_word(h,address,8),lr=read_word(h,address+8,8);
            set(h,29,fp);set(h,30,lr);
            U mask=BIT(29)|BIT(30);h->s->known_mask=(h->s->known_mask&~mask)|(h->saved_known&mask);break;
        }
        case 0x788ac:set(h,31,reg(h,31)+0x20);break;
        case 0x788b0:{
            U lr=reg(h,30),target=reg(h,31);h->r->actions++;
            if(!h->bus->action||!h->bus->action(h->bus->opaque,18,h->pc,lr,&target))
                halt(h,3,h->pc,UINT64_C(0xd65f0fff),0);
            if(target!=S(78574))halt(h,4,target,target,0);
            next=target;break;
        }
        case 0x78574:set(h,0,read_word(h,reg(h,31)+0x58,8));break;
        case 0x78578:{U address=reg(h,19);U first=read_word(h,address,8),second=read_word(h,address+8,8);
            set(h,4,first);set(h,5,second);break;}
        case 0x7857c:set(h,1,reg(h,29)-0x80);break;
        case 0x78580:set(h,2,reg(h,31)+0x50);break;
        case 0x78584:set(h,3,reg(h,31)+0x84);break;
        case 0x78588:property(h);break;
        case 0x7858c:compare32(h,reg(h,0),1);break;
        case 0x78590:if(cond(h,1))next=S(785d0);break;
        case 0x785d0:case 0x78610:set(h,8,read_word(h,reg(h,22)+0x978,8));break;
        case 0x785d4:write_word(h,reg(h,8)+0x10,4,reg(h,26));break;
        case 0x785d8:if(!(uint32_t)reg(h,26))next=S(78828);break;
        case 0x785dc:compare32(h,reg(h,26),0x102);break;
        case 0x785e0:if(cond(h,2))next=S(78840);break;
        case 0x785e4:set(h,9,0);break;
        case 0x785e8:set(h,10,0x11);break;
        case 0x785ec:write_word(h,reg(h,8)+0x14,4,reg(h,10));break;
        case 0x785f0:set(h,19,reg(h,21)+0x28000);break;
        case 0x785f4:write_word(h,reg(h,8)+0x18,1,0);break;
        case 0x785f8:write_word(h,reg(h,8)+0x19,1,reg(h,24));break;
        case 0x785fc:write_word(h,reg(h,8)+0x770,1,reg(h,25));break;
        case 0x78600:write_word(h,reg(h,8)+0x771,1,reg(h,23));break;
        case 0x78604:set(h,8,reg(h,8)+(uint16_t)reg(h,9));break;
        case 0x78608:write_word(h,reg(h,8)+0x1a,1,0);break;
        case 0x7860c:set(h,9,(uint32_t)((uint32_t)reg(h,9)+1));break;
        case 0x78614:set(h,10,read_word(h,reg(h,8)+0x10,4));break;
        case 0x78618:compare32(h,reg(h,10),(uint16_t)reg(h,9));break;
        case 0x7861c:if(cond(h,8))next=S(78604);break;
        case 0x78620:case 0x78624:case 0x78628:case 0x7862c:
        case 0x78630:case 0x78634:case 0x78638:case 0x7863c:
            write_word(h,reg(h,8)+0x7b0+(h->pc-S(78620))/4,1,0);break;
        case 0x78640:set(h,9,0x3fff);break;
        case 0x78644:set(h,9,reg(h,9)+(reg(h,10)<<11));break;
        case 0x78648:set(h,0,reg(h,9)>>14);break;
        case 0x7864c:write_word(h,reg(h,8)+0x7b8,1,0);break;
        case 0x78650:queue_request(h);break;
        default:halt(h,4,h->pc,h->pc,0);
        }
        h->pc=next;
    }
}
int vm_sptm_nvme_resume_reference(const mapper_bus*bus,U base,
    const sptm_boot_allocate_state*input,U saved_known_mask,
    sptm_io_ranges_result*result,sptm_boot_allocate_state*out) {
    if(!result||!out)return 4;
    memset(result,0,sizeof(*result));
    if(input)*out=*input;else memset(out,0,sizeof(*out));
    if(!bus||!input){result->status=4;result->stop=result->missing=base+UINT64_C(0x788a8);return 4;}
    Context context={.bus=bus,.base=base,.pc=base+UINT64_C(0x788a8),
        .saved_known=saved_known_mask,.s=out,.r=result};execute(&context);return(int)result->status;
}
int vm_sptm_nvme_queue_request_reference(const mapper_bus*bus,U base,
    const sptm_boot_allocate_state*input,sptm_io_ranges_result*result,
    sptm_boot_allocate_state*out) {
    if(!result||!out)return 4;
    memset(result,0,sizeof(*result));
    if(input)*out=*input;else memset(out,0,sizeof(*out));
    if(!bus||!input){result->status=4;result->stop=result->missing=base+UINT64_C(0x785d0);return 4;}
    Context context={.bus=bus,.base=base,.pc=base+UINT64_C(0x785d0),.s=out,.r=result};
    execute(&context);return(int)result->status;
}
