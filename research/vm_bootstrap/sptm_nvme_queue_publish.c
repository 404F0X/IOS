/* Normal NVMe queue publication on the allocating actor's live state. */
#include "sptm_nvme_queue_publish.h"
#include "sptm_io_owner_publish.h"
#include "sptm_io_owner.h"
#include "sptm_sart_map.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    U base,pc,va_known,va_sp;
    unsigned q0_ones;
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
static void move(Context*h,unsigned to,unsigned from) {
    U value=h->s->x[from],known=h->s->known_mask&BIT(from);
    set(h,to,value);if(!known)h->s->known_mask&=~BIT(to);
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
static void spill(Context*h,U off,unsigned a,unsigned b) {
    U address=reg(h,31)+off;
    write_word(h,address,8,h->s->x[a]);write_word(h,address+8,8,h->s->x[b]);
}
static void restore(Context*h,U off,unsigned a,unsigned b) {
    U address=reg(h,31)+off;
    U first=read_word(h,address,8),second=read_word(h,address+8,8);
    set(h,a,first);set(h,b,second);
    U mask=BIT(a)|BIT(b);h->s->known_mask=(h->s->known_mask&~mask)|(h->va_known&mask);
}
static U action(Context*h,unsigned kind,U word,U operand,U modifier) {
    U value=modifier;h->r->actions++;
    if(!h->bus->action||!h->bus->action(h->bus->opaque,kind,h->pc,operand,&value))halt(h,3,h->pc,word,0);
    return value;
}
static U subtract(Context*h,U a,U b,unsigned bits) {
    U mask=bits==32?UINT64_C(0xffffffff):UINT64_MAX;a&=mask;b&=mask;
    U value=(a-b)&mask;
    h->s->nzcv=((value>>(bits-1))<<3)|(!value?4:0)|(a>=b?2:0)|(((a^b)&(a^value))>>(bits-1)&1);
    h->s->nzcv_known=1;return value;
}
static unsigned cond(Context*h,unsigned code) {
    if(!h->s->nzcv_known)halt(h,5,h->pc,32,0);
    unsigned f=(unsigned)h->s->nzcv;
    switch(code){case 0:return(f>>2)&1;case 1:return!(f&4);case 8:return(f&6)==2;case 9:return(f&6)!=2;
    default:halt(h,4,h->pc,code,0);return 0;}
}
static void mapping(Context*h) {
    U expected=h->pc+4;set(h,30,expected);
    sptm_io_ranges_result child;sptm_boot_allocate_state state;
    vm_sptm_sart_map_reference(h->bus,h->base,h->s,&child,&state);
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
    h->r->pending=(service_table_call){.pc=S(8d6c8),.target=S(87334),.return_pc=S(8d6cc),.defined_argument_mask=7};
    memcpy(h->r->pending.arguments,h->s->x,sizeof(h->r->pending.arguments));
    h->r->value=h->s->x[0];halt(h,4,S(87334),S(87334),0);
}
static void execute(Context*h) {
    if(setjmp(h->fault))return;
    for(;;){U next=h->pc+4;
        switch(h->pc-h->base){
        case 0x78654:if(!reg(h,0))next=S(78774);break;
        case 0x78658:move(h,21,0);break;
        case 0x7865c:set(h,30,next);next=S(87a74);break;
        case 0x78660:case 0x7867c:case 0x7869c:set(h,8,read_word(h,reg(h,22)+0x978,8));break;
        case 0x78664:write_word(h,reg(h,8)+0x750,8,reg(h,0));break;
        case 0x78668:write_word(h,reg(h,8)+0x758,8,reg(h,21));break;
        case 0x7866c:move(h,0,19);break;
        case 0x78670:set(h,1,1);break;
        case 0x78674:case 0x78694:set(h,2,0);break;
        case 0x78678:case 0x78698:mapping(h);break;
        case 0x78680:write_word(h,reg(h,8)+0x748,8,reg(h,0));break;
        case 0x78684:set(h,9,read_word(h,reg(h,8)+0x771,1));break;
        case 0x78688:if(!(uint32_t)reg(h,9))next=S(786a4);break;
        case 0x7868c:move(h,0,20);break;
        case 0x78690:set(h,1,4);break;
        case 0x786a0:write_word(h,reg(h,8)+0x778,8,reg(h,0));break;
        case 0x786a4:set(h,9,UINT64_C(0xffffffff));break;
        case 0x786a8:write_word(h,reg(h,8)+0x780,4,reg(h,9));break;
        case 0x786ac:h->q0_ones=1;break;
        case 0x786b0:case 0x786c8:{
            if(!h->q0_ones)halt(h,5,h->pc,64,16);
            U address=reg(h,31)+(h->pc==S(786b0)?0x20:0x10);
            write_word(h,address,8,UINT64_MAX);write_word(h,address+8,8,UINT64_MAX);break;
        }
        case 0x786b4:set(h,10,read_word(h,reg(h,31)+0x28,8));break;
        case 0x786b8:write_word(h,reg(h,8)+0x790,8,reg(h,10));break;
        case 0x786bc:set(h,10,read_word(h,reg(h,31)+0x20,8));break;
        case 0x786c0:write_word(h,reg(h,8)+0x788,8,reg(h,10));break;
        case 0x786c4:write_word(h,reg(h,8)+0x798,4,reg(h,9));break;
        case 0x786cc:set(h,9,read_word(h,reg(h,31)+0x18,8));break;
        case 0x786d0:write_word(h,reg(h,8)+0x7a8,8,reg(h,9));break;
        case 0x786d4:set(h,9,read_word(h,reg(h,31)+0x10,8));break;
        case 0x786d8:write_word(h,reg(h,8)+0x7a0,8,reg(h,9));break;
        case 0x786dc:set(h,9,read_word(h,reg(h,8)+0x10,4));break;
        case 0x786e0:set(h,9,(uint32_t)((uint32_t)reg(h,9)<<7));break;
        case 0x786e4:set(h,9,(uint32_t)((uint32_t)reg(h,9)+0xfff));break;
        case 0x786e8:set(h,19,reg(h,9)&UINT64_C(0xfffff000));break;
        case 0x786ec:set(h,8,read_word(h,reg(h,8)+0x19,1));break;
        case 0x786f0:(void)subtract(h,reg(h,8),0,32);break;
        case 0x786f4:set(h,8,4);break;
        case 0x786f8:set(h,9,2);break;
        case 0x786fc:if(cond(h,0))move(h,8,9);break;
        case 0x78700:set(h,9,0x3fff);break;
        case 0x78704:set(h,8,reg(h,8)*reg(h,19)+reg(h,9));break;
        case 0x78708:set(h,0,reg(h,8)>>14);break;
        case 0x7870c:queue_request(h);break;
        case 0x87a74:{U lr=reg(h,30),sp=reg(h,31);
            U signed_lr=action(h,17,UINT64_C(0xd503237f),lr,sp);set(h,30,signed_lr);
            h->va_sp=sp;h->va_known=h->s->known_mask;break;}
        case 0x87a78:set(h,31,reg(h,31)-0x30);break;
        case 0x87a7c:spill(h,0x10,20,19);break;
        case 0x87a80:spill(h,0x20,29,30);break;
        case 0x87a84:set(h,29,reg(h,31)+0x20);break;
        case 0x87a88:move(h,19,0);break;
        case 0x87a8c:set(h,8,S(a53f8));break;
        case 0x87a90:case 0x87a9c:case 0x87aac:break;
        case 0x87a94:set(h,8,read_word(h,reg(h,8),8));break;
        case 0x87a98:if(!((uint32_t)reg(h,8)&0x100))next=S(87b38);break;
        case 0x87aa0:set(h,8,read_word(h,S(a5a58),4));break;
        case 0x87aa4:if(!(uint32_t)reg(h,8))next=S(87aec);break;
        case 0x87aa8:set(h,9,S(a5a70));break;
        case 0x87ab0:next=S(87ac0);break;
        case 0x87ab4:set(h,9,reg(h,9)+0x18);break;
        case 0x87ab8:set(h,8,subtract(h,reg(h,8),1,64));break;
        case 0x87abc:if(cond(h,0))next=S(87aec);break;
        case 0x87ac0:set(h,10,read_word(h,reg(h,9)-8,8));break;
        case 0x87ac4:(void)subtract(h,reg(h,10),reg(h,19),64);break;
        case 0x87ac8:if(cond(h,8))next=S(87ab4);break;
        case 0x87acc:set(h,11,read_word(h,reg(h,9),4));break;
        case 0x87ad0:set(h,11,reg(h,10)+(reg(h,11)<<14));break;
        case 0x87ad4:(void)subtract(h,reg(h,11),reg(h,19),64);break;
        case 0x87ad8:if(cond(h,9))next=S(87ab4);break;
        case 0x87adc:set(h,8,read_word(h,reg(h,9)-0x10,8));break;
        case 0x87ae0:set(h,9,reg(h,19)-reg(h,10));break;
        case 0x87ae4:set(h,0,reg(h,9)+reg(h,8));break;
        case 0x87ae8:next=S(87b28);break;
        case 0x87b28:restore(h,0x20,29,30);break;
        case 0x87b2c:restore(h,0x10,20,19);break;
        case 0x87b30:set(h,31,reg(h,31)+0x30);break;
        case 0x87b34:{U target=action(h,18,UINT64_C(0xd65f0fff),reg(h,30),reg(h,31));
            if(target!=S(78660)||h->s->sp!=h->va_sp)halt(h,4,target,target,0);
            next=target;break;}
        default:halt(h,4,h->pc,h->pc,0);
        }
        h->pc=next;
    }
}
int vm_sptm_nvme_queue_publish_reference(const mapper_bus*bus,U base,
    const sptm_boot_allocate_state*input,U saved_known_mask,
    sptm_io_ranges_result*result,sptm_boot_allocate_state*out) {
    if(!result||!out)return 4;
    memset(result,0,sizeof(*result));
    if(input)*out=*input;else memset(out,0,sizeof(*out));
    if(!bus||!input){result->status=4;result->stop=result->missing=base+UINT64_C(0x8d6cc);return 4;}
    sptm_entry_slot_cpu_map_result child;sptm_boot_allocate_state state;
    vm_sptm_io_owner_pages_return_reference(bus,base,out,base+UINT64_C(0x78654),saved_known_mask,&child,&state);
    *out=state;result->reads=child.reads;result->writes=child.writes;result->actions=child.actions;
    result->status=child.status;result->stop=child.stop;result->missing=child.missing;result->width=child.width;
    if(child.status)return(int)child.status;
    if(child.stop!=base+UINT64_C(0x78654)){result->status=4;result->missing=child.stop;return 4;}
    Context context={.bus=bus,.base=base,.pc=child.stop,.s=out,.r=result};
    execute(&context);return(int)result->status;
}
