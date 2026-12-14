/* Fixed T8132 ordinary NVMe registration/DT prefix; no device operations. */
#include "sptm_nvme_initialize.h"
#include "sptm_io_owner_first.h"
#include "sptm_sart_translate.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    U base,pc;
    unsigned q0_zero;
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
static void pair_load(Context*h,U address,unsigned a,unsigned b) {
    U first=read_word(h,address,8),second=read_word(h,address+8,8);
    set(h,a,first);set(h,b,second);
}
static U action(Context*h,unsigned kind,U word,U operand,U modifier) {
    U value=modifier;h->r->actions++;
    if(!h->bus->action||!h->bus->action(h->bus->opaque,kind,h->pc,operand,&value))halt(h,3,h->pc,word,0);
    return value;
}
static void compare(Context*h,U a,U b,unsigned bits) {
    U mask=bits==32?UINT64_C(0xffffffff):UINT64_MAX;a&=mask;b&=mask;
    U value=(a-b)&mask;
    h->s->nzcv=((value>>(bits-1))<<3)|(!value?4:0)|(a>=b?2:0)|(((a^b)&(a^value))>>(bits-1)&1);
    h->s->nzcv_known=1;
}
static unsigned cond(Context*h,unsigned code) {
    if(!h->s->nzcv_known)halt(h,5,h->pc,32,0);
    unsigned flags=(unsigned)h->s->nzcv;
    switch(code){case 0:return(flags>>2)&1;case 1:return!(flags&4);
    case 2:return(flags>>1)&1;case 9:return(flags&6)!=2;
    default:halt(h,4,h->pc,code,0);return 0;}
}
enum { REGISTER,GET,LOOKUP,PROPERTY,TRANSLATE };
static void helper(Context*h,unsigned kind) {
    U expected=h->pc+4;set(h,30,expected);
    sptm_boot_allocate_state state;
    if(kind<=GET){
        sptm_entry_slot_cpu_map_result child;
        vm_sptm_io_owner_record_state_reference(h->bus,h->base,
            kind==REGISTER?S(8d7e0):S(8dd0c),h->s,&child,&state);
        *h->s=state;h->r->reads+=child.reads;h->r->writes+=child.writes;h->r->actions+=child.actions;
        if(child.status||child.stop!=expected)halt(h,child.status?child.status:4,child.stop,child.missing,child.width);
    }else{
        sptm_io_ranges_result child;
        if(kind==LOOKUP)vm_sptm_io_lookup_state_reference(h->bus,h->base,h->s,&child,&state);
        else if(kind==PROPERTY)vm_sptm_io_property_state_reference(h->bus,h->base,h->s,&child,&state);
        else vm_sptm_sart_translate_reference(h->bus,h->base,h->s,&child,&state);
        *h->s=state;h->r->reads+=child.reads;h->r->writes+=child.writes;h->r->actions+=child.actions;
        if(child.status||!child.returned||child.stop!=expected){h->r->pending=child.pending;
            h->r->value=child.value;halt(h,child.status?child.status:4,child.stop,child.missing,child.width);}
    }
}
static void pending(Context*h,U target,unsigned mask) {
    for(unsigned i=0;i<8;i++)if(mask&(1u<<i))(void)reg(h,i);
    h->r->pending=(service_table_call){.pc=h->pc,.target=target,.return_pc=h->pc+4,.defined_argument_mask=mask};
    memcpy(h->r->pending.arguments,h->s->x,sizeof(h->r->pending.arguments));
    set(h,30,h->pc+4);h->r->value=h->s->x[0];halt(h,4,target,target,0);
}
static void execute(Context*h) {
    if(setjmp(h->fault))return;
    for(;;){U next=h->pc+4;
        switch(h->pc-h->base){
        case 0x8e56c:{U target=action(h,23,UINT64_C(0xd73f0911),reg(h,8),reg(h,17));
            set(h,30,next);if(target!=S(78338))halt(h,4,target,target,0);next=target;break;}
        case 0x78338:case 0x78874:set(h,30,action(h,17,UINT64_C(0xd503237f),reg(h,30),reg(h,31)));break;
        case 0x7833c:set(h,31,reg(h,31)-0x120);break;
        case 0x78340:spill(h,0xc0,28,27);break;
        case 0x78344:spill(h,0xd0,26,25);break;
        case 0x78348:spill(h,0xe0,24,23);break;
        case 0x7834c:spill(h,0xf0,22,21);break;
        case 0x78350:spill(h,0x100,20,19);break;
        case 0x78354:spill(h,0x110,29,30);break;
        case 0x78358:set(h,29,reg(h,31)+0x110);break;
        case 0x7835c:case 0x78360:case 0x78370:case 0x78384:case 0x78394:
        case 0x783c4:case 0x783e0:case 0x78408:case 0x7842c:case 0x78454:
        case 0x78478:case 0x7849c:case 0x784cc:case 0x7853c:case 0x78890:break;
        case 0x78364:set(h,8,read_word(h,S(fb40),8));break;
        case 0x78368:write_word(h,reg(h,29)-0x58,8,reg(h,8));break;
        case 0x7836c:set(h,0,S(7126));break;
        case 0x78374:helper(h,REGISTER);break;
        case 0x78378:helper(h,GET);break;
        case 0x7837c:set(h,22,S(58000));break;
        case 0x78380:write_word(h,reg(h,22)+0x978,8,reg(h,0));break;
        case 0x78388:set(h,19,read_word(h,S(589a0),8));break;
        case 0x7838c:write_word(h,reg(h,31)+0x88,8,0);break;
        case 0x78390:set(h,2,S(d28f));break;
        case 0x78398:set(h,3,reg(h,31)+0x88);break;
        case 0x7839c:case 0x783e8:case 0x78410:case 0x7850c:case 0x78520:case 0x78544:move(h,0,19);break;
        case 0x783a0:case 0x783ec:case 0x78548:set(h,1,0);break;
        case 0x783a4:case 0x783f0:case 0x78414:case 0x7854c:helper(h,LOOKUP);break;
        case 0x783a8:case 0x783f4:case 0x78418:case 0x78440:case 0x78468:
        case 0x7848c:case 0x784b0:case 0x784e0:case 0x78550:compare(h,reg(h,0),1,32);break;
        case 0x783ac:if(cond(h,1))next=S(7878c);break;
        case 0x783b0:write_word(h,reg(h,31)+0x84,4,0);break;
        case 0x783b4:write_word(h,reg(h,31)+0x78,8,0);break;
        case 0x783b8:set(h,0,read_word(h,reg(h,31)+0x88,8));break;
        case 0x783bc:case 0x78424:case 0x7844c:case 0x78470:case 0x78494:case 0x784c4:
            pair_load(h,reg(h,19),4,5);break;
        case 0x783c0:set(h,1,S(776d));break;
        case 0x783c8:case 0x78430:case 0x78458:case 0x7847c:case 0x784a0:set(h,2,reg(h,31)+0x78);break;
        case 0x783cc:case 0x78434:case 0x7845c:case 0x78480:case 0x784a4:case 0x784d4:set(h,3,reg(h,31)+0x84);break;
        case 0x783d0:case 0x7843c:case 0x78464:case 0x78488:case 0x784ac:case 0x784dc:helper(h,PROPERTY);break;
        case 0x783d4:case 0x78514:move(h,21,0);break;
        case 0x783d8:write_word(h,reg(h,31)+0x70,8,0);break;
        case 0x783dc:set(h,2,S(7786));break;
        case 0x783e4:set(h,3,reg(h,31)+0x70);break;
        case 0x783f8:if(cond(h,1))next=S(787a4);break;
        case 0x783fc:write_word(h,reg(h,31)+0x68,8,0);break;
        case 0x78400:set(h,1,read_word(h,reg(h,31)+0x70,8));break;
        case 0x78404:set(h,2,S(77a9));break;
        case 0x7840c:set(h,3,reg(h,31)+0x68);break;
        case 0x7841c:if(cond(h,1))next=S(787bc);break;
        case 0x78420:set(h,20,read_word(h,reg(h,31)+0x68,8));break;
        case 0x78428:set(h,1,S(77cc));break;
        case 0x78438:case 0x78460:case 0x78484:case 0x784a8:case 0x784d8:move(h,0,20);break;
        case 0x78444:if(cond(h,0))compare(h,reg(h,21),1,32);else{h->s->nzcv=0;h->s->nzcv_known=1;}break;
        case 0x78448:set(h,23,cond(h,0));break;
        case 0x78450:set(h,1,S(77dc));break;
        case 0x7846c:set(h,24,cond(h,1));break;
        case 0x78474:set(h,1,S(77eb));break;
        case 0x78490:set(h,25,cond(h,0));break;
        case 0x78498:set(h,1,S(77fd));break;
        case 0x784b4:if(cond(h,1))next=S(787d4);break;
        case 0x784b8:set(h,8,read_word(h,reg(h,31)+0x78,8));break;
        case 0x784bc:set(h,26,read_word(h,reg(h,8),4));break;
        case 0x784c0:write_word(h,reg(h,31)+0x60,8,0);break;
        case 0x784c8:set(h,1,S(a192));break;
        case 0x784d0:set(h,2,reg(h,31)+0x60);break;
        case 0x784e4:if(cond(h,1))next=S(787ec);break;
        case 0x784e8:set(h,8,read_word(h,reg(h,31)+0x84,4));break;
        case 0x784ec:compare(h,reg(h,8),0x3f,32);break;
        case 0x784f0:if(cond(h,9))next=S(78804);break;
        case 0x784f4:set(h,20,read_word(h,reg(h,31)+0x60,8));break;
        case 0x784f8:set(h,2,read_word(h,reg(h,20)+0x38,8));break;
        case 0x784fc:set(h,8,reg(h,2)>>14);break;
        case 0x78500:compare(h,reg(h,8),0xa,64);break;
        case 0x78504:if(cond(h,9))next=S(7881c);break;
        case 0x78508:set(h,1,read_word(h,reg(h,20)+0x30,8));break;
        case 0x78510:case 0x78524:helper(h,TRANSLATE);break;
        case 0x78518:if(!(uint32_t)reg(h,23))next=S(78530);break;
        case 0x7851c:pair_load(h,reg(h,20)+0x90,1,2);break;
        case 0x78528:move(h,20,0);break;
        case 0x7852c:next=S(78534);break;
        case 0x78530:set(h,20,0);break;
        case 0x78534:write_word(h,reg(h,31)+0x58,8,0);break;
        case 0x78538:set(h,2,S(7892));break;
        case 0x78540:set(h,3,reg(h,31)+0x58);break;
        case 0x78554:if(cond(h,1))next=S(785d0);break;
        case 0x78558:h->q0_zero=1;break;
        case 0x7855c:
            if(!h->q0_zero)halt(h,5,h->pc,64,16);
            for(unsigned i=0;i<4;i++)write_word(h,reg(h,29)-0x80+i*8,8,0);
            break;
        case 0x78560:write_word(h,reg(h,31)+0x50,8,0);break;
        case 0x78564:set(h,8,0x37);break;
        case 0x78568:write_word(h,reg(h,31),8,reg(h,8));break;
        case 0x7856c:set(h,0,reg(h,29)-0x80);break;
        case 0x78570:set(h,30,next);next=S(78874);break;
        case 0x78878:set(h,31,reg(h,31)-0x20);break;
        case 0x7887c:spill(h,0x10,29,30);break;
        case 0x78880:set(h,29,reg(h,31)+0x10);break;
        case 0x78884:set(h,8,reg(h,29)+0x10);break;
        case 0x78888:write_word(h,reg(h,31)+8,8,reg(h,8));break;
        case 0x7888c:set(h,4,S(78ad));break;
        case 0x78894:set(h,5,reg(h,29)+0x10);break;
        case 0x78898:case 0x788a0:set(h,h->pc==S(78898)?1:3,0x20);break;
        case 0x7889c:set(h,2,0);break;
        case 0x788a4:pending(h,S(6cef0),0x3f);break;
        default:halt(h,4,h->pc,h->pc,0);
        }
        h->pc=next;
    }
}
int vm_sptm_nvme_initialize_reference(const mapper_bus*bus,U base,
    const sptm_boot_allocate_state*input,sptm_io_ranges_result*result,
    sptm_boot_allocate_state*out) {
    if(!result||!out)return 4;
    memset(result,0,sizeof(*result));
    if(input)*out=*input;else memset(out,0,sizeof(*out));
    if(!bus||!input){result->status=4;result->stop=result->missing=base+UINT64_C(0x8e56c);return 4;}
    Context context={.bus=bus,.base=base,.pc=base+UINT64_C(0x8e56c),.s=out,.r=result};
    execute(&context);return(int)result->status;
}
