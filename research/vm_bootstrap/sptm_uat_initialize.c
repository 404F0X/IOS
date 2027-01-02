/* Fixed T8132 ordinary UAT owner and callback prefix on its own live Bus. */
#include "sptm_uat_initialize.h"
#include "sptm_io_owner.h"
#include "sptm_io_owner_publish.h"
#include "sptm_io_owner_first.h"
#include "sptm_cpu_page_allocate.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    U base,pc;
    sptm_boot_allocate_state *s;
    sptm_io_ranges_result *r;
    sptm_uat_service_fn mapping,physical_record_va;
    jmp_buf fault;
} Context;
#define S(off) (h->base+UINT64_C(0x##off))
#define BIT(n) (UINT64_C(1)<<(n))
static void halt(Context *h,unsigned status,U pc,U missing,U width) {
    h->r->status=status;h->r->stop=pc;h->r->missing=missing;h->r->width=width;
    longjmp(h->fault,1);
}
static U reg(Context *h,unsigned n) {
    if(n==31){if(!h->s->sp_known)halt(h,5,h->pc,31,8);return h->s->sp;}
    if(!(h->s->known_mask&BIT(n)))halt(h,5,h->pc,n,8);
    return h->s->x[n];
}
static void set(Context *h,unsigned n,U value) {
    if(n==31){h->s->sp=value;h->s->sp_known=1;}
    else{h->s->x[n]=value;h->s->known_mask|=BIT(n);}
}
static void move(Context *h,unsigned to,unsigned from) {
    U known=h->s->known_mask&BIT(from);
    set(h,to,h->s->x[from]);if(!known)h->s->known_mask&=~BIT(to);
}
static U read_word(Context *h,U address,unsigned width) {
    U value=0;
    if(!h->bus->read||!h->bus->read(h->bus->opaque,h->pc,address,width,&value))
        halt(h,1,h->pc,address,width);
    h->r->reads++;return width==4?(uint32_t)value:value;
}
static void write_word(Context *h,U address,unsigned width,U value) {
    if(width==4)value=(uint32_t)value;
    if(!h->bus->write||!h->bus->write(h->bus->opaque,h->pc,address,width,value))
        halt(h,2,h->pc,address,width);
    h->r->writes++;
}
static void spill(Context *h,U off,unsigned a,unsigned b) {
    U address=reg(h,31)+off;
    write_word(h,address,8,h->s->x[a]);write_word(h,address+8,8,h->s->x[b]);
}
static U action(Context *h,unsigned kind,U word,U operand,U modifier) {
    U value=modifier;h->r->actions++;
    if(!h->bus->action||!h->bus->action(h->bus->opaque,kind,h->pc,operand,&value))
        halt(h,3,h->pc,word,0);
    return value;
}
static U compare(Context *h,U a,U b,unsigned bits) {
    U mask=bits==32?UINT64_C(0xffffffff):UINT64_MAX;a&=mask;b&=mask;
    U value=(a-b)&mask;
    h->s->nzcv=((value>>(bits-1))<<3)|(!value?4:0)|(a>=b?2:0)|
        (((a^b)&(a^value))>>(bits-1)&1);
    h->s->nzcv_known=1;
    return value;
}
static unsigned unequal(Context *h) {
    if(!h->s->nzcv_known)halt(h,5,h->pc,32,0);
    return !(h->s->nzcv&4);
}
enum { REGISTER,GET,LOOKUP,PROPERTY };
static void helper(Context *h,unsigned kind) {
    U expected=h->pc+4;set(h,30,expected);
    sptm_boot_allocate_state state;
    if(kind<=GET){
        sptm_entry_slot_cpu_map_result r;
        vm_sptm_io_owner_record_state_reference(h->bus,h->base,
            kind==REGISTER?S(8d7e0):S(8dd0c),h->s,&r,&state);
        *h->s=state;h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
        if(r.status||r.stop!=expected)halt(h,r.status?r.status:4,r.stop,r.missing,r.width);
    }else{
        sptm_io_ranges_result r;
        if(kind==LOOKUP)vm_sptm_io_lookup_state_reference(h->bus,h->base,h->s,&r,&state);
        else vm_sptm_io_property_state_reference(h->bus,h->base,h->s,&r,&state);
        *h->s=state;h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
        if(r.status||r.stop!=expected||!r.returned){h->r->pending=r.pending;
            halt(h,r.status?r.status:4,r.stop,r.missing,r.width);}
    }
}
static void pending(Context *h,U target,unsigned required) {
    for(unsigned n=0;n<8;n++)if(required&(1u<<n))(void)reg(h,n);
    h->r->pending=(service_table_call){.pc=h->pc,.target=target,
        .return_pc=h->pc+4,.defined_argument_mask=h->s->known_mask&0xff};
    memcpy(h->r->pending.arguments,h->s->x,sizeof(h->r->pending.arguments));
    set(h,30,h->pc+4);h->r->value=h->s->x[0];halt(h,4,target,target,0);
}
static void memory_service(Context *h,sptm_uat_service_fn fn,U target,unsigned mask) {
    if(!fn)pending(h,target,mask);
    U expected=h->pc+4,sp=reg(h,31);
    set(h,30,expected);
    sptm_boot_allocate_state state;
    sptm_io_ranges_result r;
    fn(h->bus,h->base,h->s,&r,&state);
    *h->s=state;
    h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
    if(r.status||!r.returned||r.stop!=expected||!state.sp_known||state.sp!=sp){
        h->r->pending=r.pending;
        halt(h,r.status?r.status:4,r.stop,r.missing,r.width);
    }
}
static void execute(Context *h) {
    if(setjmp(h->fault))return;
    for(;;){U next=h->pc+4;
        switch(h->pc-h->base){
        case 0x8e56c:{U target=action(h,23,UINT64_C(0xd73f0911),reg(h,8),reg(h,17));
            set(h,30,next);if(target!=S(7139c))halt(h,4,target,target,0);next=target;break;}
        case 0x7139c:set(h,30,action(h,17,UINT64_C(0xd503237f),reg(h,30),reg(h,31)));break;
        case 0x713a0:set(h,31,reg(h,31)-0xf0);break;
        case 0x713a4:spill(h,0x90,28,27);break;
        case 0x713a8:spill(h,0xa0,26,25);break;
        case 0x713ac:spill(h,0xb0,24,23);break;
        case 0x713b0:spill(h,0xc0,22,21);break;
        case 0x713b4:spill(h,0xd0,20,19);break;
        case 0x713b8:spill(h,0xe0,29,30);break;
        case 0x713bc:set(h,29,reg(h,31)+0xe0);break;
        case 0x713c0:case 0x713c4:case 0x713d4:case 0x713ec:case 0x71400:
        case 0x71430:case 0x71464:case 0x71480:case 0x714c4:
        case 0x7202c:case 0x72040:case 0x720a4:case 0x720b0:
        case 0x720bc:case 0x720c8:case 0x720d4:case 0x720e0:
        case 0x720ec:case 0x720f8:case 0x7228c:case 0x7229c:break;
        case 0x713c8:set(h,8,read_word(h,S(fb40),8));break;
        case 0x713cc:write_word(h,reg(h,29)-0x58,8,reg(h,8));break;
        case 0x713d0:set(h,0,S(5e52));break;
        case 0x713d8:helper(h,REGISTER);break;
        case 0x713dc:helper(h,GET);break;
        case 0x713e0:set(h,8,S(59000));break;
        case 0x713e4:write_word(h,reg(h,8)+0x3d8,8,reg(h,0));break;
        case 0x713e8:if(!reg(h,0))next=S(720a0);break;
        case 0x713f0:set(h,19,read_word(h,S(589a0),8));break;
        case 0x713f4:if(!reg(h,19))next=S(720b8);break;
        case 0x713f8:write_word(h,reg(h,31)+0x28,8,0);break;
        case 0x713fc:set(h,2,S(5e8d));break;
        case 0x71404:set(h,3,reg(h,31)+0x28);break;
        case 0x71408:move(h,0,19);break;
        case 0x7140c:set(h,1,0);break;
        case 0x71410:helper(h,LOOKUP);break;
        case 0x71414:case 0x71448:case 0x71498:compare(h,reg(h,0),1,32);break;
        case 0x71418:if(unequal(h))next=S(720d0);break;
        case 0x7141c:set(h,20,read_word(h,reg(h,31)+0x28,8));break;
        case 0x71420:case 0x71470:write_word(h,reg(h,31)+0x60,8,0);break;
        case 0x71424:case 0x71474:write_word(h,reg(h,31)+0x40,4,0);break;
        case 0x71428:case 0x71478:{U address=reg(h,19);
            U a=read_word(h,address,8),b=read_word(h,address+8,8);set(h,4,a);set(h,5,b);break;}
        case 0x7142c:set(h,21,S(5ebd));break;
        case 0x71434:case 0x71484:set(h,2,reg(h,31)+0x60);break;
        case 0x71438:case 0x71488:set(h,3,reg(h,31)+0x40);break;
        case 0x7143c:case 0x7148c:move(h,0,20);break;
        case 0x71440:case 0x71490:move(h,1,21);break;
        case 0x71444:case 0x71494:helper(h,PROPERTY);break;
        case 0x7144c:case 0x7149c:if(unequal(h))next=S(72288);break;
        case 0x71450:case 0x714a0:set(h,8,read_word(h,reg(h,31)+0x40,4));break;
        case 0x71454:case 0x714a4:compare(h,reg(h,8),8,32);break;
        case 0x71458:case 0x714a8:if(unequal(h))next=S(72024);break;
        case 0x7145c:case 0x714ac:set(h,8,read_word(h,reg(h,31)+0x60,8));break;
        case 0x71460:case 0x714b0:set(h,8,read_word(h,reg(h,8),8));break;
        case 0x71468:case 0x714c8:set(h,9,read_word(h,S(593d8),8));break;
        case 0x7146c:write_word(h,reg(h,9)+0x30,8,reg(h,8));break;
        case 0x7147c:set(h,21,S(5ed4));break;
        case 0x714b4:compare(h,reg(h,8),0x4000,64);break;
        case 0x714b8:if(!(h->s->nzcv&2))next=S(720e8);break;
        case 0x714bc:set(h,9,reg(h,8)&0x3fff);break;
        case 0x714c0:if(reg(h,9))next=S(720e8);break;
        case 0x714cc:set(h,0,read_word(h,reg(h,9)+0x30,8));break;
        case 0x714d0:set(h,1,reg(h,8)>>14);break;
        case 0x714d4:set(h,2,1);break;
        case 0x714d8:case 0x7158c:case 0x71648:case 0x71788:
            memory_service(h,h->mapping,S(8d8f8),7);break;
        /* The remaining required runtime pairs: shared L2, GPU and handoff. */
        case 0x714dc:case 0x7152c:case 0x71590:case 0x715e0:case 0x716d0:case 0x71720:
            write_word(h,reg(h,31)+0x60,8,0);break;
        case 0x714e0:case 0x71530:case 0x71594:case 0x715e4:case 0x716d4:case 0x71724:
            write_word(h,reg(h,31)+0x40,4,0);break;
        case 0x714e4:case 0x71534:case 0x71598:case 0x715e8:case 0x716d8:case 0x71728:{
            U address=reg(h,19),a=read_word(h,address,8),b=read_word(h,address+8,8);
            set(h,4,a);set(h,5,b);break;}
        case 0x714e8:set(h,21,S(5f4e));break;
        case 0x71538:set(h,21,S(5f68));break;
        case 0x7159c:set(h,21,S(5fcd));break;
        case 0x715ec:set(h,21,S(5fdd));break;
        case 0x716dc:set(h,21,S(6042));break;
        case 0x7172c:set(h,21,S(6053));break;
        case 0x714ec:case 0x71520:case 0x7153c:case 0x71578:case 0x715a0:
        case 0x715d4:case 0x715f0:case 0x71658:case 0x71674:case 0x716b4:
        case 0x716e0:case 0x71714:case 0x71730:case 0x71774:break;
        case 0x714f0:case 0x71540:case 0x715a4:case 0x715f4:case 0x716e4:case 0x71734:
            set(h,2,reg(h,31)+0x60);break;
        case 0x714f4:case 0x71544:case 0x715a8:case 0x715f8:case 0x716e8:case 0x71738:
            set(h,3,reg(h,31)+0x40);break;
        case 0x714f8:case 0x71548:case 0x715ac:case 0x715fc:case 0x716ec:case 0x7173c:move(h,0,20);break;
        case 0x714fc:case 0x7154c:case 0x715b0:case 0x71600:case 0x716f0:case 0x71740:move(h,1,21);break;
        case 0x71500:case 0x71550:case 0x715b4:case 0x71604:case 0x716f4:case 0x71744:helper(h,PROPERTY);break;
        case 0x71504:case 0x71554:case 0x715b8:case 0x71608:case 0x716f8:case 0x71748:
            (void)compare(h,reg(h,0),1,32);break;
        case 0x71508:case 0x71558:case 0x715bc:case 0x7160c:case 0x716fc:case 0x7174c:
            if(unequal(h)){next=S(72288);}break;
        case 0x7150c:case 0x7155c:case 0x715c0:case 0x71610:case 0x71700:case 0x71750:
            set(h,8,read_word(h,reg(h,31)+0x40,4));break;
        case 0x71510:case 0x71560:case 0x715c4:case 0x71614:case 0x71704:case 0x71754:
            (void)compare(h,reg(h,8),8,32);break;
        case 0x71514:case 0x71564:case 0x715c8:case 0x71618:case 0x71708:case 0x71758:
            if(unequal(h)){next=S(72024);}break;
        case 0x71518:case 0x71568:case 0x715cc:case 0x7161c:case 0x7170c:case 0x7175c:
            set(h,8,read_word(h,reg(h,31)+0x60,8));break;
        case 0x7151c:case 0x7156c:case 0x715d0:case 0x71620:case 0x71710:case 0x71760:
            set(h,8,read_word(h,reg(h,8),8));break;
        case 0x71524:case 0x715d8:case 0x71718:set(h,9,read_word(h,S(593d8),8));break;
        case 0x71528:write_word(h,reg(h,9)+0x28,8,reg(h,8));break;
        case 0x715dc:write_word(h,reg(h,9)+0x40,8,reg(h,8));break;
        case 0x7171c:write_word(h,reg(h,9)+0x50,8,reg(h,8));break;
        case 0x71570:(void)compare(h,reg(h,8),0x4000,64);break;
        case 0x71574:if(unequal(h))next=S(72100);break;
        case 0x7157c:set(h,8,read_word(h,S(593d8),8));break;
        case 0x71580:set(h,0,read_word(h,reg(h,8)+0x28,8));break;
        case 0x71584:case 0x71588:set(h,h->pc==S(71584)?1:2,1);break;
        case 0x71624:case 0x71764:(void)compare(h,reg(h,8),0x4000,64);break;
        case 0x71628:if(!(h->s->nzcv&2))next=S(72118);break;
        case 0x71768:if(!(h->s->nzcv&2))next=S(7214c);break;
        case 0x7162c:case 0x7176c:set(h,9,reg(h,8)&0x3fff);break;
        case 0x71630:if(reg(h,9))next=S(72118);break;
        case 0x71770:if(reg(h,9))next=S(7214c);break;
        case 0x71634:set(h,20,S(59000));break;
        case 0x71638:set(h,9,read_word(h,reg(h,20)+0x3d8,8));break;
        case 0x7163c:set(h,0,read_word(h,reg(h,9)+0x40,8));break;
        case 0x71640:case 0x71780:set(h,1,reg(h,8)>>14);break;
        case 0x71644:case 0x71784:set(h,2,2);break;
        case 0x7164c:set(h,8,read_word(h,reg(h,20)+0x3d8,8));break;
        case 0x71650:set(h,0,read_word(h,reg(h,8)+0x40,8));break;
        case 0x71654:set(h,8,S(a53f8));break;
        case 0x7165c:set(h,8,read_word(h,reg(h,8),8));break;
        case 0x71660:set(h,9,S(a5000));break;
        case 0x71664:if(!(reg(h,8)&0x100))next=S(72130);break;
        case 0x71668:set(h,8,read_word(h,reg(h,9)+0xa58,4));break;
        case 0x7166c:if(!(uint32_t)reg(h,8))next=S(716b0);break;
        case 0x71670:set(h,9,S(a5a68));break;
        case 0x71678:next=S(71688);break;
        case 0x7167c:set(h,9,reg(h,9)+24);break;
        case 0x71680:set(h,8,compare(h,reg(h,8),1,64));break;
        case 0x71684:if(!unequal(h))next=S(716b0);break;
        case 0x71688:set(h,11,read_word(h,reg(h,9)-8,8));break;
        case 0x7168c:set(h,10,compare(h,reg(h,0),reg(h,11),64));break;
        case 0x71690:if(!(h->s->nzcv&2))next=S(7167c);break;
        case 0x71694:set(h,12,read_word(h,reg(h,9)+8,4));break;
        case 0x71698:set(h,11,reg(h,11)+(reg(h,12)<<14));break;
        case 0x7169c:(void)compare(h,reg(h,11),reg(h,0),64);break;
        case 0x716a0:if((h->s->nzcv&6)!=2)next=S(7167c);break;
        case 0x716a4:set(h,8,read_word(h,reg(h,9),8));break;
        case 0x716a8:set(h,0,reg(h,10)+reg(h,8));break;
        case 0x716ac:next=S(716b4);break;
        case 0x716b0:memory_service(h,h->physical_record_va,S(8d558),1);break;
        case 0x716b8:set(h,8,read_word(h,S(593d8),8));break;
        case 0x716bc:write_word(h,reg(h,8)+0x48,8,reg(h,0));break;
        case 0x716c0:set(h,8,1);break;
        case 0x716c4:set(h,9,S(58000));break;
        case 0x716c8:write_word(h,reg(h,9)+0x100,1,reg(h,8));break;
        case 0x716cc:set(h,20,read_word(h,reg(h,31)+0x28,8));break;
        case 0x71778:set(h,9,read_word(h,S(593d8),8));break;
        case 0x7177c:set(h,0,read_word(h,reg(h,9)+0x50,8));break;
        case 0x72024:set(h,9,8);break;
        case 0x72028:set(h,10,S(58a6));break;
        case 0x72288:set(h,8,S(58a6));break;
        case 0x72030:{U a=reg(h,31)+0x10;write_word(h,a,8,reg(h,9));write_word(h,a+8,8,reg(h,8));break;}
        case 0x72034:write_word(h,reg(h,31)+8,8,reg(h,21));break;
        case 0x72038:write_word(h,reg(h,31),8,reg(h,10));break;
        case 0x7203c:set(h,0,S(58b6));break;
        case 0x720a0:case 0x720b8:case 0x720d0:set(h,8,S(5e76));break;
        case 0x720a8:case 0x720c0:write_word(h,reg(h,31),8,reg(h,8));break;
        case 0x720ac:set(h,0,S(5e5d));break;
        case 0x720c4:set(h,0,S(e11f));break;
        case 0x720d8:{U a=reg(h,31);write_word(h,a,8,reg(h,8));write_word(h,a+8,8,reg(h,0));break;}
        case 0x720dc:set(h,0,S(5e99));break;
        case 0x720e8:set(h,9,S(5e76));break;
        case 0x720f0:{U a=reg(h,31);write_word(h,a,8,reg(h,9));write_word(h,a+8,8,reg(h,8));break;}
        case 0x720f4:set(h,0,S(5eeb));break;
        case 0x72044:case 0x720b4:case 0x720cc:case 0x720e4:case 0x720fc:
            pending(h,S(94a84),1);break;
        case 0x72290:write_word(h,reg(h,31)+0x10,8,reg(h,21));break;
        case 0x72294:{U a=reg(h,31);write_word(h,a,8,reg(h,8));write_word(h,a+8,8,reg(h,0));break;}
        case 0x72298:set(h,0,S(588b));break;
        case 0x722a0:pending(h,S(94a44),1);break;
        default:halt(h,4,h->pc,h->pc,0);
        }
        h->pc=next;
    }
}
static int merge_map(sptm_io_ranges_result *r,const sptm_entry_slot_cpu_map_result *child,U expected) {
    r->reads+=child->reads;r->writes+=child->writes;r->actions+=child->actions;
    r->stop=child->stop;r->missing=child->missing;r->width=child->width;r->status=child->status;
    if(!r->status&&r->stop!=expected){r->status=4;r->missing=r->stop;}
    return(int)r->status;
}
int vm_sptm_uat_owner_reference(const mapper_bus *bus,U base,
    const sptm_boot_allocate_state *input,sptm_io_ranges_result *result,sptm_boot_allocate_state *out) {
    if(!result||!out)return 4;
    memset(result,0,sizeof(*result));
    if(input)*out=*input;else memset(out,0,sizeof(*out));
    if(!input||!bus){result->status=4;result->stop=result->missing=base+UINT64_C(0x8e4c0);return 4;}
    sptm_boot_allocate_state state;
    sptm_entry_slot_cpu_map_result owner;
    vm_sptm_io_owner_reference(bus,base,base+UINT64_C(0x8e4c0),out,base+UINT64_C(0x8d674),&owner,&state);
    *out=state;if(merge_map(result,&owner,base+UINT64_C(0x8d674)))return(int)result->status;
    U saved_known=out->known_mask;
    vm_sptm_io_owner_reference(bus,base,base+UINT64_C(0x8d674),out,base+UINT64_C(0x87334),&owner,&state);
    *out=state;if(merge_map(result,&owner,base+UINT64_C(0x87334)))return(int)result->status;
    sptm_boot_allocate_result allocation;
    vm_sptm_cpu_page_allocate(bus,base,out,&allocation,&state);
    *out=state;result->reads+=allocation.reads;result->writes+=allocation.writes;result->actions+=allocation.actions;
    result->pending=allocation.pending;result->value=allocation.value;result->stop=allocation.stop;
    result->missing=allocation.missing;result->width=allocation.width;result->status=allocation.status;
    if(result->status)return(int)result->status;
    if(!allocation.returned||result->stop!=base+UINT64_C(0x8d6cc)){
        result->status=4;result->missing=result->stop;return 4;}
    vm_sptm_io_owner_pages_return_reference(bus,base,out,base+UINT64_C(0x8e54c),saved_known,&owner,&state);
    *out=state;if(merge_map(result,&owner,base+UINT64_C(0x8e54c)))return(int)result->status;
    vm_sptm_io_owner_publish_reference(bus,base,base+UINT64_C(0x8e54c),out,base+UINT64_C(0x8e56c),&owner,&state);
    *out=state;if(merge_map(result,&owner,base+UINT64_C(0x8e56c)))return(int)result->status;
    result->value=out->x[0];return 0;
}
int vm_sptm_uat_initialize_reference(const mapper_bus *bus,U base,
    const sptm_boot_allocate_state *input,sptm_io_ranges_result *result,sptm_boot_allocate_state *out) {
    if(!result||!out)return 4;
    memset(result,0,sizeof(*result));
    if(input)*out=*input;else memset(out,0,sizeof(*out));
    if(!input||!bus){result->status=4;result->stop=result->missing=base+UINT64_C(0x8e56c);return 4;}
    Context context={.bus=bus,.base=base,.pc=base+UINT64_C(0x8e56c),.s=out,.r=result};
    execute(&context);return(int)result->status;
}
int vm_sptm_uat_initialize_with_services_reference(const mapper_bus *bus,U base,
    const sptm_boot_allocate_state *input,sptm_uat_service_fn mapping,
    sptm_uat_service_fn physical_record_va,sptm_io_ranges_result *result,sptm_boot_allocate_state *out) {
    if(!result||!out)return 4;
    memset(result,0,sizeof(*result));
    if(input)*out=*input;else memset(out,0,sizeof(*out));
    if(!input||!bus){result->status=4;result->stop=result->missing=base+UINT64_C(0x8e56c);return 4;}
    Context context={.bus=bus,.base=base,.pc=base+UINT64_C(0x8e56c),.s=out,.r=result,
        .mapping=mapping,.physical_record_va=physical_record_va};
    execute(&context);return(int)result->status;
}
