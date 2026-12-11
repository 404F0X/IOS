#include "mmu_runtime_mailbox_controller.h"
/* One translation unit shares the existing real heap, base mapper and IRQ
 * algorithms. Link mapper.c, not irq_controller.c/irq_registration.c again. */
#include "mmu_runtime_irq_registration.c"

typedef struct {
    IRQController *c;mailbox_controller_result *out;
    mailbox_invoke_fn invoke;void *opaque;U stop_before;
} Mailbox;
static U mb_read(Mailbox*m,U pc,U address,unsigned width)
{return irq_read(m->c,pc,address,width);}
static void mb_write(Mailbox*m,U pc,U address,U value,unsigned width)
{irq_write(m->c,pc,address,value,width);}
static void mb_cut(Mailbox*m,U pc)
{if(m->stop_before==pc)irq_halt(m->c,5,pc,0,0);}
static U mb_call(Mailbox*m,U pc,U target,U a,U b,U d,U e,U mask,U ret)
{
    mailbox_controller_result*o=m->out;
    mailbox_call call={pc,target,{a,b,d,e},mask,ret};o->pending=call;o->invokes++;
    if(target==0x97784||target==0x976b8){
        int status=target==0x97784?
            runtime_irq_registration(m->c->bus,call.arguments,m->c->daif,ret,&o->irq):
            runtime_irq_enable(m->c->bus,call.arguments,m->c->daif,ret,&o->irq);
        m->c->daif=o->irq.daif;o->irq_calls++;o->irq_allocations+=o->irq.services.allocation_count;
        if(status||!o->irq.returned)irq_halt(m->c,status?status:4,o->irq.stop,o->irq.missing,o->irq.width);
        return o->irq.value;
    }
    mailbox_callee_result result={0};
    if(!m->invoke||!m->invoke(m->opaque,&call,&result)||!result.returned)
        irq_halt(m->c,result.status?result.status:4,result.stop?result.stop:target,result.missing,result.width);
    return result.value;
}
static U mb_virtual(Mailbox*m,U pc,U receiver,U slot,U irq,U arg2,U arg3,U mask,U ret)
{
    U table=mb_read(m,pc,receiver,8),target=mb_read(m,pc,table+slot,8);
    return mb_call(m,pc,target,receiver,irq,arg2,arg3,mask,ret);
}
static void mb_apply(Mailbox*m,U object)
{
    U mask=mb_read(m,0xa56d8,object+0xc4,4),base=mb_read(m,0xa56dc,object+8,8);
    U offset=mb_read(m,0xa56e0,object+0xa8,4);mb_write(m,0xa56e4,base+offset,mask,4);
}
static U mb_shutdown(Mailbox*m,U object,uint32_t discard)
{
    if(!(mb_read(m,0x9848c,object+0x18,1)&1))return 0x80000008;
    if(!mb_read(m,0x98494,object+0x8c,1))mb_apply(m,object);
    U irq_object=mb_read(m,0x984a8,object+0x20,8),key=mb_read(m,0x984ac,object+0x2c,4);
    mb_virtual(m,0x984b4,irq_object,0x28,key,0,0,7,0x984b8);
    irq_object=mb_read(m,0x984b8,object+0x20,8);key=mb_read(m,0x984bc,object+0x2c,4);
    mb_virtual(m,0x984cc,irq_object,0x38,key,0,0,15,0x984d0);
    irq_object=mb_read(m,0x98500,object+0x20,8);
    U mode=mb_read(m,0x98504,object+0x94,1);
    key=mb_read(m,0x9851c,object+(mode?0x30:0x3c),4);
    mb_virtual(m,0x9852c,irq_object,0x28,key,0,0,7,0x984d8);
    if(discard){(void)mb_read(m,0x984e4,object+0xa0,8);mb_write(m,0x984e8,object+0xa0,0,8);}
    return 0;
}
static U mb_base(Mailbox*m,U object)
{m->out->mapper_calls++;return irq_base(m->c,object);}
static uint32_t mb_shift(uint32_t value,unsigned shift)
{return value<<(shift&31);}
static U mb_initialize(Mailbox*m,U object,U entry)
{
    U mode,index,physical,controller,key;
    if(entry==0x981c8)goto register_more38;
    if(entry==0x981f8)goto register_more3c;
    if(entry!=0x98280){
        mode=mb_read(m,0x98130,object+0x94,1);
        if(mode){if(mb_read(m,0x9813c,object+0x18,1)&1)goto register_irqs;}
        else{
            if(!mb_read(m,0x98148,object+0x28,1))return 0x80000001;
            if(!(mb_read(m,0x98150,object+0x18,1)&1)){
                if(mb_read(m,0x9824c,object+0x8c,1)){
                    uint32_t offset=(uint32_t)mb_read(m,0x98254,object+0x90,4);
                    U base=mb_read(m,0x98258,object+8,8);offset=(offset<<14)+0xc000;
                    mb_write(m,0x98268,object+8,base+offset,8);
                }
            }else goto register_irqs;
        }
        mb_write(m,0x98274,object+0x10,0x4000,8);
        U status=mb_base(m,object);if(status)return status;mb_cut(m,0x98280);
    }
    mode=mb_read(m,0x98280,object+0x94,1);
layout:
    if(mode){
        index=mb_read(m,0x98288,object+0x90,4);
        U inbox=mb_read(m,0x9828c,object+0x28,1);physical=mb_read(m,0x98290,object+0x8c,1);
        mb_write(m,0x98298,object+0xa8,0x100,4);
        uint32_t offset=((uint32_t)index<<3)+(inbox?0x110:0x114);
        U literal=mb_read(m,physical?(inbox?0x982b0:0x982f8):(inbox?0x98324:0x983d8),inbox?0xb4138:0xb4140,8);
        mb_write(m,physical?0x9830c:0xa5544,object+0xac,(physical?0x104:0x108)|((U)offset<<32),8);
        uint32_t delta=(uint32_t)index<<6;
        U pair=(uint32_t)((uint32_t)literal+delta)|((U)(uint32_t)((literal>>32)+delta)<<32);
        if(physical){
            mb_write(m,0x98314,object+0xbc,0,8);
            mb_write(m,0x98318,object+0xb4,pair,8);index=0;
        }else{
            mb_write(m,inbox?0x9833c:0x983e8,object+0xb4,pair,8);
            unsigned shift=(uint32_t)index<<1;
            uint32_t lo=mb_shift(1,shift+(inbox?0:8)),hi=mb_shift(1,shift+(inbox?4:12));
            mb_write(m,inbox?0x98340:0x983f8,object+0xbc,lo|((U)hi<<32),8);index=lo|hi;
        }
    }else{
        if(!mb_read(m,0x982b8,object+0x3c,4)){
            U status=mb_base(m,object+0x40);if(status)return status;
            mode=mb_read(m,0x98358,object+0x94,1);if(mode)goto layout;
        }
        physical=mb_read(m,0x982c0,object+0x8c,1);
        if(physical){
            U low=mb_read(m,0x982cc,0xb4190,8),high=mb_read(m,0x982cc,0xb4198,8),tail=mb_read(m,0x982d4,0xb4148,8);
            mb_write(m,0x982dc,object+0xa8,low,8);mb_write(m,0x982dc,object+0xb0,high,8);
            mb_write(m,0x982e0,object+0xb8,tail,8);mb_write(m,0x982e4,object+0xc0,0,4);index=0;
        }else{
            uint32_t channel=(uint32_t)mb_read(m,0x98364,object+0x90,4);
            U offsets=mb_read(m,0x9837c,channel<4?0xb4158:0xb4150,8);
            mb_write(m,0x983a4,object+0xa8,offsets,8);
            mb_write(m,0x983b0,object+0xb0,(channel<<2)+0x120,4);
            U pair=mb_read(m,0x9839c,0xb4160,8);uint32_t delta=channel<<5;
            pair=(uint32_t)((uint32_t)pair+delta)|((U)(uint32_t)((pair>>32)+delta)<<32);
            mb_write(m,0x983cc,object+0xb4,pair,8);
            uint32_t lo=mb_shift(1,((channel<<2)+0x10)&0x1c),hi=mb_shift(1,((channel<<2)+0x12)&0x1e);
            mb_write(m,0x983f8,object+0xbc,lo|((U)hi<<32),8);index=lo|hi;
        }
    }
    mb_write(m,0x98400,object+0xc4,index,4);mb_write(m,0x98404,object+0xa0,0,8);
    U extra=mb_read(m,0x98408,object+0x70,8);mb_write(m,0x9840c,object+0x95,0,1);
    mb_write(m,0x98418,object+0xc8,extra!=0,1);
    if(extra){
        mb_write(m,0x98428,object+0x78,0x4000,8);U status=mb_base(m,object+0x68);if(status)return status;
        U inbox=mb_read(m,0x98434,object+0x28,1),channel=mb_read(m,0x98438,object+0x90,4);
        physical=mb_read(m,0x9844c,object+0x8c,1);
        mb_write(m,0x98454,object+0xcc,(uint32_t)((inbox?0x110:0x114)+(channel<<3)),4);
        if(!physical)mb_call(m,0x98468,0xa3bcc,0x98530,object,0,0,3,0x9846c);
    }else mb_write(m,0x98470,object+0xcc,0,4);
    mb_write(m,0x98474,object+0xd0,0,8);mb_write(m,0x98478,object+0xd8,0,4);
register_irqs:;
    controller=mb_read(m,0x98158,object+0x20,8);
    if(!controller){controller=0xd9f70;mb_write(m,0x98168,object+0x20,controller,8);}
    if(!mb_read(m,0x9816c,object+0x8c,1))mb_apply(m,object);
    key=mb_read(m,0x98178,object+0x30,4);
    if(key)mb_virtual(m,0x98194,controller,0x38,key,0x985c4,object,15,0x98198);
    key=mb_read(m,0x98198,object+0x34,4);
    if(key){
        controller=mb_read(m,0x981a0,object+0x20,8);mb_virtual(m,0x981b4,controller,0x38,key,0x985f4,object,15,0x981b8);
        controller=mb_read(m,0x981b8,object+0x20,8);key=mb_read(m,0x981bc,object+0x34,4);
        mb_virtual(m,0x981c4,controller,0x28,key,1,0,7,0x981c8);
    }
register_more38:
    key=mb_read(m,0x981c8,object+0x38,4);
    if(key){
        controller=mb_read(m,0x981d0,object+0x20,8);mb_virtual(m,0x981e4,controller,0x38,key,0x98600,object,15,0x981e8);
        controller=mb_read(m,0x981e8,object+0x20,8);key=mb_read(m,0x981ec,object+0x38,4);
        mb_virtual(m,0x981f4,controller,0x28,key,1,0,7,0x981f8);
    }
register_more3c:
    key=mb_read(m,0x981f8,object+0x3c,4);
    if(key){
        controller=mb_read(m,0x98200,object+0x20,8);mb_virtual(m,0x98214,controller,0x38,key,0x9860c,object,15,0x98218);
        controller=mb_read(m,0x98218,object+0x20,8);key=mb_read(m,0x9821c,object+0x3c,4);
        mb_virtual(m,0x9822c,controller,0x48,key,0x200,0,7,0x98230);
    }
    mb_call(m,0x98234,0x9a97c,object+0xa0,0,0,0,1,0x98238);return 0;
}
int runtime_mailbox_controller(const mapper_bus*bus,const U registers[31],U entry,U ttbr,U daif,U stop_before,
    mailbox_invoke_fn invoke,void*opaque,mailbox_controller_result*out)
{
    memset(out,0,sizeof(*out));IRQController*c=irq_begin(bus,&out->services);if(!c){out->status=4;return 4;}
    c->ttbr=ttbr;c->daif=daif;Mailbox m={c,out,invoke,opaque,stop_before};
    IRQController*previous=irq_active;irq_active=c;
    if(!setjmp(c->escape)){
        U object=registers[0];
        if(entry==0x97b84){
            if((uint32_t)registers[1]!=1)irq_halt(c,4,entry,registers[1],0);
            /* Command1's branch is read from this image's actual jump table. */
            U branch=0x97bc4+4*mb_read(&m,0x97bb8,0xb41bb,1);
            if(branch!=0x97c04)irq_halt(c,4,0x97bc0,branch,0);
            mb_cut(&m,0x98124);
        }else if(entry==0x98480){out->value=mb_shutdown(&m,object,(uint32_t)registers[1]);goto returned;}
        else if(entry!=0x98124)irq_halt(c,4,entry,0,0);
        out->value=mb_initialize(&m,object,entry);
returned:out->returned=1;out->stop=registers[30];
    }
    if(c->out->status){out->status=c->out->status;out->stop=c->out->stop;out->missing=c->out->missing;out->width=c->out->width;}
    out->daif=c->daif;irq_active=previous;free(c);return out->status;
}
int runtime_mailbox_controller_resume97acc(const mapper_bus*bus,irq_enable_frame*frame,
    U ttbr,U daif,mailbox_invoke_fn invoke,void*opaque,mailbox_resume_result*out)
{
    memset(out,0,sizeof(*out));mailbox_controller_result*chain=&out->chain;
    if(!frame||frame->pc!=0x97acc||(frame->x[30]!=0x981c8&&frame->x[30]!=0x981f8)){
        chain->status=4;chain->stop=frame?frame->pc:0x97acc;return 4;
    }
    int status=runtime_irq_enable_resume97acc(bus,frame,&out->retained_enable);
    out->caller_frame=*frame;
    if(status){
        chain->status=status;chain->stop=out->retained_enable.stop;
        chain->missing=out->retained_enable.missing;chain->width=out->retained_enable.width;
        chain->daif=daif;return status;
    }
    IRQController*c=irq_begin(bus,&chain->services);if(!c){chain->status=4;return 4;}
    c->ttbr=ttbr;c->daif=daif;Mailbox m={c,chain,invoke,opaque,0};
    IRQController*previous=irq_active;irq_active=c;
    if(!setjmp(c->escape)){
        chain->value=mb_initialize(&m,frame->x[19],frame->pc);
        /* 98124's native callee-save frame remains on this same live stack. */
        chain->stop=irq_read(c,0x9823c,frame->sp+24,8);chain->returned=1;
    }
    if(c->out->status){chain->status=c->out->status;chain->stop=c->out->stop;
        chain->missing=c->out->missing;chain->width=c->out->width;}
    chain->daif=c->daif;irq_active=previous;free(c);return chain->status;
}
