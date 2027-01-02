#include "mmu_runtime_channel_handshake.h"
#include "mmu_runtime_gpio_io.h"
#include "mmu_runtime_memory.h"
#include <setjmp.h>
#include <stdlib.h>
#include <string.h>
typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;channel_handshake_result *out;
    service_table_invoke_fn invoke;void *opaque;jmp_buf escape;
} Handshake;
static void hs_stop(Handshake*s,unsigned status,U pc,U missing,U width)
{
    s->out->status=status;s->out->stop=pc;s->out->missing=missing;s->out->width=width;
    longjmp(s->escape,1);
}
static U hs_read(Handshake*s,U pc,U address,unsigned width)
{
    U value=0;
    if(!s->bus||!s->bus->read||!s->bus->read(s->bus->opaque,pc,address,width,&value))
        hs_stop(s,1,pc,address,width);
    s->out->reads++;return value;
}
static void hs_write(Handshake*s,U pc,U address,U value)
{
    if(!s->bus||!s->bus->write||!s->bus->write(s->bus->opaque,pc,address,8,value))
        hs_stop(s,2,pc,address,8);
    s->out->writes++;
}
static U hs_external(Handshake*s,U pc,U target,const U args[8],U mask,U ret)
{
    service_table_call call={.pc=pc,.target=target,.defined_argument_mask=mask,.return_pc=ret};
    memcpy(call.arguments,args,sizeof(call.arguments));s->out->pending=call;
    service_table_callee_result r={.status=4,.stop=target,.daif=s->out->daif};
    if(s->invoke)s->invoke(s->opaque,&call,&r);
    s->out->daif=r.daif;
    if(r.status||!r.returned)hs_stop(s,r.status?r.status:4,r.stop,r.missing,r.width);
    memset(&s->out->pending,0,sizeof(s->out->pending));return r.value;
}
static U hs_gpio(Handshake*s,U object_pc,U vptr_pc,U slot_pc,U call_pc,
    unsigned setter,U index,U value)
{
    U object=hs_read(s,object_pc,0x5085d0,8),vptr=hs_read(s,vptr_pc,object,8);
    U target=hs_read(s,slot_pc,vptr+(setter?0x30:0x28),8);s->out->gpio_object=object;
    if(target!=(setter?0x8938:0x88d8)){
        U args[8]={object,index,value};return hs_external(s,call_pc,target,args,setter?7:3,call_pc+4);
    }
    gpio_io_result r;
    (void)runtime_gpio_io_reference(s->bus,target,object,index,value,call_pc+4,&r);
    s->out->reads+=r.reads;s->out->writes+=r.writes;s->out->value=r.value;
    if(r.status||!r.returned)hs_stop(s,r.status?r.status:4,r.stop,r.missing,r.width);
    s->out->gpio_calls++;return r.value;
}
int runtime_channel_handshake_reference(const mapper_bus*bus,const U registers[31],
    U sp,U daif,unsigned profile,service_table_invoke_fn invoke,void*opaque,
    channel_handshake_result*out)
{
    (void)sp;
    if(!out)return 4;
    memset(out,0,sizeof(*out));out->daif=daif;
    Handshake*s=calloc(1,sizeof(*s));if(!s){out->status=4;out->stop=0x7d5c;return 4;}
    s->bus=bus;s->out=out;s->invoke=invoke;s->opaque=opaque;
    if(!setjmp(s->escape)){
        if(!registers||profile!=1)hs_stop(s,4,0x7d5c,profile,0);
        U config=registers[19];out->config=config;
        if(!((uint32_t)registers[21]&1)){
            U args[8]={0};args[0]=hs_read(s,0x7d80,registers[23],8);
            args[1]=hs_read(s,0x7d88,0xd9cd8,8);args[2]=hs_read(s,0x7d8c,0xd9ce0,8);
            args[3]=2;args[4]=0xb474b;args[5]=0xe3;args[6]=1;
            if(hs_external(s,0x7d90,0x2c1d4,args,0x7f,0x7d94))hs_stop(s,4,0x7dc0,0x291a4,0);
        }
        if(hs_read(s,0x7dcc,config+0x1b8,1))hs_stop(s,4,0x7dd4,0x7dd4,0);
        U argument2=hs_read(s,0x807c,config+0x160,8);
        (void)hs_read(s,0x8088,config+0x1a8,8);
        /* Caller809C stores its oldW22 before80B8/80C0 replaceW22. */
        out->handshake_flags=(uint8_t)registers[22];
        /* Actual3C03C callback publication, preserving the STP beat order. */
        hs_write(s,0x3c044,0x50be48,0x7b24);hs_write(s,0x3c044,0x50be50,0x7b28);
        hs_write(s,0x3c048,0x50be78,0x5940);hs_write(s,0x3c048,0x50be80,0x4b81b0);
        hs_write(s,0x3c04c,0x50be58,0);hs_write(s,0x3c04c,0x50be60,0x61d0);
        hs_write(s,0x3c050,0x50be68,0x6234);hs_write(s,0x3c050,0x50be70,0x58dc);
        /* 568C MOV/MOVK and its private STR output, not a bootargs descriptor. */
        out->boot_stub=0x440|(UINT64_C(1)<<16);out->boot_stub_length=8;
        hs_gpio(s,0x73a8,0x73ac,0x73b0,0x73b4,1,0,out->boot_stub_length);
        hs_gpio(s,0x73b8,0x73c4,0x73c8,0x73cc,1,1,out->boot_stub);
        hs_gpio(s,0x73d0,0x73dc,0x73e0,0x73e4,1,2,0x100);
        hs_gpio(s,0x73e8,0x73f4,0x73f8,0x73fc,1,3,argument2);
        hs_gpio(s,0x7400,0x740c,0x7410,0x7414,1,4,out->handshake_flags);
        hs_gpio(s,0x7418,0x7428,0x742c,0x7430,1,5,0x100090);
        hs_gpio(s,0x7434,0x7444,0x7448,0x744c,1,7,0x08042006);
        /* A poll consumes only supplied Device reads; no synthetic success. */
        while(hs_gpio(s,0x7450,0x7458,0x745c,0x7460,0,7,0)!=UINT64_C(0xf7fbdff9)){}
        hs_stop(s,4,0x7478,0x7478,0);
    }
    free(s);return(int)out->status;
}

/* Post-ready consumer; separate ABI and result preserve the saved prefix. */
typedef struct {Handshake h;channel_host_result*out;U gpio_slot,mapper_slot;} HostHandshake;
static U hh_gpio(HostHandshake*s,U object_pc,U vptr_pc,U slot_pc,U call_pc,
    unsigned setter,U index,U value)
{
    Handshake*h=&s->h;U object=hs_read(h,object_pc,s->gpio_slot,8);
    U vptr=hs_read(h,vptr_pc,object,8),target=hs_read(h,slot_pc,vptr+(setter?0x30:0x28),8);
    h->out->gpio_object=object;U answer;
    if(target!=(setter?0x8938:0x88d8)){
        U args[8]={object,index,value};answer=hs_external(h,call_pc,target,args,setter?7:3,call_pc+4);
    }else{
        gpio_io_result r;
        (void)runtime_gpio_io_reference(h->bus,target,object,index,value,call_pc+4,&r);
        h->out->reads+=r.reads;h->out->writes+=r.writes;
        if(r.status||!r.returned)hs_stop(h,r.status?r.status:4,r.stop,r.missing,r.width);
        answer=r.value;
    }
    h->out->gpio_calls++;h->out->value=answer;return answer;
}
static void hh_write(HostHandshake*s,U pc,U address,unsigned width,U value)
{
    if(width<8)value&=(UINT64_C(1)<<(width*8))-1;
    if(!s->h.bus||!s->h.bus->write||!s->h.bus->write(s->h.bus->opaque,pc,address,width,value))
        hs_stop(&s->h,2,pc,address,width);
    s->h.out->writes++;
}
static void hh_boundary(HostHandshake*s,U pc,U target,const U args[8],U mask,U ret)
{
    service_table_call call={.pc=pc,.target=target,.defined_argument_mask=mask,.return_pc=ret};
    memcpy(call.arguments,args,sizeof(call.arguments));s->h.out->pending=call;
    hs_stop(&s->h,4,target,target,0);
}
static void hh_assert(HostHandshake*s,U pc,U line,U text)
{
    s->out->diagnostic_string=text;s->out->diagnostic_line=line;
    U args[8]={0xba03f,0xb4581,line,0xba016};
    hh_boundary(s,pc,0x291a4,args,15,pc+4);
}
static U hh_cached_map(HostHandshake*s,U object,U pa,U length,U mode,U file,U line)
{
    Handshake*h=&s->h;s->out->mapping_calls++;
    if(!pa||!length)return 0;
    U start=hs_read(h,0x3b764,object+0x60,8);
    if(start-1<pa){
        U span=hs_read(h,0x3b788,object+0x68,8);
        if(start+span>pa){U delta=hs_read(h,0x3b798,object+0x70,8);return pa-delta;}
    }
    U args[8]={object,pa,length,mode,file,line};
    hh_boundary(s,0x3b7a8,0x2bf7c,args,1,0x3b7ac);return 0;
}
static U hh_cached_unmap(HostHandshake*s,U object,U va,U length,U mode,U file,U line)
{
    Handshake*h=&s->h;s->out->unmapping_calls++;
    if(!va||!length)return UINT32_C(0x80000001);
    U start=hs_read(h,0x3b890,object+0x60,8);
    if(start){
        U delta=hs_read(h,0x3b8a8,object+0x70,8),pa=delta+va;
        if(pa>=start){U span=hs_read(h,0x3b8b8,object+0x68,8);if(pa<start+span)return 0;}
    }
    U args[8]={object,va,length,mode,file,line};
    /* The non-cached branches choose an assertion or95974 before page unmap. */
    if(va<UINT64_C(0x100000001)){
        U a[8]={0xbbadc,0xbba93,0x94,0xbbae2};hh_boundary(s,0x3b9c0,0x290f0,a,15,0x3b9c4);
    }
    U plain=va&~UINT64_C(0x8000000000);
    if(!plain){U a[8]={0xba03f,0xbba93,0x1e,0xba016};hh_boundary(s,0x3ba24,0x291a4,a,15,0x3ba28);}
    args[0]=plain;args[1]=length;hh_boundary(s,0x3b8e4,0x95974,args,3,0x3b8e8);return 0;
}
static U hh_map_virtual(HostHandshake*s,U object_pc,U vptr_pc,U method_pc,U call_pc,
    unsigned unmap,U address,U length,U mode,U file,U line)
{
    Handshake*h=&s->h;U object=hs_read(h,object_pc,s->mapper_slot,8),vptr=hs_read(h,vptr_pc,object,8);
    U target=hs_read(h,method_pc,vptr+(unmap?0x30:0x28),8);
    if(target==(unmap?0x3b860:0x3b73c))return unmap?
        hh_cached_unmap(s,object,address,length,mode,file,line):
        hh_cached_map(s,object,address,length,mode,file,line);
    U args[8]={object,address,length,mode,file,line};
    return hs_external(h,call_pc,target,args,0x3f,call_pc+4);
}
static void hh_copy_words(HostHandshake*s,U header,U dest,U count)
{
    Handshake*h=&s->h;U cursor=0,remainder;
    if(count>=8&&dest-header-0x6c>=0x20){
        U n=count&~UINT64_C(7);cursor=n;
        for(U offset=0;offset<n;offset+=8){
            U q[4];for(unsigned j=0;j<4;j++)q[j]=hs_read(h,0x7808,header+0x6c+4*offset+8*j,8);
            for(unsigned j=0;j<4;j++)hh_write(s,0x7810,dest+4*offset+8*j,8,q[j]);
        }
        if(cursor==count)return;
    }
    U remaining_minus_one=count-1-cursor;remainder=count&3;
    if(remainder){
        U src=header+0x6c+cursor*4,dst=dest+cursor*4;
        hh_write(s,0x77b4,dst,4,hs_read(h,0x77b0,src,4));
        if(remainder>=2)hh_write(s,0x77e4,dst+4,4,hs_read(h,0x77e0,src+4,4));
        if(remainder==3)hh_write(s,0x7834,dst+8,4,hs_read(h,0x782c,src+8,4));
        cursor|=remainder;
    }
    if(remaining_minus_one<3)return;
    while(cursor<count){
        U src=header+0x6c+cursor*4,dst=dest+cursor*4;
        for(unsigned j=0;j<4;j++)hh_write(s,0x785c+j*8,dst+j*4,4,hs_read(h,0x7858+j*8,src+j*4,4));
        cursor+=4;
    }
}
static int hh_run(const mapper_bus*bus,U entry,const U registers[31],U sp,
    U daif,unsigned profile,service_table_invoke_fn invoke,void*opaque,
    channel_host_tail_fn tail,void*tail_opaque,channel_host_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));out->entry=entry;out->base.daif=daif;
    HostHandshake*s=calloc(1,sizeof(*s));if(!s){out->base.status=4;out->base.stop=entry;return 4;}
    s->h=(Handshake){.bus=bus,.out=&out->base,.invoke=invoke,.opaque=opaque};s->out=out;
    if(!setjmp(s->h.escape)){
        Handshake*h=&s->h;
        if(!registers||profile!=1||(entry!=0x7478&&entry!=0x7508))hs_stop(h,4,entry,entry,0);
        U fp=registers[29],header=registers[0],stub=registers[27],extra_limit=registers[22];
        U heapout=registers[24],lengthout=registers[23],extraout=registers[25],extra_lengthout=registers[26];
        U countout=registers[21];s->gpio_slot=registers[20];s->mapper_slot=0x508718;
        out->base.boot_stub=stub;
        if(entry==0x7478){
            U high=hh_gpio(s,0x7478,0x7480,0x7484,0x7488,0,1,0);
            U object=hs_read(h,0x748c,s->gpio_slot,8),vptr=hs_read(h,0x74a0,object,8);
            U target=hs_read(h,0x74a8,vptr+0x28,8),low;
            if(target==0x88d8){
                gpio_io_result r;(void)runtime_gpio_io_reference(bus,target,object,0,0,0x74b0,&r);
                out->base.reads+=r.reads;out->base.writes+=r.writes;
                if(r.status||!r.returned)hs_stop(h,r.status?r.status:4,r.stop,r.missing,r.width);
                low=r.value;out->base.gpio_calls++;
            }else{U a[8]={object,0};low=hs_external(h,0x74ac,target,a,3,0x74b0);}
            out->physical_header=(high==stub?0:high<<32)|low;
            hh_gpio(s,0x74b0,0x74bc,0x74c0,0x74d0,1,6,1);
            header=hh_map_virtual(s,0x74f4,0x74f8,0x74fc,0x7500,0,out->physical_header,0x70,2,0xb45e6,0x8e);
            if(!header)hh_assert(s,0x766c,0x8f,0xb4601);
        }
        out->header=header;
        U heap=hs_read(h,0x7508,header+0x10,8),length=hs_read(h,0x7508,header+0x18,8);
        U aux_count=hs_read(h,0x7510,fp+0x18,8),aux_other=hs_read(h,0x7510,fp+0x20,8);
        U optional_heap=hs_read(h,0x7518,header+0x58,8);
        hh_write(s,0x7520,heapout,8,heap);hh_write(s,0x7524,lengthout,8,length);
        U extra=hs_read(h,0x7528,header+0x20,8),extra_length=hs_read(h,0x7528,header+0x28,8);
        U optional_length=hs_read(h,0x7530,header+0x60,8);
        hh_write(s,0x7534,extraout,8,extra);
        U optional_zero=hs_read(h,0x7538,header+0x38,8),count=hs_read(h,0x7540,header+0x30,4);
        U shared=hs_read(h,0x7544,header,8),ipc=hs_read(h,0x7544,header+8,8);out->ipc_descriptor=ipc;
        U optional_zero_length=hs_read(h,0x754c,header+0x40,8);
        /*7550's GPIO receiver load precedes the following output stores. */
        U gpio=hs_read(h,0x7550,s->gpio_slot,8);
        hh_write(s,0x7554,extra_lengthout,8,extra_length);hh_write(s,0x7558,countout,4,count);
        U aux_value=hs_read(h,0x755c,header+0x48,8),map_length=hs_read(h,0x755c,header+0x50,8);
        U gpio_vptr=hs_read(h,0x7560,gpio,8);
        hh_write(s,0x7564,aux_count,4,optional_zero_length);hh_write(s,0x7568,aux_other,4,aux_value);
        U gpio_method=hs_read(h,0x7570,gpio_vptr+0x30,8),copy_limit=hs_read(h,0x757c,header+0x68,4);
        out->map_length=map_length>stub?map_length:stub; /*7574 CSEL HI selects max. */
        if(gpio_method==0x8938){
            gpio_io_result r;(void)runtime_gpio_io_reference(bus,gpio_method,gpio,6,2,0x7588,&r);
            out->base.reads+=r.reads;out->base.writes+=r.writes;
            if(r.status||!r.returned)hs_stop(h,r.status?r.status:4,r.stop,r.missing,r.width);
            out->base.gpio_calls++;
        }else{U a[8]={gpio,6,2};(void)hs_external(h,0x7584,gpio_method,a,7,0x7588);}
        if(!ipc)hh_assert(s,0x76a0,0xa4,0xb4618);
        if(!hs_read(h,0x758c,heapout,8))hh_assert(s,0x76d4,0xa5,0xb4629);
        if(!hs_read(h,0x7594,lengthout,8))hh_assert(s,0x7708,0xa6,0xb4637);
        if(hs_read(h,0x759c,extra_lengthout,8)<extra_limit)hh_assert(s,0x75d0,0xa7,0xb4645);
        /*7714 receiver load precedes7720 incoming stack arguments. */
        gpio=hs_read(h,0x7714,s->gpio_slot,8);
        U dest=hs_read(h,0x7720,fp+0x28,8),capacity=hs_read(h,0x7720,fp+0x30,8);
        gpio_vptr=hs_read(h,0x7724,gpio,8);gpio_method=hs_read(h,0x7728,gpio_vptr+0x30,8);
        if(gpio_method==0x8938){
            gpio_io_result r;(void)runtime_gpio_io_reference(bus,gpio_method,gpio,6,3,0x7730,&r);
            out->base.reads+=r.reads;out->base.writes+=r.writes;
            if(r.status||!r.returned)hs_stop(h,r.status?r.status:4,r.stop,r.missing,r.width);
            out->base.gpio_calls++;
        }else{U a[8]={gpio,6,3};(void)hs_external(h,0x772c,gpio_method,a,7,0x7730);}
        hh_write(s,0x94b0,0x50ae38,8,shared);
        if(!hs_read(h,0x7738,extra_lengthout,8))hh_write(s,0x7740,extraout,8,0);
        hh_gpio(s,0x7744,0x7750,0x7754,0x7758,1,6,4);
        out->copy_destination=dest;
        if(dest){
            U n=hs_read(h,0x7760,capacity,8);if(n>copy_limit)n=copy_limit;
            hh_write(s,0x7770,capacity,8,n);out->copy_count=n;
            if(n)hh_copy_words(s,header,dest,n);
        }else hh_write(s,0x77c8,capacity,8,0);
        hh_gpio(s,0x7884,0x7890,0x7894,0x7898,1,6,5);
        U unmap=hh_map_virtual(s,0x789c,0x78b8,0x78bc,0x78c0,1,header,0x70,2,0xb45e6,0xc1);
        if((uint32_t)unmap)hh_assert(s,0x78f0,0xc2,0xb466d);
        hh_gpio(s,0x78fc,0x7908,0x790c,0x7910,1,6,6);
        if(optional_zero){
            U object=hs_read(h,0x791c,s->mapper_slot,8),output=hs_read(h,0x7934,fp+0x10,8);
            U vptr=hs_read(h,0x7938,object,8);
            U bytes=hs_read(h,0x793c,aux_count,4),target=hs_read(h,0x7940,vptr+0x28,8);
            U mapped;
            if(target==0x3b73c)mapped=hh_cached_map(s,object,optional_zero,bytes,0,0xb45e6,0xc7);
            else{U a[8]={object,optional_zero,bytes,0,0xb45e6,0xc7};mapped=hs_external(h,0x7944,target,a,0x3f,0x7948);}
            hh_write(s,0x7948,output,8,mapped);
            if(!mapped)hh_assert(s,0x7a7c,0xc8,0xb4676);
            bytes=hs_read(h,0x7950,aux_count,4);
            runtime_memory_result cleared;
            (void)runtime_memory_fill(bus,mapped,0,bytes,0x795c,&cleared);
            out->base.reads+=cleared.reads;out->base.writes+=cleared.writes;out->base.actions+=cleared.actions;
            if(cleared.status||!cleared.returned)
                hs_stop(h,cleared.status?cleared.status:4,cleared.stop,cleared.missing,cleared.width);
        }
        if(optional_heap){
            U object=hs_read(h,0x7964,s->mapper_slot,8);
            /*2C868 refuses an already configured cached range before mapping. */
            if(hs_read(h,0x2c87c,object+0x60,8)){
                U a[8]={0xba03f,0xb9ffc,0x18c,0xba016};hh_boundary(s,0x2c8ac,0x291a4,a,15,0x2c8b0);
            }
            if(!optional_length)hh_assert(s,0x7ae4,0xd1,0xb468e);
            U vptr=hs_read(h,0x2c8c0,object,8),target=hs_read(h,0x2c8dc,vptr+0x28,8);
            U a[8]={object,optional_heap,optional_length,2,0xba18d,0x191};
            U mapped=target==0x3b73c?hh_cached_map(s,object,optional_heap,optional_length,2,0xba18d,0x191):
                hs_external(h,0x2c8e4,target,a,0x3f,0x2c8e8);
            hh_write(s,0x2c8ec,object+0x60,8,optional_heap);hh_write(s,0x2c8ec,object+0x68,8,optional_length);
            hh_write(s,0x2c8f0,object+0x70,8,optional_heap-mapped);
            if(!mapped)hh_assert(s,0x7ae4,0xd1,0xb468e);
        }
        U object=hs_read(h,0x7974,s->mapper_slot,8);
        if(!ipc||!out->map_length)hh_assert(s,0x7ab0,0xd5,0xb46a1);
        if(tail){
            channel_host_tail_call c={object,ipc,out->map_length,s->gpio_slot,sp,out->base.daif};
            channel_host_tail_result r={.status=4,.stop=0x2c920,.missing=0x2c920,.daif=out->base.daif};
            (void)tail(tail_opaque,&c,&r);
            out->base.pending=r.pending;out->base.daif=r.daif;
            out->base.reads+=r.reads;out->base.writes+=r.writes;out->base.actions+=r.actions;
            out->base.value=r.value;out->base.returned=r.returned&&!r.status;
            hs_stop(h,r.status?r.status:(r.returned?0:4),r.stop,r.missing,r.width);
        }
        U mutex=hs_read(h,0x2c948,object+0x48,8);
        if(!mutex){
            U pool=hs_read(h,0x2c960,0x508758,8),a[8]={pool};
            hh_boundary(s,0x2c964,0x34a70,a,1,0x2c968);
        }
        U a[8]={mutex};hh_boundary(s,0x2c978,0x9baa8,a,1,0x2c97c);
        (void)sp;
    }
    free(s);return(int)out->base.status;
}

int runtime_channel_host_reference(const mapper_bus*bus,U entry,const U registers[31],U sp,
    U daif,unsigned profile,service_table_invoke_fn invoke,void*opaque,channel_host_result*out)
{return hh_run(bus,entry,registers,sp,daif,profile,invoke,opaque,NULL,NULL,out);}
int runtime_channel_host_with_tail_reference(const mapper_bus*bus,U entry,const U registers[31],U sp,
    U daif,unsigned profile,service_table_invoke_fn invoke,void*opaque,
    channel_host_tail_fn tail,void*tail_opaque,channel_host_result*out)
{return hh_run(bus,entry,registers,sp,daif,profile,invoke,opaque,tail,tail_opaque,out);}
