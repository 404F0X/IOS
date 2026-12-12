#include "mmu_runtime_channel_ipc.h"
#include "mmu_runtime_gpio_io.h"
#include <stdlib.h>
/* Reuse the actual mutex/current-query/IRQ/accounting algorithms, exposing
 * none of their old RAM or bank inputs. Keep the ordinary exports distinct. */
#define runtime_environment_hook_reference channel_ipc_environment_hook_internal
#define environment_hook_timer_internal channel_ipc_timer_internal
#define environment_hook_phase_internal channel_ipc_phase_internal
#define environment_hook_accounting_start_internal channel_ipc_accounting_start_internal
#define environment_hook_accounting_end_internal channel_ipc_accounting_end_internal
#include "mmu_runtime_environment_hooks.c"
#undef runtime_environment_hook_reference
#undef environment_hook_timer_internal
#undef environment_hook_phase_internal
#undef environment_hook_accounting_start_internal
#undef environment_hook_accounting_end_internal

typedef struct {
    EnvironmentHook h;environment_hook_result hook;channel_ipc_result*out;
    unsigned profile;service_table_invoke_fn invoke;void*opaque;
} IPC;
static void ip_stop(IPC*s,unsigned status,U pc,U missing,U width)
{eh_stop(&s->h,status,pc,missing,width);}
static U ip_read(IPC*s,U pc,U a,unsigned n){return eh_read(&s->h,pc,a,n);}
static void ip_write(IPC*s,U pc,U a,unsigned n,U v){eh_write(&s->h,pc,a,n,v);}
static U ip_call(IPC*s,U pc,U target,const U a[8],U mask,U ret)
{
    service_table_call c={.pc=pc,.target=target,.defined_argument_mask=mask,.return_pc=ret};
    memcpy(c.arguments,a,sizeof(c.arguments));s->out->pending=c;
    service_table_callee_result r={.stop=target,.missing=target,.daif=s->hook.daif,.status=4};
    if(s->invoke)s->invoke(s->opaque,&c,&r);
    s->hook.daif=r.daif;
    if(r.status||!r.returned)ip_stop(s,r.status?r.status:4,r.stop,r.missing,r.width);
    memset(&s->out->pending,0,sizeof(s->out->pending));return r.value;
}
static void ip_assert(IPC*s,U pc,U line,U text)
{
    (void)text;U a[8]={0xba03f,0xb9ffc,line,0xba016};
    (void)ip_call(s,pc,0x291a4,a,15,pc+4);ip_stop(s,4,pc+8,pc+8,0);
}
static U ip_pool(IPC*s,U pool)
{
    environment_pool_result r;U a[4]={pool};
    (void)runtime_environment_pool_reference(s->h.bus,0x34a70,a,0x2c968,s->hook.daif,
        s->profile,s->invoke,s->opaque,&r);
    s->out->reads+=r.reads;s->out->writes+=r.writes;s->out->actions+=r.actions;
    s->out->allocations+=r.allocations;s->hook.daif=r.daif;
    if(r.status||!r.returned){s->out->pending=r.pending;ip_stop(s,r.status?r.status:4,r.stop,r.missing,r.width);}
    s->out->resource=r.value;return r.value;
}
static U ip_address_space(IPC*s,U object,U address,U physical,U length)
{
    s->out->address_space=object;
    /* Original2F0B0 receives line1AE from2C9D0's private stack arguments. */
    U enabled=ip_read(s,0x2f0cc,object+0x5c,1);
    if(enabled){
        U a[8]={object,address,physical,length,2,UINT64_MAX,0,0xba18d};
        return ip_call(s,0x2f118,0x2e08c,a,255,0x2c9d8);
    }
    U capacity=ip_read(s,0x2f11c,object+0x10,8),index=ip_read(s,0x2f11c,object+0x18,8);
    U records=ip_read(s,0x2f124,object+8,8),row=records+index*0x58;s->out->record=row;
    ip_write(s,0x2f12c,row+0x40,8,0x1ae);ip_write(s,0x2f12c,row+0x48,8,UINT64_MAX);
    ip_write(s,0x2f134,row,4,0);ip_write(s,0x2f138,row+8,8,address);ip_write(s,0x2f138,row+0x10,8,physical);
    ip_write(s,0x2f13c,row+0x18,8,length);ip_write(s,0x2f140,row+0x51,1,0);ip_write(s,0x2f144,row+0x50,1,0);
    index++;ip_write(s,0x2f148,object+0x18,8,index);if(index>=capacity)ip_write(s,0x2f154,object+0x18,8,index-capacity);
    U total=ip_read(s,0x2f164,object+0x20,8),count=ip_read(s,0x2f170,object+0x28,8);
    ip_write(s,0x2f184,object+0x28,8,count+1);ip_write(s,0x2f18c,object+0x20,8,total+1);
    return 0; /* Original2F168 MOV W0,#0 in the actual deferred-log branch. */
}
static void ip_unlock(IPC*s,U mapper,U load_pc,U query_pc,U owner_pc,U count_pc,U atomic_pc,U drop_pc)
{
    U lock=ip_read(s,load_pc,mapper+0x48,8);
    if(!lock){U line=load_pc==0x2c9e0?0x21b:0x21b;ip_assert(s,load_pc==0x2c9e0?0x2cb14:0x2ccb4,line,0xba1da);}
    (void)query_pc;U current=eh_current_query(&s->h),owner=ip_read(s,0x9c338,lock,8)&~UINT64_C(3);
    (void)owner_pc;
    if(owner!=current)return;
    U count=ip_read(s,count_pc,lock+0x10,8);
    if(count){count=ip_read(s,atomic_pc,lock+0x10,8);ip_write(s,atomic_pc,lock+0x10,8,count-1);}
    else{(void)drop_pc;(void)eh_drop(&s->h,lock);}
}
static U ip_map(IPC*s,U entry,const U*r,U sp)
{
    U mapper,physical,length,lock;
    if(entry==0x34a70){
        mapper=r[20];physical=r[21];length=r[22];lock=ip_pool(s,r[0]);
        ip_write(s,0x2c96c,mapper+0x48,8,lock);
        if(!lock)ip_assert(s,0x2cb48,0x211,0xba1da);
    }else{
        mapper=r[0];physical=r[1];length=r[2];if(!physical||!length)return 0;
        lock=ip_read(s,0x2c948,mapper+0x48,8);
        if(!lock){lock=ip_pool(s,ip_read(s,0x2c960,0x508758,8));ip_write(s,0x2c96c,mapper+0x48,8,lock);
            if(!lock)ip_assert(s,0x2cb48,0x211,0xba1da);}
    }
    s->out->mapper=mapper;s->out->mutex=lock;
    U token=eh_take(&s->h,lock);
    if((uint32_t)token==0x20002){U old=ip_read(s,0x2c990,lock+0x10,8);ip_write(s,0x2c990,lock+0x10,8,old+1);}
    U space=ip_read(s,0x2c994,mapper+0x58,8);if(!space)ip_assert(s,0x2ca4c,0x1ed,0xba1a3);
    U vptr=ip_read(s,0x2c99c,space,8),method=ip_read(s,0x2c9b8,vptr+0x18,8),mapped=physical&UINT64_C(0xfffffffff);
    U status;
    if(method==0x2f0b0)status=ip_address_space(s,space,mapped,physical,length);
    else{U a[8]={space,0,mapped,physical,length,2,UINT64_MAX,0};status=ip_call(s,0x2c9d4,method,a,255,0x2c9d8);}
    if(!((uint32_t)status&UINT32_C(0xffffffcf))&&ip_read(s,0x2ca58,mapper+0x40,1)){
        U mask=ip_read(s,0x2ca68,0x508708,8),page=ip_read(s,0x2ca70,0x508700,8);
        U adjusted=(length+(mask&physical)+page-1)&(0-page),skip=(status&0x10)?page:0;
        adjusted-=skip;
        if(status&0x20){
            if(adjusted){U before=adjusted;adjusted-=page;if(before<page){
                ip_unlock(s,mapper,0x2caa4,0x2cab8,0x2cac0,0x2cad0,0x2cae0,0x2ccf8);return 0;}}
        }
        if(adjusted){
            U attributes=ip_read(s,0x2cb60,0xb0348,8);
            U va=((0-page)&physical)+skip; mapped=va&UINT64_C(0xfffffffff);
            U private_attributes=(entry==0x34a70?sp:sp-0x70)+0x20;
            ip_write(s,0x2cb78,private_attributes,8,attributes);
            U a[8]={mapped,va,adjusted,private_attributes};
            (void)ip_call(s,0x2cb80,0x3b2c4,a,15,0x2cb84);
            ip_stop(s,4,0x2cb84,0x2cb84,0);
        }
    }
    ip_unlock(s,mapper,0x2c9e0,0x2c9f4,0x2c9fc,0x2ca0c,0x2ca1c,0x2cc50);
    s->out->mapped_address=mapped;return mapped;
}
/* Actual5524 bounded string copy/padding schedule used by5700. */
static void ip_name(IPC*s,U dest,U source,U bound)
{
    if(!source)return;
    U used=0;
    while(used!=bound){U c=ip_read(s,0x5538,source+used,1);ip_write(s,0x553c,dest+used,1,c);used++;if(!c)break;}
    if(used==bound)return;
    U n=bound-used,cursor=0;
    if(n>=32){U blocks=n/32;
        /*5700 passes40 hex; no128-byte unroll can occur. */
        if(blocks>=4)ip_stop(s,4,0x55a0,n,0);
        for(U b=0;b<blocks;b++)for(unsigned j=0;j<4;j++)ip_write(s,0x55f8+b*0xc,dest+used+b*32+j*8,8,0);
        cursor=blocks*32;if(cursor==n)return;
    }
    if(n&0x18){U stop=n&~UINT64_C(7);
        while(cursor<stop){ip_write(s,0x5644,dest+used+cursor,8,0);cursor+=8;}
        if(cursor==n)return;
    }
    while(cursor<n){ip_write(s,0x5664,dest+used+cursor,1,0);cursor++;}
}
static U ip_descriptors(IPC*s,U physical,U virtual_address)
{
    U dest=(virtual_address+63)&~UINT64_C(63),base=(physical+63)&~UINT64_C(63);
    static const U names[8]={0xb47e8,0xb444d,0xb82ab,0xb4450,0xb4458,0xb47bb,0xb4460,0xb4467};
    static const U offsets[8]={0x800,0xc800,0xcc00,0xce00,0xde00,0xee00,0xf000,0x10000};
    static const U amounts[8]={0x300,0x10,8,0x40,0x40,8,0x40,0x10};
    ip_write(s,0x5730,dest+0x44,4,0);ip_name(s,dest,names[0],0x40);
    ip_write(s,0x5758,dest+0x48,8,amounts[0]);ip_write(s,0x5758,dest+0x50,8,base+offsets[0]);
    ip_write(s,0x5764,dest+0x40,4,2);ip_write(s,0x5770,dest+0x144,4,1);
    for(unsigned i=1;i<8;i++){
        ip_name(s,dest+i*0x100,names[i],0x40);
        if(i==1){ip_write(s,0x5784,dest+0x140,4,0);ip_write(s,0x5790,dest+0x148,8,amounts[i]);ip_write(s,0x5790,dest+0x150,8,base+offsets[i]);ip_write(s,0x579c,dest+0x244,4,2);}
        else if(i==2){ip_write(s,0x57b0,dest+0x240,4,0);ip_write(s,0x57bc,dest+0x248,8,amounts[i]);ip_write(s,0x57c8,dest+0x250,8,base+offsets[i]);ip_write(s,0x57d0,dest+0x344,4,3);}
        else if(i==3){ip_write(s,0x57e4,dest+0x340,4,0);ip_write(s,0x57f0,dest+0x348,8,amounts[i]);ip_write(s,0x57fc,dest+0x350,8,base+offsets[i]);ip_write(s,0x5800,dest+0x444,4,4);}
        else if(i==4){ip_write(s,0x5814,dest+0x440,4,1);ip_write(s,0x5820,dest+0x448,8,amounts[i]);ip_write(s,0x582c,dest+0x450,8,base+offsets[i]);ip_write(s,0x5830,dest+0x544,4,5);}
        else if(i==5){ip_write(s,0x5844,dest+0x540,4,1);ip_write(s,0x5850,dest+0x548,8,amounts[i]);ip_write(s,0x5858,dest+0x550,8,base+offsets[i]);ip_write(s,0x5860,dest+0x644,4,6);}
        else if(i==6){ip_write(s,0x5870,dest+0x640,4,1);ip_write(s,0x587c,dest+0x648,8,amounts[i]);ip_write(s,0x5884,dest+0x650,8,base+offsets[i]);ip_write(s,0x588c,dest+0x744,4,7);}
        else{ip_write(s,0x589c,dest+0x740,4,0);ip_write(s,0x58a0,dest+0x748,8,amounts[i]);ip_write(s,0x58a4,dest+0x750,8,base+offsets[i]);}
    }
    s->out->descriptors=dest;s->out->descriptor_count=8;return dest;
}
static U ip_allocate(IPC*s,U entry,U n,U ret)
{
    object_registry_result r;(void)runtime_object_registry_allocate(s->h.bus,entry,n,ret,s->hook.daif,s->profile,&r);
    s->out->reads+=r.reads;s->out->writes+=r.writes;s->out->actions+=r.actions;s->out->allocations+=r.allocations;
    s->hook.daif=r.daif;
    if(r.status||!r.returned){s->out->pending=r.pending;ip_stop(s,r.status?r.status:4,r.stop,r.missing,r.width);}
    return r.value;
}
static void ip_publish_row(IPC*s,U descriptor,U object,U index,U ordinal,
    const U read_pc[3],const U write_pc[3])
{
    for(unsigned j=0;j<3;j++){
        U table=ip_read(s,read_pc[j],0x4b81a0,8);
        ip_write(s,write_pc[j],table+index*24+j*8,8,j==0?descriptor:j==1?object:ordinal);
    }
}
static void ip_publish8(IPC*s,U descriptors,U object,U type)
{
    static const U read_pc[4][3]={{0x70c4,0x70dc,0x70e8},{0x7168,0x717c,0x7190},
        {0x7110,0x7128,0x7138},{0x71b8,0x71cc,0x71dc}};
    static const U write_pc[4][3]={{0x70d0,0x70e4,0x70f0},{0x7174,0x718c,0x7198},
        {0x711c,0x7134,0x7140},{0x71c0,0x71d8,0x71e0}};
    U ordinal=0;
    for(U q=0;q<8;q+=4){
        unsigned previous=0;
        for(unsigned j=0;j<4;j++){
            U pc=j==0?0x70b8:j==1?(previous?0x70f8:0x715c):
                j==2?(previous?0x719c:0x7104):(previous?0x7148:0x71ac);
            U descriptor=descriptors+(q+j)*0x100;
            previous=ip_read(s,pc,descriptor+0x44,4)==type;
            if(previous){
                ip_publish_row(s,descriptor,object,q+j,(U)(int64_t)(int32_t)ordinal,
                    read_pc[j],write_pc[j]);ordinal++;
            }
        }
    }
}
static U ip_channels(IPC*s,const U*a,U sp)
{
    U count=a[1],descriptors=a[2],guard=ip_read(s,0x6d1c,0xd9cb0,8);
    U table=ip_allocate(s,0x93ac8,count*24,0x6d28);s->out->channel_table=table;
    ip_write(s,0x6d30,0x4b81a0,8,table);ip_write(s,0x6d38,0x4b81a8,8,count);
    U scratch=ip_allocate(s,0x93ac8,count*32,0x6d40),flags=ip_allocate(s,0x93ac8,count,0x6d4c);
    s->out->scratch=scratch;s->out->visited=flags;
    /* Actual6D50 skips initialization and grouping for an empty table.
     * The nonempty scope binds the real eight-descriptor layout; other
     * vector/tail shapes retain their exact unsupported branch. */
    if(count&&count!=8)ip_stop(s,4,0x6d50,count,0);
    if(count)ip_write(s,0x6e10,flags,8,0);
    U remaining=count;
    while((int32_t)remaining>=1){
        U first=0;
        while(first<count&&ip_read(s,0x6e7c,flags+first,1))first++;
        if(first==count)ip_stop(s,4,0x6f30,0x6f30,0);
        U type=ip_read(s,0x6ea4,descriptors+first*0x100+0x44,4),n=0;
        for(U j=first;j<count;j++){
            if(ip_read(s,0x6ec8,flags+j,1))continue;
            U d=descriptors+j*0x100;if(ip_read(s,0x6ed0,d+0x44,4)!=type)continue;
            U row=scratch+n*32;ip_write(s,0x6ef4,row,8,d);
            U mode=ip_read(s,0x6ef8,d+0x40,4);
            if((uint32_t)a[3]&&mode<=2)mode=ip_read(s,0x58d0,0xb0140+mode*4,4);
            ip_write(s,0x6f00,row+8,4,mode);
            U address=ip_read(s,0x6f08,d+0x50,4);ip_write(s,0x6f0c,row+0x10,8,address);
            U amount=ip_read(s,0x6f10,d+0x48,8);ip_write(s,0x6f14,row+0x18,4,amount);
            remaining=(uint32_t)(remaining-1);ip_write(s,0x6f28,flags+j,1,1);n++;
        }
        U object=ip_allocate(s,0x940b4,0xa8,0x6f3c);
        U args[8]={a[0],sp-0xd0+0x48,0xb457b,type};
        U name=ip_call(s,0x6f58,0x32c7c,args,15,0x6f5c);
        U constructor[8]={object,name,a[0],a[4],a[3],type,scratch,n};
        (void)ip_call(s,0x6f7c,0x6be0,constructor,255,0x6f80);
        ip_publish8(s,descriptors,object,type);
    }
    U arg[8]={flags};(void)ip_call(s,0x71ec,0x93b4c,arg,1,0x71f0);
    arg[0]=scratch;U value=ip_call(s,0x71f4,0x93b4c,arg,1,0x71f8);
    if(ip_read(s,0x7204,0xd9cb0,8)!=guard){
        U a0[8]={0};(void)ip_call(s,0x7230,0x93528,a0,0,0x7234);
        ip_stop(s,4,0x7234,0x7234,0);
    }
    return value;
}
static U ip_gpio(IPC*s,U object_pc,U vptr_pc,U method_pc,U call_pc,U slot,U index,U value)
{
    U object=ip_read(s,object_pc,slot,8),vptr=ip_read(s,vptr_pc,object,8),target=ip_read(s,method_pc,vptr+0x30,8);
    if(target!=0x8938){U a[8]={object,index,value};return ip_call(s,call_pc,target,a,7,call_pc+4);}
    gpio_io_result r;(void)runtime_gpio_io_reference(s->h.bus,target,object,index,value,call_pc+4,&r);
    s->out->reads+=r.reads;s->out->writes+=r.writes;
    if(r.status||!r.returned)ip_stop(s,r.status?r.status:4,r.stop,r.missing,r.width);
    return r.value;
}
static U ip_caller(IPC*s,const U*r,U sp)
{
    U mapped=r[0],gpio_slot=r[20];if(!mapped)ip_stop(s,4,0x7ab0,0x291a4,0);
    (void)ip_gpio(s,0x798c,0x7998,0x799c,0x79a0,gpio_slot,6,7);
    U descriptors=ip_descriptors(s,r[27],mapped);if(!descriptors)ip_stop(s,4,0x7b18,0x291a4,0);
    (void)ip_gpio(s,0x79b8,0x79c4,0x79c8,0x79cc,gpio_slot,6,8);
    U count=ip_read(s,0x79d0,sp+0x48,8),parent=ip_read(s,0x79dc,sp+0x38,8),mode=ip_read(s,0x79e0,sp+0x44,4);
    U a[8]={parent,count,descriptors,0,mode};(void)ip_channels(s,a,sp);
    (void)ip_gpio(s,0x79e8,0x79f4,0x79f8,0x79fc,gpio_slot,6,9);
    (void)ip_gpio(s,0x7a00,0x7a0c,0x7a10,0x7a14,gpio_slot,0,(uint32_t)descriptors);
    return ip_gpio(s,0x7a18,0x7a28,0x7a2c,0x7a30,gpio_slot,7,0x08042006);
}
int runtime_channel_ipc_reference(const mapper_bus*bus,U entry,const U registers[31],U sp,
    U ret,U daif,unsigned profile,service_table_invoke_fn invoke,void*opaque,channel_ipc_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));out->daif=daif;
    IPC*s=calloc(1,sizeof(*s));if(!s){out->status=4;out->stop=entry;return 4;}
    s->out=out;s->profile=profile;s->invoke=invoke;s->opaque=opaque;s->hook.daif=daif;
    s->h=(EnvironmentHook){.bus=bus,.out=&s->hook,.invoke=invoke,.opaque=opaque};
    if(!setjmp(s->h.escape)){
        if(!bus||!registers||profile!=1)ip_stop(s,4,entry,entry,0);
        if(entry==0x2c920||entry==0x34a70)out->value=ip_map(s,entry,registers,sp);
        else if(entry==0x5700)out->value=ip_descriptors(s,registers[0],registers[1]);
        else if(entry==0x6cd8)out->value=ip_channels(s,registers,sp);
        else if(entry==0x7984)out->value=ip_caller(s,registers,sp);
        else ip_stop(s,4,entry,entry,0);
        out->stop=ret;out->returned=1;
    }
    out->reads+=s->hook.reads;out->writes+=s->hook.writes;out->actions+=s->hook.actions;out->daif=s->hook.daif;
    if(s->hook.status){out->status=s->hook.status;out->stop=s->hook.stop;out->missing=s->hook.missing;out->width=s->hook.width;
        if(s->hook.pending.target)out->pending=s->hook.pending;}
    free(s);return(int)out->status;
}
