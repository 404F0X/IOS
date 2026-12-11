#include "mmu_runtime_irq_registration.h"
/* This translation unit reuses the completed generic heap/mutex bridge.
 * Link mapper.c as well, but do not separately link irq_controller.c. */
#include "mmu_runtime_irq_controller.c"
typedef struct {IRQController *c;irq_registration_result *out;} Registration;
static U reg_read(Registration*r,U pc,U address,unsigned width)
{return irq_read(r->c,pc,address,width);}
static void reg_write(Registration*r,U pc,U address,U value,unsigned width)
{irq_write(r->c,pc,address,value,width);}
static U reg_action(Registration*r,unsigned kind,U pc,U operand)
{
    U value=0;const mapper_bus*b=r->c->bus;
    if(!b->action||!b->action(b->opaque,kind,pc,operand,&value))irq_halt(r->c,3,pc,operand,0);
    return value;
}
static void reg_lock(Registration*r,U address)
{
    U saved=r->c->daif;reg_action(r,MAPPER_DAIFSET,0x94670,2);r->c->daif|=128;
    if(!(saved&128))irq_halt(r->c,4,0x9467c,0xb0380,1);
    if(reg_read(r,0x968b8,address,4))irq_halt(r->c,4,0x968c0,address,4);
    reg_write(r,0x968d4,address,1,4);
}
static void reg_unlock(Registration*r,U address)
{
    U old=reg_read(r,0x968e0,address,4);reg_write(r,0x968ec,address,0,4);
    if(old!=1)irq_halt(r->c,4,0x946c4,old-1,0);
}
static U reg_free(Registration*r,U original)
{
    volatile U user=original;
    if(!user)return 0;
    Heap*h=&r->c->allocator;int error=setjmp(h->escape);
    if(error)irq_halt(r->c,error==100?1:error==101?2:4,r->out->services.heap.stop,r->out->services.heap.missing,r->out->services.heap.missing_size);
    U header=get(h,user-8,8,0x9f7bc);
    if(header==UINT64_C(0xab5c155a))user=get(h,user-16,8,0x9f7d4);
    U guard=get(h,0xd9cb0,8,0x9f328),status=take_lock(h,0x50ac70),heap=get(h,0x50ae20,8,0x9f33c);
    if(!heap)stop(h,0x9f388,1);
    if(get(h,0xd9cb0,8,0x9f360)!=guard)stop(h,0x9f428,2);
    heap=get(h,0x50ae20,8,0x9f7e4);release_block(h,heap,user);drop_lock(h,0x50ac70,status);r->out->frees++;return 0;
}
static U reg_normalize(Registration*r,uint32_t raw,uint32_t *key)
{
    uint32_t index=((raw>>16)&7)-1,low=raw&1023;*key=raw;
    if(index>6)return 0x80000001;
    U branch=0x9798c+4*reg_read(r,0x97974,0xb41b4+index,1);
    switch(branch){
    case 0x9798c:return low>511?0x80000001:0;
    case 0x979b0:return 0x80000001;
    case 0x979b4:return 0;
    case 0x9799c:*key=0x60000;return 0;
    case 0x979a8:if(low>15)return 0x80000001;*key=raw&0xfffffff8;return 0;
    default:irq_halt(r->c,4,0x97988,branch,0);return 0;
    }
}
static U reg_bucket(Registration*r,U table,U key,int insert)
{
    U hashfn=reg_read(r,insert?0xa291c:0xa2a24,table+16,8);
    if(hashfn)irq_halt(r->c,4,insert?0xa2934:0xa2a3c,hashfn,0);
    uint32_t hash=(uint32_t)key,count=(uint32_t)reg_read(r,insert?0xa2940:0xa2a48,table+8,4);
    U buckets=reg_read(r,insert?0xa2944:0xa2a58,table+24,8);
    /* AArch64 UDIV by zero produces0, making MSUB return the original hash. */
    U index=count?hash%count:hash;
    U bucket=buckets+16*index;r->out->bucket=bucket;return bucket;
}
static U reg_lookup(Registration*r,U table,U key,U *payload)
{
    r->out->lookups++;
    U bucket=reg_bucket(r,table,key,0),flag=reg_read(r,0xa2a4c,table,1);
    if(flag)irq_halt(r->c,4,0xa2a64,0xda894,4);
    reg_lock(r,table+4);
    U link=bucket,node;
    while((node=reg_read(r,0xa2aa4,link,8))!=0){
        U existing=reg_read(r,0xa2ab4,node,8);
        if(existing==key){*payload=reg_read(r,0xa2ac0,node+8,8);reg_unlock(r,table+4);return 0;}
        link=node+16;
    }
    reg_read(r,0xa2ad8,table,1);reg_unlock(r,table+4);return 0x8000000c;
}
static U reg_new_payload(Registration*r)
{
    U payload=irq_allocate(r->c,16);if(!payload)return 0;
    /* A5754 ->935B4(0,10) ->93544 has two eight-byte zero stores. */
    reg_write(r,0x936a8,payload,0,8);reg_write(r,0x936a8,payload+8,0,8);
    U child=irq_allocate(r->c,16);reg_write(r,0x979f0,payload+8,child,8);
    if(!child){reg_free(r,payload);return 0;}
    reg_write(r,0x936a8,child,0,8);reg_write(r,0x936a8,child+8,0,8);return payload;
}
static U reg_insert(Registration*r,U table,U key,U payload)
{
    U flag=reg_read(r,0xa2904,table,1);if(flag)return 0x8000000b;
    U bucket=reg_bucket(r,table,key,1),link=bucket,node;
    reg_lock(r,table+4);
    while((node=reg_read(r,0xa2964,link,8))!=0){
        if(reg_read(r,0xa296c,node,8)==key){reg_write(r,0xa29bc,node+8,payload,8);r->out->updated++;reg_unlock(r,table+4);return 0;}
        link=node+16;
    }
    reg_unlock(r,table+4);
    U allocated=irq_allocate(r->c,32);if(!allocated)return 0x80000005;
    reg_lock(r,table+4);link=bucket;
    while((node=reg_read(r,0xa29a0,link,8))!=0){
        if(reg_read(r,0xa29a8,node,8)==key){
            reg_write(r,0xa29f4,node+8,payload,8);reg_unlock(r,table+4);reg_free(r,allocated);r->out->updated++;return 0;
        }link=node+16;
    }
    U tail=reg_read(r,0xa29cc,bucket+8,8);
    reg_write(r,0xa29d0,allocated+16,0,8);
    reg_write(r,0xa29d4,allocated,key,8);reg_write(r,0xa29d4,allocated+8,payload,8);
    reg_write(r,0xa29d8,allocated+24,tail,8);reg_write(r,0xa29dc,tail,allocated,8);reg_write(r,0xa29e0,bucket+8,allocated+16,8);
    r->out->entry=allocated;r->out->inserted++;reg_unlock(r,table+4);return 0;
}
static __attribute__((noinline)) void reg_run(Registration*r,const U args[4])
{
    uint32_t key;U value=reg_normalize(r,(uint32_t)args[1],&key);
    r->out->normalized_irq=key;if(value){r->out->value=value;r->out->returned=1;return;}
    U table=args[0]+32,payload=0;value=reg_lookup(r,table,key,&payload);
    int existing=value==0;
    if(!existing){
        U fresh=reg_new_payload(r);if(!fresh){r->out->value=0x80000005;r->out->returned=1;return;}
        value=reg_lookup(r,table,key,&payload);
        if(value)payload=fresh;else{reg_free(r,fresh);existing=1;}
    }
    U context=reg_read(r,0x97804,payload+8,8);
    reg_write(r,0x97808,payload,args[2],8);reg_write(r,0x9780c,context,args[3],8);
    r->out->payload=payload;r->out->context_payload=context;
    r->out->value=existing?0:reg_insert(r,table,key,payload);
    if(existing)r->out->updated++;
    r->out->returned=1;
}
int runtime_irq_registration(const mapper_bus*bus,const U args[4],U daif,U return_pc,irq_registration_result*out)
{
    memset(out,0,sizeof(*out));IRQController*c=irq_begin(bus,&out->services);if(!c){out->status=4;return 4;}
    c->daif=daif;out->stop=return_pc;Registration registration={c,out};IRQController*previous=irq_active;irq_active=c;
    if(!setjmp(c->escape))reg_run(&registration,args);
    out->daif=c->daif;out->status=out->services.status;
    if(out->status){out->stop=out->services.stop;out->missing=out->services.missing;out->width=out->services.width;}
    irq_active=previous;free(c);return out->status;
}
static __attribute__((noinline)) void reg_enable_run(Registration*r,const U args[3])
{
    U object=args[0];uint32_t key=args[1],enable=args[2],type=(key>>16)&7,low=key&1023;
    r->out->normalized_irq=key;
    if(!((type==7&&low<=15)||type==6||(type==1&&low<=511))){r->out->value=0;r->out->returned=1;return;}
    U selected=reg_read(r,0x97a30,object+64,8);uint32_t current=reg_read(r,0x97a34,selected,4);
    if(current==key){
        U pointer=reg_read(r,0x97a40,object+72,8),old=reg_read(r,0x97a44,pointer,1);
        reg_write(r,0x97a48,pointer,enable&255,1);r->out->value=old!=0;r->out->returned=1;return;
    }
    U offset,mask;
    if(type==7){offset=(enable?0x1018:0x1010)|((key>>1)&4);mask=2;}
    else if(type==1){offset=(enable?0xa80:0xa00)|((key>>3)&0x7c);mask=UINT32_C(1)<<(key&31);}
    else{r->out->value=0;r->out->returned=1;return;}
    U base=reg_read(r,0x97ac0,object+8,8),before=reg_read(r,0x97acc,base+offset,4);
    r->out->value=(before&mask)==0;reg_write(r,0x97ae8,base+offset,mask,4);r->out->returned=1;
}
int runtime_irq_enable(const mapper_bus*bus,const U args[3],U daif,U return_pc,irq_registration_result*out)
{
    memset(out,0,sizeof(*out));IRQController*c=irq_begin(bus,&out->services);if(!c){out->status=4;return 4;}
    c->daif=daif;out->stop=return_pc;Registration registration={c,out};
    if(!setjmp(c->escape))reg_enable_run(&registration,args);
    out->daif=c->daif;out->status=out->services.status;
    if(out->status){out->stop=out->services.stop;out->missing=out->services.missing;out->width=out->services.width;}
    free(c);return out->status;
}
static __attribute__((noinline)) void reg_enable_resume(IRQController*c,irq_enable_frame*f)
{
    f->x[8]=(uint32_t)irq_read(c,0x97acc,f->x[10]+f->x[11],4);f->pc=0x97ad0;
    uint32_t test=(uint32_t)f->x[8]&(uint32_t)f->x[9];
    f->nzcv=(test>>31?8:0)|(test==0?4:0);f->pc=0x97ad4;
    f->x[8]=(f->nzcv&4)!=0;f->pc=0x97ad8;
    f->pc=0x97ae8;
    irq_write(c,0x97ae8,f->x[10]+f->x[11],(uint32_t)f->x[9],4);f->pc=0x97aec;
    if((uint32_t)f->x[4]){
        f->x[10]=UINT32_MAX;f->pc=0x97af4;
        f->x[9]=irq_read(c,0x97af4,f->x[0]+64,8);f->pc=0x97af8;
        irq_write(c,0x97af8,f->x[9],(uint32_t)f->x[10],4);
    }
    f->pc=0x97afc;f->x[0]=(uint32_t)f->x[8];f->pc=0x97b00;f->pc=f->x[30];
    c->out->value=f->x[0];c->out->returned=1;c->out->stop=f->pc;
}
int runtime_irq_enable_resume97acc(const mapper_bus*bus,irq_enable_frame*frame,irq_registration_result*out)
{
    memset(out,0,sizeof(*out));
    if(!bus||!frame||frame->pc!=0x97acc||frame->nzcv>15){out->status=4;out->stop=frame?frame->pc:0x97acc;return 4;}
    IRQController*c=irq_begin(bus,&out->services);if(!c){out->status=4;return 4;}
    if(!setjmp(c->escape))reg_enable_resume(c,frame);
    out->status=out->services.status;
    if(out->status){out->stop=out->services.stop;out->missing=out->services.missing;out->width=out->services.width;}
    else{out->value=out->services.value;out->returned=out->services.returned;out->stop=out->services.stop;}
    free(c);return out->status;
}
