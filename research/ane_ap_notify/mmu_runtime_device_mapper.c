/* Native policy/region/query layer, reusing the independently implemented
 * recursive PTE producer. All reads use initial memory plus these C writes. */
#include "mmu_runtime_device_mapper.h"
#include <setjmp.h>
#include <stdlib.h>
#include "mmu_runtime_tlbi.c"
typedef struct {
    const mapper_bus *bus;mapper_result *out;jmp_buf escape;
    U ttbr,daif,newpage,initializing,pending_parent,leaf_va,leaf_step;
    lifecycle life;
} DeviceMapper;
static _Thread_local DeviceMapper *active_mapper;
static void halt(DeviceMapper*m,unsigned status,U pc,U address,U width)
{m->out->status=status;m->out->stop=pc;m->out->address=address;m->out->width=width;longjmp(m->escape,1);}
static U read_at(DeviceMapper*m,U pc,U address,unsigned width)
{U value=0;if(!m->bus->read||!m->bus->read(m->bus->opaque,pc,address,width,&value))halt(m,1,pc,address,width);m->out->reads++;return value;}
static void write_at(DeviceMapper*m,U pc,U address,U value,unsigned width)
{if(!m->bus->write||!m->bus->write(m->bus->opaque,pc,address,width,value))halt(m,2,pc,address,width);m->out->writes++;}
static U action(DeviceMapper*m,unsigned kind,U pc,U operand)
{U result=0;if(!m->bus->action||!m->bus->action(m->bus->opaque,kind,pc,operand,&result))halt(m,3,pc,operand,0);return result;}
static U rd(U address,unsigned width){return read_at(active_mapper,0,address,width);}
static U phys(U address,unsigned width)
{DeviceMapper*m=active_mapper;U value=0;if(!m->bus->physical||!m->bus->physical(m->bus->opaque,0,address,width,&value))halt(m,1,0,address,width);return value;}
static void wr(U address,U value,unsigned width)
{
    DeviceMapper*m=active_mapper;
    if(address==0x50bf18){
        m->newpage=rd(0x50bf08,8)+((value-1)<<14);m->initializing=2048;
        write_at(m,0x95dec,address,value,width);return;
    }
    if(m->initializing){write_at(m,0x9637c,address,value,width);m->initializing--;if(!m->initializing)m->pending_parent=1;return;}
    if(m->pending_parent){
        action(m,MAPPER_DSB,0x967d0,0);action(m,MAPPER_ISB,0x967d4,0);
        U par=action(m,MAPPER_AT,0x967e8,m->newpage);
        action(m,MAPPER_ISB,0x967ec,0);
        if((par&1)||((par&UINT64_C(0x3fffffffff000))!=(value&UINT64_C(0x3ffffffc000))))halt(m,4,0x967f0,par,8);
        write_at(m,0x962bc,address,value,width);m->pending_parent=0;
        action(m,MAPPER_VMALLE1IS,0x96320,0);m->out->tlbi++;
        action(m,MAPPER_DSB,0x96324,0);action(m,MAPPER_ISB,0x96328,0);return;
    }
    write_at(m,0x9663c,address,value,width);
    action(m,MAPPER_VAALE1IS,0x96640,m->leaf_va>>12);m->out->tlbi++;m->leaf_va+=m->leaf_step;
}
static U mutex_take(DeviceMapper*m,U lock)
{
    U owner=read_at(m,0x9bae4,0xd9e28,8),old=read_at(m,0x9bae8,lock,8),expected=old&3;
    if(old==expected){write_at(m,0x9baf8,lock,owner|expected,8);return 0;}
    if((read_at(m,0x9bb08,lock,8)&~UINT64_C(3))==owner)return 0x20002;
    halt(m,4,0xa5ae0,lock,8);return 0;
}
static void mutex_drop(DeviceMapper*m,U lock,U status)
{
    if(status)return;
    U old=read_at(m,0x9b964,lock,8),owner=read_at(m,0x9b96c,0xd9e28,8),next=old&2;
    if(old!=(owner|next))halt(m,4,0xa5954,lock,8);
    write_at(m,0x9b97c,lock,next,8);
}
static U vm_take(DeviceMapper*m)
{
    U saved=m->daif;action(m,MAPPER_DAIFSET,0x94670,2);m->daif|=128;
    /* The unmasked IRQ path can invoke an external platform hook. */
    if(!(saved&128))halt(m,4,0x9467c,0xb0380,1);
    U old=read_at(m,0x968b8,0x50a548,4);if(old)return 0x20002;
    write_at(m,0x968d4,0x50a548,1,4);return 0;
}
static void vm_drop(DeviceMapper*m,U status)
{if(status)return;read_at(m,0x968e0,0x50a548,4);write_at(m,0x968ec,0x50a548,0,4);}
static U context(DeviceMapper*m,U page,U length)
{
    for(unsigned j=0;j<2;j++){
        U c=0x50bf20+48*j,start=read_at(m,0x95d70,c+16,8),span=read_at(m,0x95d7c,c+24,8);
        if(page>=start&&page+length<=start+span)return c;
    }return 0;
}
static U query(DeviceMapper*m,U page,U *physical)
{
    U status=vm_take(m),c=context(m,page,1),flags=0;
    if(c){
        U shift=rd(c+8,8),table=rd(c,8),origin=rd(c+16,8)<<14,va=page<<14,d;
        for(;;){d=rd(table+8*(((va-origin)>>shift)&2047),8);if(shift==14||!(d&2))break;table=(d&UINT64_C(0x3ffffffc000))-rd(0x50bf80,8);shift-=11;}
        *physical=d&UINT64_C(0x3ffffffc000);
        U type=(d>>2)&7;
        flags=((d>>31)&0xf000000)|((uint32_t)shift<<16);
        if((d&1)&&type<=5){
            U tableflags=rd(0xb4300+4*type,4),permission;
            if(d&128)permission=(d&64)?9:1;else permission=(d&64)?0x1b:3;
            flags|=permission|tableflags;if(!(d&(UINT64_C(1)<<53)))flags|=4;
            if(!(d&(UINT64_C(1)<<54)))flags|=0x20;
            U share=d&0x300;flags|=share==0x300?0xc0:share==0x200?0x80:share==0?0x40:0;
        }else flags=0;
    }
    vm_drop(m,status);return flags;
}
static U node(DeviceMapper*m,U start,U size,U flags)
{
    U p=read_at(m,0x9d47c,0x50aad0,8);if(!p)halt(m,4,0x9f4a0,0x28,0);
    U next=read_at(m,0x9d490,p+24,8);write_at(m,0x9d494,0x50aad0,next,8);
    write_at(m,0x9d4b4,p,start,8);write_at(m,0x9d4b4,p+8,(flags&0xf0000000)|(size&0xfffffff),8);
    write_at(m,0x9d4b8,p+24,0,8);write_at(m,0x9d4b8,p+32,0,8);m->out->allocated++;return p;
}
static U reserve(DeviceMapper*m,U domain,U head,U count,U pa)
{
    if(domain&0x80000000)return UINT32_MAX;
    U align=2048,mask=align-1,want=pa&mask,relax=1,best=0,rank=0,p=head;
    if(pa&&align<=count)relax=want?count-align+want<align:0;
    do{
        U size=rd(p+8,8);if((size&0x80000000)&&((size&=0xfffffff)>=count)){
            U score=1;
            if(!relax){U offset=rd(p,8)&mask;if(offset==want)score=3;else score=(offset-(want+(want>offset?0:align))+size>=count)?2:1;}
            if(score>rank||(score==rank&&size<(rd(best+8,8)&0xfffffff))){best=p;rank=score;}
        }p=rd(p+24,8);
    }while(p!=head);
    if(!best)return UINT32_MAX;
    U size=rd(best+8,8)&0xfffffff;
    if(size>count){
        if(rank==2){
            U start=rd(best,8),offset=start&mask,delta=want-offset+(want>offset?0:align);
            U split=node(m,start+delta,size-delta,0),next=rd(best+24,8);
            write_at(m,0x9d3ec,best+8,0x80000000|(delta&0xfffffff),8);
            write_at(m,0x9d3f0,split+24,next,8);write_at(m,0x9d3f4,best+24,split,8);
            write_at(m,0x9d400,split+32,best,8);write_at(m,0x9d40c,next+32,split,8);
            best=split;size=rd(best+8,8)&0xfffffff;
        }
        U tail=node(m,rd(best,8)+count,size-count,0x80000000),next=rd(best+24,8);
        write_at(m,0x9d430,best+8,count&0xfffffff,8);
        write_at(m,0x9d434,tail+24,next,8);write_at(m,0x9d434,tail+32,best,8);
        write_at(m,0x9d438,best+24,tail,8);write_at(m,0x9d440,next+32,tail,8);
    }else write_at(m,0x9d450,best+8,size,8);
    U start=rd(best,8);write_at(m,0x9d45c,best+16,1,8);return start;
}
static U map_pages(DeviceMapper*m,U pa,U va,U count)
{
    U status=vm_take(m),c=context(m,va,count);if(!c){vm_drop(m,status);return 0x80000003;}
    U shift=rd(c+8,8),levels=(shift-14)/11+1;
    /* Current complete request occupies one leaf-table interval. Multi-interval
     * requests require exposing recursion-exit maintenance in the shared core. */
    if((va>>11)!=((va+count-1)>>11)||shift<14||shift>36||
       (count==2048&&!(va&2047)&&!(pa&2047)))halt(m,4,0x964c8,va,count);
    m->leaf_va=va<<14;m->leaf_step=1<<14;
    model core={rd,phys,wr,m->ttbr,0,14,11,UINT64_C(0x3ffffffc000),rd(0x50bf80,8),&m->life};
    int error=range(&core,c,rd(c,8),shift,va<<14,pa<<14,count<<14,UINT64_C(0x60000000000445));
    if(error)halt(m,4,0x95e90,error,0);
    for(U i=0;i<levels;i++){action(m,MAPPER_DSB,0x966b8,0);action(m,MAPPER_ISB,0x966bc,0);}
    vm_drop(m,status);return 0;
}
static U map(DeviceMapper*m,U pa,U length)
{
    U page=rd(0xb4080,4),bytes=rd(0xb4084,4),stride=rd(0xb4088,4);
    if(page!=14||bytes!=16384||stride!=11)halt(m,4,0x9cd88,page,0);
    U management=0x50bfb0,mode=rd(management+40,8)!=0,c=management+32*mode;
    U status=mutex_take(m,0x50aad8);if(status)return 0;
    U offset=pa&(bytes-1),pages=(length+bytes-1+offset)>>page,min=(length+bytes-1)>>page;
    m->out->pages=pages;U head=rd(c+24,8),p=head;
    do{
        U size=rd(p+8,8),physical=0;
        if(!(size&0x80000000)&&size>=min&&((query(m,rd(p,8),&physical)&0xff3f)==0x21b)&&physical<=pa&&pa+length<=physical+(rd(p+8,8)<<page)){
            U va=(rd(p,8)+((pa-physical)>>page))<<page,refs=rd(p+16,8);
            write_at(m,0x9ceb4,p+16,refs+1,8);
            if(va!=UINT32_MAX){m->out->reused++;mutex_drop(m,0x50aad8,status);return va+offset;}
            break;
        }p=rd(p+24,8);
    }while(p!=head);
    U va=reserve(m,rd(c,4),head,pages,pa>>page),result=0;
    if(va!=UINT32_MAX&&!map_pages(m,pa>>page,va,pages))result=(va<<page)+offset;
    mutex_drop(m,0x50aad8,status);return result;
}
static __attribute__((noinline)) void execute(DeviceMapper*m,U receiver,U pa,U length)
{
        if(receiver){
            U flags=read_at(m,0x96bb4,receiver+24,1);
            if(flags&1)halt(m,4,0x96be4,receiver,0);
            pa=read_at(m,0x96bc0,receiver+8,8);length=read_at(m,0x96bc8,receiver+16,8);
            if(!pa)halt(m,4,0x96be4,receiver,0);
            if(!length)length=1;
        }
        m->out->value=map(m,pa,length);
        if(receiver&&m->out->value)write_at(m,0x96be0,receiver+8,m->out->value,8);
        m->out->stop=receiver?(m->out->value?0x96be4:0x96bf8):0;
}
static int run(const mapper_bus*b,U receiver,U pa,U length,U ttbr,U daif,mapper_result*out)
{
    memset(out,0,sizeof(*out));DeviceMapper *m=calloc(1,sizeof(*m));
    if(!m){out->status=4;return 4;}
    m->bus=b;m->out=out;m->ttbr=ttbr;m->daif=daif;
    DeviceMapper *previous=active_mapper;active_mapper=m;
    if(!setjmp(m->escape))execute(m,receiver,pa,length);
    out->daif=m->daif;active_mapper=previous;free(m);return out->status;
}
int runtime_device_map(const mapper_bus*b,U pa,U length,U ttbr,U daif,mapper_result*out)
{return run(b,0,pa,length,ttbr,daif,out);}
int runtime_device_map_object(const mapper_bus*b,U receiver,U ttbr,U daif,mapper_result*out)
{return run(b,receiver,0,0,ttbr,daif,out);}
