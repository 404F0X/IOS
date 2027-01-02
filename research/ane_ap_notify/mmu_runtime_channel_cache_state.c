#include "mmu_runtime_channel_cache_state.h"
#include "mmu_runtime_memory.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
typedef struct {const mapper_bus *bus;channel_cache_state_result *r;jmp_buf stop;} State;
static void fail(State*s,unsigned status,U pc,U address,U width){
    s->r->status=status;s->r->stop=pc;s->r->missing=address;s->r->width=width;
    longjmp(s->stop,1);
}
static U rd(State*s,U pc,U address,unsigned width){
    U value=0;if(!s->bus||!s->bus->read||!s->bus->read(s->bus->opaque,pc,address,width,&value))fail(s,1,pc,address,width);
    s->r->reads++;return value;
}
static void wr(State*s,U pc,U address,unsigned width,U value){
    if(!s->bus||!s->bus->write||!s->bus->write(s->bus->opaque,pc,address,width,value))fail(s,2,pc,address,width);
    s->r->writes++;
}
static U act(State*s,unsigned kind,U pc,U operand){
    U value=0;if(!s->bus||!s->bus->action||!s->bus->action(s->bus->opaque,kind,pc,operand,&value))fail(s,3,pc,operand,0);
    s->r->actions++;if(kind==CHANNEL_CACHE_DC)s->r->cache_requests++;return value;
}
static void fill(State*s,U destination,U size,U ret){
    runtime_memory_result r;int status=runtime_memory_fill(s->bus,destination,0,size,ret,&r);
    s->r->reads+=r.reads;s->r->writes+=r.writes;s->r->actions+=r.actions;
    if(status)fail(s,r.status,r.stop,r.missing,r.width);
}
static U lanes(U left,U right,unsigned add){
    U result=0;
    for(unsigned j=0;j<2;j++){
        uint32_t a=(uint32_t)(left>>(j*32)),b=(uint32_t)(right>>(j*32)),v;
        if(add)v=a+b;
        else{int shift=(int8_t)b;v=(shift>=32||shift<=-32)?0:shift<0?a>>(-shift):a<<shift;}
        result|=(U)v<<(j*32);
    }return result;
}
static void descriptor(State*s,unsigned type,unsigned level){
    U address;
    if(type==1){if(level)return;address=0xd9db4;s->r->selected=1;}
    else if(type==2||type==4){address=0xd9d84+16*(U)level;s->r->selected=2*level;}
    else return;
    act(s,MAPPER_MSR,0x958f8,s->r->selected);act(s,MAPPER_ISB,0x958fc,0);
    U ccsidr=act(s,MAPPER_MRS,0x95904,UINT64_C(0xd539000a));
    U shift=rd(s,0x95908,0xb4128,8),mask=rd(s,0x95914,0xb4130,8);
    U duplicate=(uint32_t)ccsidr;duplicate|=duplicate<<32;
    U decoded=lanes(lanes(duplicate,shift,0)&mask,UINT64_C(0x100000001),1);
    wr(s,0x9592c,address+4,8,decoded);
    ccsidr=act(s,MAPPER_MRS,0x95930,UINT64_C(0xd5390009));
    wr(s,0x9593c,address+12,4,(uint32_t)(16u<<((uint32_t)ccsidr&7)));
}
static void producer(State*s){
    U clidr=act(s,MAPPER_MRS,0x94ac0,UINT64_C(0xd539003a));
    U shift=rd(s,0x94ac4,0xb4120,8),duplicate=(uint32_t)clidr;
    duplicate|=duplicate<<32;
    U fields=lanes(duplicate,shift,0)&UINT64_C(0x700000007);
    wr(s,0x94af8,0xd9d70,8,fields);s->r->guard=(uint32_t)fields;
    wr(s,0x94afc,0xd9d7c,4,(uint32_t)clidr==0?8:0);
    fill(s,0xd9d84,0x30,0x94b04);fill(s,0xd9db4,0x10,0x94b10);
    for(unsigned level=0;level<3;level++){
        unsigned type=((uint32_t)clidr>>(3*level))&7;
        if(type<1||type>4)continue;
        U target=(U)((int64_t)0x94b48+(int32_t)rd(s,0x94b4c,0x950bc+4*(type-1),4));
        if(target==0x94b5c)descriptor(s,1,level);
        else if(target==0x94b58||target==0x94b6c){
            if(target==0x94b6c)descriptor(s,2,level);
            descriptor(s,target==0x94b6c?1:type,level);
            U prior=rd(s,0x94b84,0xd9d7c,4),line=rd(s,0x94b88,0xd9d90+16*(U)level,4);
            wr(s,0x94b94,0xd9d7c,4,prior>line?prior:line);
        }else fail(s,4,0x94b54,target,0);
    }
    U ctr=act(s,MAPPER_MRS,0x94ba8,UINT64_C(0xd53b0028));
    wr(s,0x94bbc,0xd9d78,4,(uint32_t)(4u<<((ctr>>16)&15)));
    wr(s,0x94bcc,0xd9d80,4,(uint32_t)(4u<<(ctr&15)));
    U override=rd(s,0x94bd0,0xda91b,8);wr(s,0x94bd4,0xd9d68,8,override);
    s->r->threshold=override;
    if(!override){
        U count=rd(s,0x94be0,0xd9d70,4)*16,maximum=0;
        for(U offset=0;offset!=count;offset+=16){
            uint32_t sets=(uint32_t)rd(s,0x94bfc,0xd9d88+offset,4);
            uint32_t ways=(uint32_t)rd(s,0x94c00,0xd9d8c+offset,4);
            uint32_t line=(uint32_t)rd(s,0x94c00,0xd9d90+offset,4);
            U capacity=(uint32_t)((uint32_t)(sets*line)*ways);
            if(maximum<capacity){maximum=capacity;wr(s,0x94c18,0xd9d68,8,capacity);}
        }s->r->threshold=maximum;
    }
}
static void line_loop(State*s,U base,U length,uint32_t clean,uint32_t invalidate,uint32_t line){
    U address=base&~(U)(uint32_t)(line-1),end=base+length;
    uint32_t a=(clean^1)|invalidate,b=clean&invalidate,c=(invalidate^1)|clean;
    s->r->line=line;
    while(address<end){
        if(!(a&1))act(s,CHANNEL_CACHE_DC,0x959e8,address);
        else if(b)act(s,CHANNEL_CACHE_DC,0x959e0,address);
        else if(!(c&1))act(s,CHANNEL_CACHE_DC,0x959f4,address);
        /* A zero stride has no finite return in the original loop. Preserve
         * the original back-edge as unsupported instead of inventing a step. */
        if(!line)fail(s,4,0x959fc,0x959d0,0);
        address+=line;
    }act(s,MAPPER_DSB,0x95a00,0);
}
static unsigned clz32(uint32_t value){unsigned n=0;if(!value)return 32;while(!(value&0x80000000u)){n++;value<<=1;}return n;}
static void whole(State*s,uint32_t mode,uint32_t extra){
    mode=(mode&~2u)|((extra&1u)<<1);
    act(s,CHANNEL_CACHE_DMB,0x93068,0);
    uint32_t clidr=(uint32_t)act(s,MAPPER_MRS,0x9306c,UINT64_C(0xd5390027));
    if(clidr&0x7000000u){
        if((clidr&0x7000000u)==0x2000000u&&!(clidr&0x38u))clidr=(clidr&~0x7000000u)|0x1000000u;
        uint32_t selector=0;
        do{
            unsigned type=(clidr>>(selector+(selector>>1)))&7;
            if(type>=2){
                act(s,MAPPER_MSR,0x930a8,selector);s->r->selected=selector;act(s,MAPPER_ISB,0x930ac,0);
                uint32_t c=(uint32_t)act(s,MAPPER_MRS,0x930b0,UINT64_C(0xd5390004));
                unsigned shift=(c&7)+4;uint32_t step=1u<<shift;
                uint32_t set=((c>>13)&0x7fff)<<shift,ways=(c>>3)&0x3ff;
                unsigned leading=clz32(ways);uint32_t way=ways<<(leading&31);
                uint32_t address=selector|set|way;
                uint32_t decrement=(1u<<(leading&31))-((selector|set)&~15u);
                for(;;){
                    U pc=(int32_t)mode>2?0x93108:(int32_t)mode<2?0x93110:0x93100;
                    act(s,CHANNEL_CACHE_DC,pc,address);
                    if(address<=15)break;
                    if((uint32_t)((address>>4)<<14))address-=step;else address-=decrement;
                }
            }
            selector+=2;
        }while((int32_t)selector<(int32_t)((clidr&0x7000000u)>>23));
    }
    act(s,MAPPER_MSR,0x93154,0);s->r->selected=0;act(s,MAPPER_DSB,0x93158,0);
}
static void __attribute__((noinline)) dispatch(State*s,U entry,const U args[5],U ret){
    channel_cache_state_result*r=s->r;
    U zero[5]={0};if(!args)args=zero;r->value=args[0];
    if(entry==0x94ac0){producer(s);r->stop=0x94c24;}
    else if(entry==0x95974){
        r->guard=rd(s,0x95978,0xd9d70,4);
        if(r->guard){
            r->threshold=rd(s,0x95984,0xd9d68,8);
            if(r->threshold<=args[1]){whole(s,1,0);r->value=1;}
            else line_loop(s,args[0],args[1],1,0,(uint32_t)rd(s,0x95994,0xd9d78,4));
        }r->stop=ret;
    }else if(entry==0x959ac){line_loop(s,args[0],args[1],(uint32_t)args[2],(uint32_t)args[3],(uint32_t)args[4]);r->stop=ret;}
    else if(entry==0xa53b8){whole(s,1,0);r->value=1;r->stop=ret;}
    else if(entry==0x93060){whole(s,(uint32_t)args[0],(uint32_t)args[1]);r->value=(args[0]&~UINT64_C(2))|((args[1]&1)<<1);r->stop=ret;}
    else fail(s,4,entry,entry,0);
    r->returned=1;
}
int runtime_channel_cache_state_reference(const mapper_bus*bus,U entry,const U args[5],U ret,channel_cache_state_result*r){
    if(!r)return 4;
    memset(r,0,sizeof(*r));State s={.bus=bus,.r=r};if(setjmp(s.stop))return r->status;
    dispatch(&s,entry,args,ret);return 0;
}
int runtime_channel_cache_prepared_reference(const mapper_bus*bus,U buffer,U length,U ret,channel_cache_state_result*r){
    channel_cache_state_result first,second;U args[5]={buffer,length,0,0,0};
    int status=runtime_channel_cache_state_reference(bus,0x94ac0,0,0x94c24,&first);
    if(status){*r=first;return status;}
    status=runtime_channel_cache_state_reference(bus,0x95974,args,ret,&second);
    second.reads+=first.reads;second.writes+=first.writes;second.actions+=first.actions;
    *r=second;return status;
}
