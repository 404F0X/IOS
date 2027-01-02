/* Actual 21G93 kalloc_ext selection and zalloc_ext dependency prefix.
 * Source shape: XNU10063.141.1 kalloc.c:2390, zalloc.c:6834. */
#include "iomalloc_allocator.h"
#include <string.h>
#include <setjmp.h>
typedef mapper_word U;
#define B UINT64_C(0xfffffe0000000000)
typedef struct {const mapper_bus*b;iomalloc_allocator_result*r;
    service_table_invoke_fn invoke;void*opaque;unsigned consume_cache;jmp_buf escape;} Host;
static void halt(Host*h,unsigned status,U pc,U address,U width){
    h->r->status=status;h->r->stop=B+pc;h->r->missing=address;h->r->width=width;longjmp(h->escape,1);
}
static U get(Host*h,U pc,U a,unsigned n){
    U v=0;if(!h->b->read||!h->b->read(h->b->opaque,B+pc,a,n,&v))halt(h,1,pc,a,n);
    h->r->reads++;return n==8?v:v&((UINT64_C(1)<<(n*8))-1);
}
static void put(Host*h,U pc,U a,unsigned n,U v){
    if(n<8)v&=(UINT64_C(1)<<(n*8))-1;
    if(!h->b->write||!h->b->write(h->b->opaque,B+pc,a,n,v))halt(h,2,pc,a,n);
    h->r->writes++;
}
static U mrs(Host*h,U pc,uint32_t word){
    U v=0;if(!h->b->action||!h->b->action(h->b->opaque,MAPPER_MRS,B+pc,word,&v))halt(h,3,pc,word,8);
    h->r->actions++;return v;
}
static void callee(Host*h,U pc,U target,const U args[8],U mask,U ret){
    service_table_call*c=&h->r->pending;memset(c,0,sizeof(*c));
    c->pc=B+pc;c->target=B+target;c->return_pc=ret;c->defined_argument_mask=mask;
    memcpy(c->arguments,args,8*sizeof(U));service_table_callee_result r={
        .stop=B+target,.missing=h->consume_cache?B+target:0,.status=4};
    if(!h->invoke||!h->invoke(h->opaque,c,&r)||r.status||!r.returned){
        h->r->status=r.status?r.status:4;h->r->stop=r.stop;h->r->missing=r.missing;h->r->width=r.width;longjmp(h->escape,1);
    }
    /* A real external implementation may return; its post-call allocator
     * continuation is not covered by this dependency-prefix module. */
    h->r->value=r.value;h->r->status=4;h->r->stop=ret;h->r->missing=ret;
    longjmp(h->escape,1);
}
static U cpu_offset(Host*h,U mpc,uint32_t word,U tpc,U cpc){
    U thread=mrs(h,mpc,word),data=get(h,tpc,thread+0x1a0,8);
    U cpu=(U)(uint32_t)(int32_t)(int16_t)get(h,cpc,data,2);return cpu<<14;
}
static U zero_chunk(Host*h,U pc,U address){
    U combined=0;
    for(unsigned j=0;j<4;j++)combined|=get(h,pc,address+8*j,8);
    return combined;
}
static unsigned nonzero(Host*h,U pointer,U size){
    U combined=0;
    if(size<64){
        for(U offset=0;offset<size;offset+=8)
            combined|=get(h,0x7fc67c4,pointer+offset,8);
    }else{
        combined=zero_chunk(h,0x7fc6740,pointer);
        combined|=zero_chunk(h,0x7fc6744,pointer+32);
        U cursor=(pointer+64)&~UINT64_C(63);
        U remaining=size-(cursor-pointer);
        while(remaining>64){
            combined|=zero_chunk(h,0x7fc6758,cursor);
            combined|=zero_chunk(h,0x7fc675c,cursor+32);
            cursor+=64;
            remaining-=64;
        }
        U tail=pointer+size-64;
        combined|=zero_chunk(h,0x7fc6780,tail);
        combined|=zero_chunk(h,0x7fc6784,tail+32);
    }
    return combined!=0;
}
static void consume(Host*h,U zone,U stats,U flags,U ret,U thread,U data,U offset,U local){
    U size=get(h,0x8088f04,zone+0x34,2);
    U total=get(h,0x8088f08,stats+offset,8);
    put(h,0x8088f10,stats+offset,8,total+size);
    U available=get(h,0x8088f14,local+4,2);
    U count=(uint32_t)(available-1);
    put(h,0x8088f1c,local+4,2,count);
    U slots=get(h,0x8088f24,local+8,8);
    U address=slots+(count&0xffff)*8;
    U pointer=get(h,0x8088f2c,address,8);
    put(h,0x8088f30,address,8,0);
    U preemption=get(h,0x8088f34,thread+0x1a8,4);
    if(!preemption){U a[8]={0};callee(h,0x8088fe4,0x8736d80,a,0,B+0x8088fe8);}
    preemption=(uint32_t)(preemption-1);
    put(h,0x8088f40,thread+0x1a8,4,preemption);
    if(!preemption){
        data=get(h,0x8088f48,thread+0x1a0,8);
        if(get(h,0x8088f4c,data+0x44,1)&4){
            U a[8]={0};callee(h,0x8088fe8,0x815e44c,a,0,B+0x8088fec);
        }
    }
    if(!(flags&0x4000)){
        if(nonzero(h,pointer,size)){
            U a[8]={zone,pointer,size};callee(h,0x8089000,0x8732c68,a,7,B+0x8089004);
        }
        if(flags&0x2000){
            U pages=get(h,0x8088f8c,B+0x79d3b78,4);
            U cursor=pointer;
            while(--pages){
                cursor+=0x4000;
                if(nonzero(h,cursor,size)){
                    U a[8]={zone,cursor,size};callee(h,0x8088fbc,0x8732c68,a,7,B+0x8088fc0);
                }
            }
        }
    }
    h->r->size=size;h->r->value=pointer;h->r->value2=size;
    h->r->returned=1;h->r->stop=ret;
}
static void zalloc(Host*h,U zone,U stats,U flags,U ret){
    iomalloc_allocator_result*r=h->r;r->zone=zone;r->stats=stats;r->flags=(uint32_t)flags;
    U thread=mrs(h,0x8088ed4,UINT32_C(0xd538d088));r->thread=thread;
    U preemption=get(h,0x8088ed8,thread+0x1a8,4);
    put(h,0x8088ee0,thread+0x1a8,4,(uint32_t)(preemption+1));
    U cache=get(h,0x8088ee4,zone+0x40,8);r->cache=cache;
    if(!cache){U a[8]={zone,stats,(uint32_t)flags};callee(h,0x808904c,0x8089564,a,7,ret);}
    U data=get(h,0x8088eec,thread+0x1a0,8);
    U cpu=(U)(uint32_t)(int32_t)(int16_t)get(h,0x8088ef0,data,2),offset=cpu<<14;
    U local=cache+offset,cur=get(h,0x8088efc,local+4,2);
    if(!cur){
        U freed=get(h,0x8088fc0,local+6,2);
        if(!freed||get(h,0x8088fc8,local+0x30,8)){
            U a[8]={zone,0,(uint32_t)flags};callee(h,0x8089018,0x8089050,a,7,B+0x808901c);
        }
        U alloc=get(h,0x8088fd0,local+8,8),free_list=get(h,0x8088fd0,local+0x10,8);
        put(h,0x8088fd4,local+4,2,freed);put(h,0x8088fd8,local+6,2,0);
        put(h,0x8088fdc,local+8,8,free_list);put(h,0x8088fdc,local+0x10,8,alloc);
    }
    if(h->consume_cache){
        consume(h,zone,stats,flags,ret,thread,data,offset,local);
        return;
    }
    /* Live cache inventory is reached without supplying an allocation address.
     * Exact free-element consumption is the next unsupported code boundary. */
    halt(h,4,0x8088f04,B+0x8088f04,0);
}
static void kalloc(Host*h,const U args[4],U ret){
    iomalloc_allocator_result*r=h->r;U heap=args[0],size=args[1],flags=(uint32_t)args[2],stats,start,hash;
    r->size=size;r->flags=flags;
    if(heap&1){
        U view=heap&~UINT64_C(1),vf=get(h,0x8026c88,view+0x48,4);
        heap=vf&0x8000?B+0x79d6988:B+0x7a93b10;if(vf&8)heap=B+0x7ad5e60;r->heap=heap;
        stats=get(h,0x8026cb4,view+8,8);hash=(uint32_t)vf>>16;
        start=get(h,0x8026cbc,view+0x20,2);U fallback=get(h,0x8026cc0,heap+0x16,2);
        if(!start)start=fallback;
        if(!stats)stats=get(h,0x8026cd0,heap,8);
    }else{
        r->heap=heap;hash=get(h,0x8026c78,heap+0x14,2);
        start=get(h,0x8026c7c,heap+0x16,2);stats=get(h,0x8026cd0,heap,8);
    }
    r->stats=stats;
    U id=get(h,0x8026cd4,heap+0x10,1);
    if(id!=2){
        U offset=cpu_offset(h,0x8026ce0,UINT32_C(0xd538d089),0x8026ce4,0x8026ce8);
        if(!get(h,0x8026cf4,stats+offset+0x1c,4)){
            flags|=0x40;start=get(h,0x8026d04,B+0x79d19ee,2);
        }
    }
    r->flags=flags;
    U rounded=flags&0x100?(size+31)&~UINT64_C(31):size;
    if(rounded>0x8000){U a[8]={heap,size,flags,hash,args[3]};callee(h,0x8026e34,0x8026e40,a,31,ret);}
    uint32_t index;
    if(rounded<=16)index=0;
    else if(rounded<=32)index=1;
    else {uint32_t n=(uint32_t)rounded-1,clz=(uint32_t)__builtin_clz(n),shift=(30-clz)&31;
        index=(n>>shift)-(clz<<1)+0x34;}
    U zone=B+0xab60f40+((start+index)&0xffff)*0xc0;r->zone=zone;
    if(!stats)stats=get(h,0x8026d7c,zone+8,8);
    r->stats=stats;zalloc(h,zone,stats,flags,B+0x8026d8c);
}
int iomalloc_allocator_reference(const mapper_bus*bus,U entry,const U arguments[4],U ret,
    service_table_invoke_fn invoke,void*opaque,iomalloc_allocator_result*r){
    memset(r,0,sizeof(*r));if(entry!=B+0x8026c54&&entry!=B+0x8088eb0){r->status=5;r->stop=entry;return 5;}
    Host h={.b=bus,.r=r,.invoke=invoke,.opaque=opaque};if(setjmp(h.escape))return (int)r->status;
    if(entry==B+0x8026c54)kalloc(&h,arguments,ret);
    else zalloc(&h,arguments[0],arguments[1],arguments[2],ret);
    return (int)r->status;
}
int iomalloc_zone_cache_reference(const mapper_bus*bus,U entry,const U arguments[4],U ret,
    service_table_invoke_fn invoke,void*opaque,iomalloc_allocator_result*r){
    if(!r)return 4;
    memset(r,0,sizeof(*r));
    if(entry!=B+0x8088eb0&&entry!=B+0x8026c54){r->status=5;r->stop=entry;return 5;}
    Host h={.b=bus,.r=r,.invoke=invoke,.opaque=opaque,.consume_cache=1};
    if(setjmp(h.escape))return (int)r->status;
    if(!bus||!arguments){r->status=4;r->stop=entry;r->missing=entry;return 4;}
    if(entry==B+0x8088eb0){
        zalloc(&h,arguments[0],arguments[1],arguments[2],ret);
        return (int)r->status;
    }
    kalloc(&h,arguments,ret);
    /* 8026D8C: common small allocation. A page-end element with slack
     * needs page metadata before its final address can be published. */
    r->returned=0;
    U element=r->value2;
    if(!r->value)halt(&h,4,0x8026e38,B+0x8026e38,0);
    U length=(r->flags&0x300)?element:arguments[1];
    U rounded=length<=16?16:(length+15)&~UINT64_C(15);
    if(!((r->value+element)&0x3fff) && element!=rounded)
        halt(&h,4,0x8026dd4,B+0x8026dd4,0);
    if(r->flags&0x100)r->value|=get(&h,0x8026e04,r->zone+0xb4,4);
    r->value2=length;
    r->returned=1;
    r->stop=ret;
    return (int)r->status;
}
static int invoke_allocator(void*opaque,const service_table_call*call,
                            service_table_callee_result*out,unsigned cached){
    iomalloc_allocator_context*c=opaque;
    if(call->target!=B+0x8026c54&&call->target!=B+0x8088eb0){
        if(c->next)return c->next(c->opaque,call,out);
        memset(out,0,sizeof(*out));out->stop=call->target;out->status=4;return 0;
    }
    c->calls++;iomalloc_allocator_result*r=c->result;
    if(cached)
        iomalloc_zone_cache_reference(c->bus,call->target,call->arguments,call->return_pc,c->next,c->opaque,r);
    else
        iomalloc_allocator_reference(c->bus,call->target,call->arguments,call->return_pc,c->next,c->opaque,r);
    c->reads+=r->reads;c->writes+=r->writes;c->actions+=r->actions;
    memset(out,0,sizeof(*out));out->value=r->value;out->stop=r->stop;out->missing=r->missing;
    out->width=r->width;out->status=r->status;out->returned=r->returned;
    return r->status==0&&r->returned;
}
int iomalloc_allocator_invoke(void*opaque,const service_table_call*call,service_table_callee_result*out){
    return invoke_allocator(opaque,call,out,0);
}
int iomalloc_zone_cache_invoke(void*opaque,const service_table_call*call,service_table_callee_result*out){
    return invoke_allocator(opaque,call,out,1);
}
