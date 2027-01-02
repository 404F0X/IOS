#include "driver_handshake.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define B UINT64_C(0xfffffe0000000000)
typedef struct {const mapper_bus*bus;driver_handshake_result*out;service_table_invoke_fn invoke;void*opaque;jmp_buf escape;} Host;
static void halt(Host*h,unsigned status,U pc,U missing,U width)
{h->out->status=status;h->out->stop=B+pc;h->out->missing=missing;h->out->width=width;longjmp(h->escape,1);}
static U get(Host*h,U pc,U address,unsigned width)
{
    U value=0;if(!h->bus->read||!h->bus->read(h->bus->opaque,B+pc,address,width,&value))halt(h,1,pc,address,width);
    h->out->reads++;return width<8?value&((UINT64_C(1)<<(width*8))-1):value;
}
static void put(Host*h,U pc,U address,unsigned width,U value)
{
    if(width<8)value&=(UINT64_C(1)<<(width*8))-1;
    if(!h->bus->write||!h->bus->write(h->bus->opaque,B+pc,address,width,value))halt(h,2,pc,address,width);
    h->out->writes++;
}
static U call(Host*h,U pc,U target,const U*a,unsigned mask,U ret)
{
    service_table_call*c=&h->out->pending;memset(c,0,sizeof(*c));c->pc=B+pc;c->target=B+target;
    c->return_pc=B+ret;c->defined_argument_mask=mask;memcpy(c->arguments,a,8*sizeof(U));
    service_table_callee_result r={.stop=B+target,.status=4};
    if(!h->invoke||!h->invoke(h->opaque,c,&r)||r.status||!r.returned){
        h->out->status=r.status?r.status:4;h->out->stop=r.stop;h->out->missing=r.missing;
        h->out->width=r.width;longjmp(h->escape,1);}
    memset(c,0,sizeof(*c));return r.value;
}
static U typed(Host*h,U pc,U view,U ret)
{U a[8]={B+view};return call(h,pc,0x85eccdc,a,1,ret);}
static U allocate_offset(Host*h,U object,uint32_t requested)
{
    U node=0;uint32_t result=UINT32_MAX;
    if(!requested)return result;
    node=get(h,0x8ea1d68,object,8);if(!node)goto done;
    uint32_t size=(requested+UINT32_C(63))&~UINT32_C(63);
    while(node){
        if(get(h,0x8ea1d78,node+0x10,1)){
            uint32_t available=(uint32_t)get(h,0x8ea1d80,node+0x18,4);
            if(available==size){put(h,0x8ea1da8,node+0x10,1,0);result=(uint32_t)get(h,0x8ea1e10,node+0x14,4);goto done;}
            if(available>size){
                U fresh=typed(h,0x8ea1dbc,0x7c2c830,0x8ea1dc0);if(!fresh)goto done;
                uint32_t old=(uint32_t)get(h,0x8ea1dc4,node+0x14,4);
                put(h,0x8ea1dcc,fresh+0x14,4,old);put(h,0x8ea1dd0,fresh+0x10,1,0);
                put(h,0x8ea1dd4,fresh+0x18,4,size);
                uint32_t off=(uint32_t)get(h,0x8ea1dd8,node+0x14,4);
                available=(uint32_t)get(h,0x8ea1dd8,node+0x18,4);
                put(h,0x8ea1de4,node+0x14,4,off+size);put(h,0x8ea1de4,node+0x18,4,available-size);
                U head=get(h,0x8ea1de8,object,8),previous;
                if(head==node){put(h,0x8ea1e00,object,8,fresh);previous=get(h,0x8ea1e04,node+8,8);}
                else{previous=get(h,0x8ea1df4,node+8,8);put(h,0x8ea1df8,previous,8,fresh);}
                put(h,0x8ea1e08,fresh,8,node);put(h,0x8ea1e08,fresh+8,8,previous);put(h,0x8ea1e0c,node+8,8,fresh);
                result=(uint32_t)get(h,0x8ea1e10,fresh+0x14,4);goto done;
            }
        }
        node=get(h,0x8ea1d90,node,8);
    }
done:
    if(get(h,0x8ea1e14,object+0xc,4)){U a[8]={object};(void)call(h,0x8ea1e20,0x8ea1e38,a,1,0x8ea1e24);}
    return result;
}
static void constructor(Host*h,const U*x)
{
    U object=x[0];put(h,0x8ea1c7c,object+8,4,(uint32_t)x[1]);put(h,0x8ea1c7c,object+0xc,4,(uint32_t)x[2]);
    U node=typed(h,0x8ea1c88,0x7c2c7b0,0x8ea1c8c);
    if(node){put(h,0x8ea1c90,node,8,0);put(h,0x8ea1c90,node+8,8,0);
        put(h,0x8ea1c98,node+0x10,1,1);put(h,0x8ea1c9c,node+0x14,4,0);put(h,0x8ea1c9c,node+0x18,4,(uint32_t)x[1]);}
    put(h,0x8ea1ca0,object,8,node);h->out->value=object;h->out->stop=x[30];h->out->returned=1;
}
static void load32(Host*h,U pc,U source,U a[4])
{for(unsigned i=0;i<4;i++)a[i]=get(h,pc+(i/2)*4,source+i*8,8);}
static void store32(Host*h,U pc,U dest,const U a[4])
{for(unsigned i=0;i<4;i++)put(h,pc+(i/2)*4,dest+i*8,8,a[i]);}
/* Actual forward7FC0A50 path, retaining overlapping head/tail stores. */
static void copy256(Host*h,U dest,U source)
{
    if(dest-source<256)halt(h,4,0x7fc0b2c,source,256);
    U first[4],pending[4],last[4],cursor=(dest+32)&~UINT64_C(31),delta=cursor-dest;
    load32(h,0x7fc0a7c,source,first);source+=delta;load32(h,0x7fc0a8c,source,pending);source+=32;
    store32(h,0x7fc0a9c,dest,first);U previous=256-delta,remaining=previous-64;
    if(previous>64)for(;;){store32(h,0x7fc0aac,cursor,pending);cursor+=32;
        load32(h,0x7fc0ab8,source,pending);source+=32;previous=remaining;remaining-=32;if(previous<=32)break;}
    source+=remaining;load32(h,0x7fc0ad0,source,last);store32(h,0x7fc0ad8,cursor,pending);
    cursor+=remaining;store32(h,0x7fc0ae4,cursor+32,last);
}
static void writer_post(Host*h,const U*x,U o)
{
    U d=x[19];h->out->handshake=o;
    put(h,0x8eccaa4,o+0x6c,8,0);put(h,0x8eccaa4,o+0x74,8,0);
    put(h,0x8eccaac,o+0x68,4,0x40);
    for(unsigned i=0x10;i<0xf0;i+=0x20)for(unsigned j=0;j<32;j+=8)
        put(h,0x8eccab0+((i-16)/32)*4,o+0x6c+i+j,8,0);
    put(h,0x8eccacc,o+0x15c,8,0);put(h,0x8eccacc,o+0x164,8,0);
    U source=get(h,0x8eccad0,d+0x438,8);copy256(h,o+0x6c,source);
    if(get(h,0x8eccae0,d+0xb4,1)&1)halt(h,4,0x8eccae8,0x85cbe00,0);
    U result=0;
    if(!h->bus->action||!h->bus->action(h->bus->opaque,MAPPER_DSB,B+0x8eccb78,14,&result))halt(h,3,0x8eccb78,14,0);
    h->out->actions++;
    U gpio0=get(h,0x8eccb7c,d+0xe8,4),desc=get(h,0x8eccb80,d+0x420,8);
    U dev=get(h,0x8eccb84,desc+0x10,8),host=get(h,0x8eccb88,desc+0x28,8);
    U address=dev+o-host,mmio=get(h,0x8eccb94,d+0x2a0,8);h->out->device_address=address;
    put(h,0x8eccb98,mmio+gpio0,4,(uint32_t)address);
    U gpio1=get(h,0x8eccb9c,d+0xec,4);put(h,0x8eccba4,mmio+gpio1,4,address>>32);
    U gpio7=get(h,0x8eccba8,d+0x104,4);put(h,0x8eccbb4,mmio+gpio7,4,UINT32_C(0xf7fbdff9));
    h->out->value=address;h->out->stop=B+0x8eccbb8;h->out->returned=1;
}
static void writer(Host*h,const U*x,U sp)
{
    U d=x[19],runtime=x[28],extra=x[22];
    U allocator=get(h,0x8ecc9b8,d+0x400,8);
    uint32_t offset=(uint32_t)allocate_offset(h,allocator,0x174);h->out->offset=offset;
    put(h,0x8ecc9c4,d+0x3f8,4,offset);
    if(offset==UINT32_MAX)halt(h,4,0x8ecc9f4,offset,0);
    U command=get(h,0x8ecc9d8,d+0x420,8),host_base=get(h,0x8ecc9dc,command+0x28,8),o=host_base+(int32_t)offset;
    h->out->handshake=o;
    U channel_source=get(h,0x8ecc9e4,d+0xcd,1)?d+0x1d0:get(h,0x8ecc9fc,d+0x418,8)+0x10;
    put(h,0x8ecca08,o,8,get(h,0x8ecca04,channel_source,8));
    U ipc=get(h,0x8ecca0c,d+0x428,8);put(h,0x8ecca14,o+8,8,get(h,0x8ecca10,ipc+0x10,8));
    U length=get(h,0x8ecca18,d+0x348,4);
    put(h,0x8ecca24,o+0x10,8,length);put(h,0x8ecca24,o+0x18,8,(uint32_t)(UINT32_C(0x10000000)-length));
    U extra_address=0;
    if((uint32_t)extra){U desc=get(h,0x8ecca30,x[29]-0xf8,8);extra_address=get(h,0x8ecca34,desc+0x10,8);}
    put(h,0x8ecca44,o+0x20,8,extra_address);put(h,0x8ecca44,o+0x28,8,(uint32_t)extra);
    put(h,0x8ecca4c,o+0x30,4,get(h,0x8ecca48,d+0x430,4));
    put(h,0x8ecca50,o+0x38,8,0);put(h,0x8ecca50,o+0x40,8,0);put(h,0x8ecca54,o+0x48,8,0);
    put(h,0x8ecca5c,o+0x50,8,get(h,0x8ecca58,runtime+4,4));
    put(h,0x8ecca64,o+0x58,8,get(h,0x8ecca60,command+0x10,8));
    put(h,0x8ecca6c,o+0x60,8,get(h,0x8ecca68,command,8));
    (void)get(h,0x8ecca70,runtime+0x78,4);
    U a[8]={B+0x72f7490,get(h,0x8ecca88,B+0x7c26e48,8),0,B+0x7305a2b};
    (void)call(h,0x8ecca98,0x85cbe00,a,15,0x8ecca9c);
    writer_post(h,x,o);(void)sp;
}
int driver_handshake_reference(const mapper_bus*bus,U entry,const U x[31],U sp,
    service_table_invoke_fn invoke,void*opaque,driver_handshake_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    if(!bus||!x){out->status=4;out->stop=entry;return 4;}
    Host state={.bus=bus,.out=out,.invoke=invoke,.opaque=opaque},*h=&state;
    if(setjmp(h->escape))return(int)out->status;
    if(entry==B+0x8ea1c64)constructor(h,x);
    else if(entry==B+0x8ea1d4c){out->value=allocate_offset(h,x[0],(uint32_t)x[1]);out->offset=out->value;out->stop=x[30];out->returned=1;}
    else if(entry==B+0x8ecc9b8)writer(h,x,sp);
    else if(entry==B+0x8ecca9c)writer_post(h,x,x[23]);
    else halt(h,4,entry-B,entry,0);
    return(int)out->status;
}
