#include "error_completion.h"
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(x))
typedef struct {
    const mapper_bus*bus;upl_error_completion_result*out;
    service_table_invoke_fn invoke;void*opaque;jmp_buf escape;
} Finish;
static void stop(Finish*s,unsigned status,U pc,U missing,U width)
{s->out->status=status;s->out->stop=pc;s->out->missing=missing;s->out->width=width;longjmp(s->escape,1);}
static U get(Finish*s,U pc,U address,unsigned width)
{
    U value=0;
    if(!s->bus||!s->bus->read||!s->bus->read(s->bus->opaque,pc,address,width,&value))stop(s,1,pc,address,width);
    s->out->reads++;return width<8?value&((UINT64_C(1)<<(width*8))-1):value;
}
static void put(Finish*s,U pc,U address,unsigned width,U value)
{
    if(width<8)value&=(UINT64_C(1)<<(width*8))-1;
    if(!s->bus||!s->bus->write||!s->bus->write(s->bus->opaque,pc,address,width,value))stop(s,2,pc,address,width);
    s->out->writes++;
}
static void call(Finish*s,U pc,U target,const U args[8],U mask)
{
    service_table_call*c=&s->out->pending;
    *c=(service_table_call){.pc=pc,.target=target,.defined_argument_mask=mask,.return_pc=pc+4};
    memcpy(c->arguments,args,sizeof(c->arguments));
    service_table_callee_result r={.status=4,.stop=target,.missing=target};
    if(s->invoke)s->invoke(s->opaque,c,&r);
    if(r.status||!r.returned)stop(s,r.status?r.status:4,r.stop,r.missing,r.width);
    memset(c,0,sizeof(*c));
}
int upl_error_completion_reference(const mapper_bus*bus,const U r[31],U sp,
    service_table_invoke_fn invoke,void*opaque,upl_error_completion_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));Finish*s=calloc(1,sizeof(*s));
    if(!s){out->status=4;out->stop=K(0x818f780);return 4;}
    s->bus=bus;s->out=out;s->invoke=invoke;s->opaque=opaque;
    if(!setjmp(s->escape)){
        if(!r)stop(s,4,K(0x818f780),0,0);
        uint32_t flags=(uint32_t)r[24],error=(uint32_t)r[25];
        U real_buffer=r[19];out->error=error;
        if(flags&UINT32_C(0x40000000)){
            uint32_t offset=(uint32_t)r[21]&UINT32_C(0xffffc000);
            uint32_t size=(((uint32_t)r[21]&0x3fff)+(uint32_t)r[23]+0x3fff)&UINT32_C(0xffffc000);
            U upl;out->offset=offset;out->size=size;
            if(!error){
                U policy=((flags&0x21)==0x21?5:1)|((flags>>18)&8);
                out->policy=policy;upl=get(s,K(0x818f7f4),sp+0x50,8);out->upl=upl;
                U a[8]={upl,offset,size,policy};call(s,K(0x818f7f8),K(0x84b03dc),a,15);
                /* The successful no-buffer arm rejoins the caller's earlier
                 * loop, outside this interior implementation. */
                if(!real_buffer)stop(s,4,K(0x818f53c),K(0x818f53c),0);
            }else{
                upl=get(s,K(0x818f79c),sp+0x50,8);out->upl=upl;
                U context=get(s,K(0x818f7a0),upl+0x50,8);out->context=context;
                if(context)put(s,K(0x818f7a8),context+0x10,4,error);
                if((flags&0x10020)==0x10020){
                    put(s,K(0x818f7c0),sp+0x70,4,0);
                    U object=get(s,K(0x818f7c4),upl+0x40,8);
                    U pages=object?get(s,K(0x818f7cc),object+0x28,8):upl+0x90;
                    out->policy=0x11;
                    U a[8]={upl,offset,size,0x11,pages,0x1000,sp+0x70};
                    call(s,K(0x818f878),K(0x80fe5b0),a,127);
                    if(get(s,K(0x818f87c),sp+0x70,4)){
                        U release[8]={upl};call(s,K(0x818f888),K(0x80f96a8),release,1);
                    }
                }else{
                    U policy=0x28;
                    if(!(flags&0x10000)){
                        unsigned keep=!(flags&1)&&error!=6;
                        if(!(flags&1)&&error==6){
                            U vnode=get(s,K(0x818f814),sp+0x40,8);
                            keep=(unsigned)get(s,K(0x818f818),vnode+0x56,1)&1;
                        }
                        if(!keep)policy=(flags&0x81)==0x81?0x2c:0x38;
                    }
                    out->policy=policy;put(s,K(0x818f840),sp+0x70,4,0);
                    U a[8]={upl,offset,size,policy,sp+0x70};
                    call(s,K(0x818f84c),K(0x80ffd54),a,31);
                    if(get(s,K(0x818f850),sp+0x70,4)){
                        U release[8]={upl};call(s,K(0x818f888),K(0x80f96a8),release,1);
                    }
                }
            }
        }
        if(real_buffer){
            if(error){
                U flags=get(s,K(0x818f894),real_buffer+0x4c,4);
                put(s,K(0x818f89c),real_buffer+0x4c,4,flags|0x80000);
                put(s,K(0x818f8a0),real_buffer+0x54,4,error);
            }
            put(s,K(0x818f8a4),real_buffer+0x60,4,r[28]);
            U a[8]={real_buffer};call(s,K(0x818f8ac),K(0x81837a4),a,1);
        }
        out->value=r[25];out->stop=K(0x818f8b4);out->completed=1;
    }
    free(s);return(int)out->status;
}
