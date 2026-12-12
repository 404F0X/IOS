#include "abort_finish.h"
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(x))
typedef struct {
    const mapper_bus*b;upl_abort_finish_result*r;
    service_table_invoke_fn invoke;void*opaque;jmp_buf escape;
} Finish;
static void stop(Finish*s,unsigned status,U pc,U missing,U width)
{s->r->status=status;s->r->stop=pc;s->r->missing=missing;s->r->width=width;longjmp(s->escape,1);}
static U get(Finish*s,U pc,U a,unsigned n)
{
    U v=0;if(!s->b||!s->b->read||!s->b->read(s->b->opaque,pc,a,n,&v))stop(s,1,pc,a,n);
    s->r->reads++;return n==8?v:v&((UINT64_C(1)<<(n*8))-1);
}
static void put(Finish*s,U pc,U a,unsigned n,U v)
{
    if(n<8)v&=(UINT64_C(1)<<(n*8))-1;
    if(!s->b||!s->b->write||!s->b->write(s->b->opaque,pc,a,n,v))stop(s,2,pc,a,n);
    s->r->writes++;
}
static void call(Finish*s,U pc,U target,const U a[8],U mask,U ret)
{
    service_table_call*c=&s->r->pending;
    *c=(service_table_call){.pc=pc,.target=target,.defined_argument_mask=mask,.return_pc=ret};
    memcpy(c->arguments,a,sizeof(c->arguments));
    service_table_callee_result r={.status=4,.stop=target,.missing=target};
    if(s->invoke)s->invoke(s->opaque,c,&r);
    if(r.status||!r.returned)stop(s,r.status?r.status:4,r.stop,r.missing,r.width);
    memset(c,0,sizeof(*c));
}
static void tail(Finish*s,const U r[31],U sp)
{
    upl_abort_finish_result*out=s->r;
    U upl=r[25],object=r[28],shadow=r[21];out->upl=upl;out->object=object;out->shadow=shadow;
    uint32_t flags=(uint32_t)get(s,K(0x81003bc),upl+0x18,4);
    U empty=get(s,K(0x81003c0),sp+0x30,8);
    out->offset=get(s,K(0x81003c4),sp+0x4c,4);
    U vector=get(s,K(0x81003c8),sp+0x3c,4);out->vector=vector;
    unsigned occupied=0;
    if(!(flags&0x40)){
        if(flags&0x100){
            uint32_t offset=(uint32_t)get(s,K(0x81003fc),upl+0x20,4);
            uint32_t size=(uint32_t)get(s,K(0x8100404),upl+0x28,4);
            uint32_t span=((offset+size+0x3fff)&UINT32_C(0xffffc000))-(offset&UINT32_C(0xffffc000));
            if(span){
                U bitmap=get(s,K(0x8100420),upl+0x88,8),first=get(s,K(0x8100424),bitmap,8);
                if(first)occupied=1;
                else{
                    U words=((span>>14)+0x3f)>>6,index=0;
                    while(index!=words-1){
                        U value=get(s,K(0x8100448),bitmap+8+index*8,8);index++;
                        if(value){occupied=index<words;break;}
                    }
                }
            }
        }else{
            U map_object=get(s,K(0x81003d4),upl+0x38,8);
            uint32_t packed=(uint32_t)get(s,K(0x81003d8),map_object,4);U head;
            if(packed&UINT32_C(0x80000000)){
                U base=get(s,K(0x8100468),K(0x79d68f8),8);
                head=base+(U)(packed&UINT32_C(0x7fffffff))*0x30;
            }else head=packed?(K(0)|((U)packed<<6)):0;
            occupied=map_object!=head;
        }
    }
    out->occupied=occupied;
    if(!occupied){
        if((flags&0x10)||(vector&1)){
            put(s,K(0x8100490),empty,4,1);out->empty_published=1;
        }
        if(object==shadow&&!(get(s,K(0x810049c),upl+0x19,1)&0x20)){
            uint32_t activity=(uint32_t)get(s,K(0x81004a4),object+0x78,4);
            if(!activity){
                /* The target asserts that UPL creation retained an activity
                 * reference. Preserve its actual panic argument writes. */
                put(s,K(0x81006b4),sp+8,8,K(0x70567c5));
                put(s,K(0x81006b4),sp+16,8,0x220b);
                put(s,K(0x81006b8),sp,8,object);
                U a[8]={K(0x7056797)};
                call(s,K(0x81006c4),K(0x872d078),a,1,K(0x81006c8));
                stop(s,4,K(0x81006c8),K(0x81006c8),0);
            }
            activity--;put(s,K(0x81004b0),object+0x78,4,activity);
            U paging=get(s,K(0x81004b4),object+0x74,2);
            if(!paging&&!activity){
                U state=get(s,K(0x81004c0),object+0x7c,4);
                if(state&4){
                    U a[8]={object+2,0,0};call(s,K(0x81004d4),K(0x8047c54),a,7,K(0x81004d8));
                    state=get(s,K(0x81004d8),object+0x7c,4);
                }
                put(s,K(0x81004e0),object+0x7c,4,state&~UINT64_C(4));
            }
            U a[8]={object,0,1};call(s,K(0x81004f0),K(0x80e8418),a,7,K(0x81004f4));
        }
    }
    U a[8]={shadow+8};call(s,K(0x81004f8),K(0x802e72c),a,1,K(0x81004fc));
    if(object!=shadow){U b[8]={object+8};call(s,K(0x8100508),K(0x802e72c),b,1,K(0x810050c));}
    out->stop=K(0x810050c);out->reached_boundary=1;
}
int upl_abort_finish_reference(const mapper_bus*bus,U entry,const U input[31],U sp,
    service_table_invoke_fn invoke,void*opaque,upl_abort_finish_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));Finish*s=calloc(1,sizeof(*s));
    if(!s){out->status=4;out->stop=entry;return 4;}
    s->b=bus;s->r=out;s->invoke=invoke;s->opaque=opaque;
    if(!setjmp(s->escape)){
        if(!input)stop(s,4,entry,0,0);
        U r[31];memcpy(r,input,sizeof(r));
        if(entry==K(0x81000f0)){
            upl_abort_range_reference(bus,entry,r,sp,invoke,opaque,&out->page);
            upl_abort_range_result*p=&out->page;out->reads=p->reads;out->writes=p->writes;
            if(p->status||!p->reached_boundary){
                out->pending=p->pending;stop(s,p->status?p->status:4,p->stop,p->missing,p->width);
            }
            r[19]=p->offset;r[20]=p->work;r[26]=p->work_count;
            r[24]+=0x4000;
            if(r[24]<r[22])stop(s,4,K(0x8100048),K(0x8100048),0);
            if((uint32_t)r[26]){
                U start=get(s,K(0x81003a4),sp+0x50,8);
                U a[8]={r[21],0,start,(uint32_t)r[26]};
                call(s,K(0x81003b0),K(0x811097c),a,15,K(0x81003b4));
                stop(s,4,K(0x81003b4),K(0x81003b4),0);
            }
        }else if(entry!=K(0x81003bc))stop(s,4,entry,entry,0);
        tail(s,r,sp);
    }
    free(s);return(int)out->status;
}
