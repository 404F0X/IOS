#include "abort_range.h"
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(x))
typedef struct {
    const mapper_bus*b;upl_abort_range_result*r;
    service_table_invoke_fn invoke;void*opaque;jmp_buf escape;
} Abort;
static void halt(Abort*s,unsigned status,U pc,U missing,U width)
{s->r->status=status;s->r->stop=pc;s->r->missing=missing;s->r->width=width;longjmp(s->escape,1);}
static U get(Abort*s,U pc,U a,unsigned n)
{
    U v=0;if(!s->b||!s->b->read||!s->b->read(s->b->opaque,pc,a,n,&v))halt(s,1,pc,a,n);
    s->r->reads++;return n==8?v:v&((UINT64_C(1)<<(n*8))-1);
}
static void put(Abort*s,U pc,U a,unsigned n,U v)
{
    if(n<8)v&=(UINT64_C(1)<<(n*8))-1;
    if(!s->b||!s->b->write||!s->b->write(s->b->opaque,pc,a,n,v))halt(s,2,pc,a,n);
    s->r->writes++;
}
static void call(Abort*s,U pc,U target,const U a[8],U mask,U ret)
{
    service_table_call*c=&s->r->pending;
    *c=(service_table_call){.pc=pc,.target=target,.defined_argument_mask=mask,.return_pc=ret};
    memcpy(c->arguments,a,sizeof(c->arguments));
    service_table_callee_result r={.status=4,.stop=target,.missing=target};
    if(s->invoke)s->invoke(s->opaque,c,&r);
    if(r.status||!r.returned)halt(s,r.status?r.status:4,r.stop,r.missing,r.width);
    memset(c,0,sizeof(*c));
}
static void prefix(Abort*s,const U r[31])
{
    U upl=r[0],empty=r[4];s->r->upl=upl;
    put(s,K(0x80ffd7c),empty,4,0);
    if(!upl){s->r->value=4;s->r->returned=1;s->r->stop=r[30];return;}
    if(!((uint32_t)r[3]&0x10)){
        U flags=get(s,K(0x80ffd98),upl+0x18,4);
        if(flags&0x200){
            U a[8]={upl,r[1],r[2],0x200,0,0,empty};
            call(s,K(0x80ffdd8),K(0x80fe5b0),a,127,r[30]);
            /* A real returned tail call is outside this dependency prefix. */
            halt(s,4,r[30],r[30],0);
        }
    }
    (void)get(s,K(0x80ffdec),K(0xab35440),4);
    U a[8]={K(0x7ad7d60),5};
    call(s,K(0x80ffdfc),K(0x80275fc),a,3,K(0x80ffe00));
    halt(s,4,K(0x80ffe00),K(0x80ffe00),0);
}
static void page(Abort*s,const U r[31],U sp)
{
    upl_abort_range_result*out=s->r;
    U upl=r[25],p=r[27],work=r[20];uint32_t mask,flags,error,pf;
    out->upl=upl;out->page=p;out->work=work;out->offset=r[19];out->work_count=(uint32_t)r[26];
    flags=(uint32_t)get(s,K(0x81000f0),upl+0x18,4);
    if((flags&0x2000)||!p)goto no_page;
    pf=(uint32_t)get(s,K(0x81000fc),p+0x2c,4);
    if(pf&0x400){
        uint32_t original=pf,must_free=1;
        error=(uint32_t)get(s,K(0x8100198),sp+0x5c,4);
        if(error&4){pf=(original&UINT32_C(0xfffcf3ff))|0x20800;must_free=0;}
        if(error&2){pf=(original&UINT32_C(0xfffcffff))|0x20000;must_free=0;}
        if(error&1){pf=(original&UINT32_C(0xfffcfbff))|0x30000;must_free=0;}
        uint32_t final=pf&~UINT32_C(0x2000);
        put(s,K(0x81001e4),p+0x2c,4,final);
        if((pf&0x8001)==0x8000){
            U old=get(s,K(0x81001f8),work+8,4);
            put(s,K(0x8100200),work+8,4,old|1);
            final=(uint32_t)get(s,K(0x8100204),p+0x2c,4);
        }
        put(s,K(0x8100210),p+0x2c,4,final&~UINT32_C(0x8000));
        mask=(uint32_t)get(s,K(0x8100214),work+8,4);
        mask|=(must_free||(!r[23]&&(pf&0x20)))?0x304:0x308;
        goto publish;
    }
    if(get(s,K(0x8100104),p+0x26,1)&0x80){
        mask=(uint32_t)get(s,K(0x8100234),work+8,4);
        put(s,K(0x810023c),work+8,4,mask|0x80);
        flags=(uint32_t)get(s,K(0x8100240),upl+0x18,4);
    }
    if(flags&0x400){
        mask=(uint32_t)get(s,K(0x8100248),work+8,4);
        put(s,K(0x8100250),work+8,4,mask|0x200);
        pf=(uint32_t)get(s,K(0x8100254),p+0x2c,4);
    }else pf=(uint32_t)get(s,K(0x8100110),p+0x2c,4);
    if(pf&0x8000){
        mask=(uint32_t)get(s,K(0x8100118),work+8,4);
        put(s,K(0x810012c),work+8,4,mask|((pf&1)?0x200:1));
        pf=(uint32_t)get(s,K(0x8100130),p+0x2c,4);
        pf&=~UINT32_C(0x8000);
    }
    put(s,K(0x8100140),p+0x2c,4,pf&UINT32_C(0xffffddff));
    error=(uint32_t)get(s,K(0x8100144),sp+0x5c,4);
    if(error&0x10){
        U first=get(s,K(0x8100264),K(0x79d88e0),8),ppn;
        if(first>p)ppn=get(s,K(0x8100330),p+0x30,4);
        else{
            U end=get(s,K(0x8100274),K(0xab81af0),8);
            if(end<=p)ppn=get(s,K(0x8100330),p+0x30,4);
            else{
                U bias=get(s,K(0x810028c),K(0xab81af8),4);
                ppn=(uint32_t)((uint32_t)((p-first)>>4)*UINT32_C(0xaaaaaaab)+(uint32_t)bias);
            }
        }
        U a[8]={ppn};call(s,K(0x8100334),K(0x8146c50),a,1,K(0x8100338));
        mask=(uint32_t)get(s,K(0x8100338),work+8,4)|4;goto publish;
    }
    mask=(uint32_t)get(s,K(0x810014c),work+8,4);
    if(!(mask&1)){
        error=(uint32_t)get(s,K(0x8100154),sp+0x5c,4);
        if(error&0x80)mask|=0x40;
        else{
            U state=get(s,K(0x810015c),p+0x26,2)&15;
            if(!get(s,K(0x810016c),K(0xab81800)+state,1))mask|=0x10;
        }
    }
    mask|=0x100;
publish:
    put(s,K(0x810034c),work+8,4,mask);
    out->offset+=0x4000;
    goto dispatch;
no_page:
    mask=(uint32_t)get(s,K(0x81002bc),work+8,4);out->offset+=0x4000;
    if(!mask)goto next;
dispatch:
    out->mask=mask;
    if(mask&UINT32_C(0xfffffcff)){
        pf=(uint32_t)get(s,K(0x81002d0),p+0x2c,4);
        if(!(pf&1)){
            put(s,K(0x81002dc),p+0x2c,4,pf|1);
            mask=(uint32_t)get(s,K(0x81002e0),work+8,4);
            if(!(mask&4)){mask|=0x300;put(s,K(0x81002ec),work+8,4,mask);}
        }
        put(s,K(0x81002f0),work,8,p);out->work=work+0x10;
        out->work_count=(uint32_t)(out->work_count+1);
        U limit=get(s,K(0x81002f8),sp+0x58,4);out->mask=mask;
        if((int32_t)out->work_count>=(int32_t)limit){
            U start=get(s,K(0x810030c),sp+0x50,8);out->work=start;
            U a[8]={r[21],0,start,out->work_count};
            call(s,K(0x8100318),K(0x811097c),a,15,K(0x810031c));
            halt(s,4,K(0x810031c),K(0x810031c),0);
        }
    }else{
        if(mask&0x200){
            pf=(uint32_t)get(s,K(0x8100360),p+0x2c,4);
            put(s,K(0x8100368),p+0x2c,4,pf&~UINT32_C(1));
            mask=(uint32_t)get(s,K(0x810036c),work+8,4);
        }
        if(mask&0x100){
            pf=(uint32_t)get(s,K(0x8100374),p+0x2c,4);
            if(pf&2){
                put(s,K(0x8100380),p+0x2c,4,pf&~UINT32_C(2));
                U a[8]={p,0,0};call(s,K(0x8100390),K(0x8047c54),a,7,K(0x8100394));
            }
        }
    }
next:
    out->stop=K(0x810003c);out->reached_boundary=1;
}
int upl_abort_range_reference(const mapper_bus*bus,U entry,const U r[31],U sp,
    service_table_invoke_fn invoke,void*opaque,upl_abort_range_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));Abort*s=calloc(1,sizeof(*s));
    if(!s){out->status=4;out->stop=entry;return 4;}
    s->b=bus;s->r=out;s->invoke=invoke;s->opaque=opaque;
    if(!setjmp(s->escape)){
        if(!r)halt(s,4,entry,0,0);
        if(entry==K(0x80ffd54))prefix(s,r);
        else if(entry==K(0x81000f0))page(s,r,sp);
        else halt(s,4,entry,entry,0);
    }
    free(s);return(int)out->status;
}
typedef struct {
    const mapper_bus*bus;U sp;service_table_invoke_fn next;void*opaque;upl_error_abort_result*out;
} Link;
static int abort_invoke(void*opaque,const service_table_call*c,service_table_callee_result*out)
{
    Link*l=opaque;
    if(c->target!=K(0x80ffd54)){
        if(l->next)return l->next(l->opaque,c,out);
        *out=(service_table_callee_result){.status=4,.stop=c->target,.missing=c->target};return 0;
    }
    U r[31]={0};memcpy(r,c->arguments,sizeof(c->arguments));r[30]=c->return_pc;
    l->out->abort_entered=1;upl_abort_range_result*a=&l->out->abort;
    upl_abort_range_reference(l->bus,c->target,r,l->sp,l->next,l->opaque,a);
    *out=(service_table_callee_result){.value=a->value,.stop=a->stop,.missing=a->missing,
        .width=a->width,.status=a->status,.returned=a->returned};
    return !a->status&&a->returned;
}
int upl_error_abort_reference(const mapper_bus*bus,const U r[31],U sp,
    service_table_invoke_fn invoke,void*opaque,upl_error_abort_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));Link link={bus,sp,invoke,opaque,out};
    int status=upl_error_completion_reference(bus,r,sp,abort_invoke,&link,&out->caller);
    out->reads=out->caller.reads+out->abort.reads;
    out->writes=out->caller.writes+out->abort.writes;out->actions=out->abort.actions;
    return status;
}
