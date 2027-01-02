/* Readable reconstruction: SPTM UUID d7b130b0-aa5f-3650-9f39-44c9a423826e,
 * 61008..610b4. CPU bank projection, VA regime and order inventory are inputs.
 */
#include "dispatch.h"
#define S UINT64_C(0xfffffff027000000)

int sptm_prepare_panic_dispatch(PanicServices *p, PanicDispatch *s)
{
    uint64_t ignored, cpu, stack, flags, record, sp0, owner, observed, lr, selected;
    int stop;
#define READ(pc,address,width,out) do { \
    stop=p->read(p->context,S+(pc),(address),(width),&(out));if(stop)return stop; \
} while(0)
#define WRITE(pc,address,width,value) do { \
    stop=p->write(p->context,S+(pc),(address),(width),(value));if(stop)return stop; \
} while(0)
#define ARCH(pc,word,a,b,out) do { \
    stop=p->arch(p->context,S+(pc),(word),(a),(b),&(out));if(stop)return stop; \
} while(0)
    ARCH(0x61008,0xd5034fdf,0,0,ignored);
    ARCH(0x6100c,0xd50041bf,s->sp,0,stack);
    s->sp=stack;
    ARCH(0x61010,0xd53efb28,0,0,cpu);
    READ(0x61018,cpu+0x428,8,stack);
    ARCH(0x6101c,0x9100013f,stack,0,s->sp);
    ARCH(0x61020,0xdac143fe,s->lr,0,lr);
    s->lr=lr;
    READ(0x61028,S+0x9c014,2,flags);
    record=(flags&0x8000)?cpu+0x930:S+0xa4ec8;
    WRITE(0x61040,record,8,s->fp);
    WRITE(0x61040,record+8,8,lr);
    ARCH(0x61044,0xd538410a,0,0,sp0);
    WRITE(0x6104c,record+0x10,8,sp0);
    WRITE(0x6104c,record+0x18,8,lr-4);
    WRITE(0x61054,record+0x20,8,s->message);
    s->record=record;
    stack=s->sp-16;
    WRITE(0x61058,stack,8,s->fp);
    WRITE(0x61058,stack+8,8,lr);
    ARCH(0x61058,0xa9bf7bfd,stack,0,s->sp);
    s->fp=s->sp;
    ARCH(0x61064,0xd53efb29,0,0,cpu);
    READ(0x61068,cpu+0xdc8,2,owner);
    ARCH(0x61074,0x48a87d49,UINT64_C(0x8000)|(owner<<32),S+0x9c014,observed);
    selected=(observed==owner || observed==0x8000);
    if(selected) { ARCH(0x61098,0xd5033bbf,0,0,ignored); }
    s->event=selected?9:11;
    s->dispatch_lr=S+0x610b4;
    s->dispatch_pc=S+0x8e918;
    s->lr=s->dispatch_lr;
    return 0;
#undef READ
#undef WRITE
#undef ARCH
}
