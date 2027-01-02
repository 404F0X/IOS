/* Source: IOLib.cpp:1206, kalloc.c:2561/2817 (xnu-10063.141.1).
 * Target lowering, flags masks and exact accesses: 21G93 KC raw words. */
#include "iomalloc_type.h"
#include <string.h>
#include <setjmp.h>
typedef mapper_word U;
#define B UINT64_C(0xfffffe0000000000)
typedef struct {const mapper_bus*b;iomalloc_type_result*r;jmp_buf escape;} Host;
static void stop(Host*h,unsigned status,U pc,U missing,U width){
    h->r->status=status;h->r->stop=B+pc;h->r->missing=missing;h->r->width=width;
    longjmp(h->escape,1);
}
static U read_at(Host*h,U pc,U address,unsigned width){
    U v=0;
    if(!h->b->read||!h->b->read(h->b->opaque,B+pc,address,width,&v))stop(h,1,pc,address,width);
    h->r->reads++;
    return width==8?v:v&((UINT64_C(1)<<(width*8))-1);
}
int iomalloc_type_reference(const mapper_bus*bus,U entry,U view,U flags,U return_pc,
    service_table_invoke_fn invoke,void*opaque,iomalloc_type_result*r){
    memset(r,0,sizeof(*r));r->view=view;
    if(entry!=B+0x85eccdc&&entry!=B+0x8027108){r->status=5;r->stop=entry;return 5;}
    volatile U effective_flags=flags;
    Host h={.b=bus,.r=r};if(setjmp(h.escape))return (int)r->status;
    if(entry==B+0x85eccdc){
        U declaration=read_at(&h,0x85ecce0,view+0x28,4);
        effective_flags=declaration&0x10?4:0x8004;
    }
    U zone=read_at(&h,0x802711c,view,8);r->zone=zone;
    U a[8]={0};service_table_call*c=&r->pending;
    if(zone){
        U stats=read_at(&h,0x8027128,view+8,8);r->stats=stats;
        U thread=0;
        if(!bus->action||!bus->action(bus->opaque,MAPPER_MRS,B+0x802712c,
            UINT32_C(0xd538d08b),&thread))stop(&h,3,0x802712c,UINT32_C(0xd538d08b),8);
        r->actions++;
        U cpu_data=read_at(&h,0x8027130,thread+0x1a0,8);
        U cpu=(U)(uint32_t)(int32_t)(int16_t)read_at(&h,0x8027134,cpu_data,2);
        U offset=cpu<<14; /* UBFIZ X11,X11,#14,#32 after LDRSH. */
        U not_shared=read_at(&h,0x8027140,stats+offset+0x1c,4);
        U selected=zone,af=((uint32_t)effective_flags&7)|UINT32_C(0xd1000);
        if(!not_shared){selected=read_at(&h,0x8027154,view+0x30,8);af|=0x40;}
        r->selected_zone=selected;r->allocation_flags=af;
        a[0]=selected;a[1]=stats;a[2]=af;
        c->pc=B+0x8027160;c->target=B+0x8088eb0;c->defined_argument_mask=7;
        c->return_pc=B+0x8027164;
    }else{
        U size=read_at(&h,0x802716c,view+0x2c,4)&0xffffff;
        U af=((uint32_t)effective_flags&7)|UINT32_C(0xd1000);
        r->allocation_size=size;r->allocation_flags=af;
        a[0]=B+0x7a93b10;a[1]=size;a[2]=af;a[3]=0;
        c->pc=B+0x802718c;c->target=B+0x8026c54;c->defined_argument_mask=15;
        c->return_pc=B+0x8027190;
    }
    memcpy(c->arguments,a,sizeof(a));
    service_table_callee_result out={.stop=c->target,.status=4};
    if(!invoke||!invoke(opaque,c,&out)||out.status||!out.returned){
        r->status=out.status?out.status:4;r->stop=out.stop;r->missing=out.missing;
        r->width=out.width;return (int)r->status;
    }
    r->value=out.value;r->stop=return_pc;r->returned=1;
    memset(c,0,sizeof(*c));return 0;
}
