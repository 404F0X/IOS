#include "mmu_runtime_gpio.h"
#include "mmu_runtime_object_registry.h"
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
typedef mapper_word U;
typedef struct {const mapper_bus *bus;gpio_result *out;jmp_buf escape;} GPIO;
static void gpio_halt(GPIO *g,unsigned status,U pc,U missing,U width)
{
    g->out->status=status;g->out->stop=pc;g->out->missing=missing;g->out->width=width;
    longjmp(g->escape,1);
}
static U gpio_read(GPIO *g,U pc,U address)
{
    U value=0;
    if(!g->bus||!g->bus->read||!g->bus->read(g->bus->opaque,pc,address,8,&value))gpio_halt(g,1,pc,address,8);
    g->out->reads++;return value;
}
static void gpio_write(GPIO *g,U pc,U address,U value)
{
    if(!g->bus||!g->bus->write||!g->bus->write(g->bus->opaque,pc,address,8,value))gpio_halt(g,2,pc,address,8);
    g->out->writes++;
}
static void gpio_callee(GPIO *g,const object_registry_result *callee)
{
    g->out->reads+=callee->reads;g->out->writes+=callee->writes;
    g->out->allocations+=callee->allocations;g->out->daif=callee->daif;
    if(callee->status||!callee->returned)
        gpio_halt(g,callee->status?callee->status:4,callee->stop,callee->missing,callee->width);
    g->out->value=callee->value;
}
int runtime_gpio_initialize(const mapper_bus *bus,U config,U daif,gpio_result *out)
{
    memset(out,0,sizeof(*out));out->config=config;out->daif=daif;
    GPIO *g=calloc(1,sizeof(*g));if(!g){out->status=4;out->stop=0x7c34;return 4;}
    g->bus=bus;g->out=out;
    if(!setjmp(g->escape)){
        /*7C3C's private caller-stack STP is outside this function ABI. */
        gpio_write(g,0x7c40,config+0xc0,0x80);
        U q1low=gpio_read(g,0x7c50,0xb0150),q1high=gpio_read(g,0x7c50,0xb0158);
        gpio_write(g,0x7c64,config+0x190,0x1c200);
        gpio_write(g,0x7c68,config+0x180,0x16e3600);gpio_write(g,0x7c68,config+0x188,0x16e3600);
        gpio_write(g,0x7c74,config+0xd0,q1low);gpio_write(g,0x7c74,config+0xd8,q1high);
        gpio_write(g,0x7c74,config+0xe0,0x600);gpio_write(g,0x7c74,config+0xe8,0x600);
        U q0low=gpio_read(g,0x7c78,0xb0160),q0high=gpio_read(g,0x7c78,0xb0168);
        gpio_write(g,0x7c84,config+0x298,0x1b3d4440);
        gpio_write(g,0x7c88,config+0xf0,q0low);gpio_write(g,0x7c88,config+0xf8,q0high);
        object_registry_result callee;
        (void)runtime_object_registry_allocate(bus,0x940b4,0x50,0x7c90,out->daif,1,&callee);
        gpio_callee(g,&callee);U allocated=out->value;
        U arguments[4]={allocated,0xb46ce,config,8};
        (void)runtime_object_registry_reference(bus,0x2205c,arguments,0x8884,out->daif,1,NULL,NULL,&callee);
        gpio_callee(g,&callee);
        /*8874's derived wrapper overrides both base vptr stages. */
        gpio_write(g,0x888c,out->value,0xd41b0);
        gpio_write(g,0x88a0,out->value+0x48,UINT64_C(0x501880020));
        gpio_write(g,0x7ca0,config+0x140,out->value);
        out->returned=1;out->stop=0x7ca4;
    }
    free(g);return out->status;
}
