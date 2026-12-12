#include "driver_handshake_alloc.h"
#include <string.h>
typedef mapper_word U;
#define B UINT64_C(0xfffffe0000000000)
typedef struct {
    const mapper_bus *bus;
    service_table_invoke_fn external;
    void *opaque;
    driver_handshake_alloc_result *result;
} Connection;
static int strict_forward(Connection*c,const service_table_call*call,
    service_table_callee_result*out){
    if(c->external)return c->external(c->opaque,call,out);
    memset(out,0,sizeof(*out));out->stop=call->target;out->status=4;return 0;
}
static int actual_allocation(void*opaque,const service_table_call*call,
    service_table_callee_result*out){
    return strict_forward(opaque,call,out);
}
static int connect(void*opaque,const service_table_call*call,
    service_table_callee_result*out){
    Connection*c=opaque;
    if(call->target!=B+0x85eccdc)return strict_forward(c,call,out);
    iomalloc_type_result*r=&c->result->typed;c->result->typed_calls++;
    iomalloc_type_reference(c->bus,call->target,call->arguments[0],0,
        call->return_pc,actual_allocation,c,r);
    c->result->reads+=r->reads;c->result->actions+=r->actions;
    memset(out,0,sizeof(*out));out->value=r->value;out->stop=r->stop;
    out->missing=r->missing;out->width=r->width;
    out->status=r->status;out->returned=r->returned;
    return r->status==0&&r->returned;
}
int driver_handshake_alloc_reference(const mapper_bus*bus,U entry,const U registers[31],
    U sp,service_table_invoke_fn invoke,void*opaque,driver_handshake_alloc_result*out){
    memset(out,0,sizeof(*out));Connection c={bus,invoke,opaque,out};
    int status=driver_handshake_reference(bus,entry,registers,sp,connect,&c,&out->driver);
    out->reads+=out->driver.reads;out->actions+=out->driver.actions;
    out->status=(unsigned)status;return status;
}
