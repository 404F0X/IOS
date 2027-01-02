#include "driver_handshake_allocator.h"
#include <string.h>
int driver_handshake_allocator_reference(const mapper_bus*bus,mapper_word entry,
    const mapper_word registers[31],mapper_word sp,service_table_invoke_fn invoke,
    void*opaque,driver_handshake_allocator_result*out){
    memset(out,0,sizeof(*out));
    iomalloc_allocator_context context={.bus=bus,.next=invoke,.opaque=opaque,
        .result=&out->allocator};
    int status=driver_handshake_alloc_reference(bus,entry,registers,sp,
        iomalloc_allocator_invoke,&context,&out->connected);
    out->reads=out->connected.reads+context.reads;
    out->writes=out->connected.driver.writes+context.writes;
    out->actions=out->connected.actions+context.actions;
    out->allocator_calls=context.calls;out->status=(unsigned)status;
    return status;
}
