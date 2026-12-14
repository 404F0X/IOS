/* The next ordinary main descriptor, composed from the live linked services. */
#include "sptm_io_next_owner.h"
#include "sptm_io_owner.h"
#include "sptm_io_owner_publish.h"
#include "sptm_cpu_page_allocate.h"
#include <string.h>
typedef mapper_word U;

static int map_result(sptm_io_ranges_result *out,
    const sptm_entry_slot_cpu_map_result *child) {
    out->reads+=child->reads;out->writes+=child->writes;out->actions+=child->actions;
    out->stop=child->stop;out->missing=child->missing;out->width=child->width;
    out->status=child->status;
    return (int)out->status;
}
static int unsupported(sptm_io_ranges_result *r) {
    r->status=4;r->missing=r->stop;return 4;
}
int vm_sptm_io_next_owner_reference(const mapper_bus *bus,U base,
    const sptm_boot_allocate_state *input,sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out) {
    if(!result||!out)return 4;
    memset(result,0,sizeof(*result));
    if(input)*out=*input;else memset(out,0,sizeof(*out));
    if(!bus||!input){result->stop=base+UINT64_C(0x8a3f8);return unsupported(result);}

    /* 8A3F8 ADR X1,S+5B670;8A3FC NOP;8A400 MOV W0,2;
     * 8A404 BL8E4C0. These instructions preserve SP/NZCV and other GPRs. */
    out->x[1]=base+UINT64_C(0x5b670);
    out->x[0]=2;
    out->x[30]=base+UINT64_C(0x8a408);
    out->known_mask|=(UINT64_C(1)<<30)|3;
    sptm_boot_allocate_state state;
    sptm_entry_slot_cpu_map_result owner;
    vm_sptm_io_owner_reference(bus,base,base+UINT64_C(0x8e4c0),out,
        base+UINT64_C(0x87334),&owner,&state);
    *out=state;
    if(map_result(result,&owner))return (int)result->status;
    if(result->stop!=base+UINT64_C(0x87334))return unsupported(result);

    sptm_boot_allocate_result allocation;
    vm_sptm_cpu_page_allocate(bus,base,out,&allocation,&state);
    *out=state;
    result->reads+=allocation.reads;result->writes+=allocation.writes;
    result->actions+=allocation.actions;result->pending=allocation.pending;
    result->value=allocation.value;result->stop=allocation.stop;
    result->missing=allocation.missing;result->width=allocation.width;
    result->status=allocation.status;
    if(result->status)return (int)result->status;
    if(!allocation.returned||result->stop!=base+UINT64_C(0x8d6cc))return unsupported(result);

    vm_sptm_io_owner_publish_reference(bus,base,base+UINT64_C(0x8d6cc),out,
        base+UINT64_C(0x8e56c),&owner,&state);
    *out=state;
    if(map_result(result,&owner))return (int)result->status;
    if(result->stop!=base+UINT64_C(0x8e56c))return unsupported(result);
    result->value=out->x[0];
    return 0;
}
