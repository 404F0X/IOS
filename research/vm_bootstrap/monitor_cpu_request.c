/* The first register-CPU request on the current firmware projection. */
#include "monitor_cpu_request.h"

#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {
    vm_monitor_cpu_request_result *result;
    mapper_action_fn action;
    void *opaque;
    uint64_t top;
} request_bus;

static int write_slot(void *ctx,uint64_t pc,uint64_t a,unsigned n,uint64_t v,uint64_t origin) {
    request_bus *bus=ctx;
    vm_monitor_cpu_request_result *r=bus->result;
    if (origin || n!=8 || (a&7) || a<bus->top-48 || a>=bus->top || r->count>=6) return 0;
    r->spills[r->count++]=(vm_monitor_cpu_spill){pc,a,v};
    return 1;
}

static int read_slot(void *ctx,uint64_t pc,uint64_t a,unsigned n,uint64_t *v,uint64_t *origin) {
    (void)pc;
    request_bus *bus=ctx;
    vm_monitor_cpu_request_result *r=bus->result;
    if (n!=8) return 0;
    for (unsigned i=r->count;i>0;--i) {
        if (r->spills[i-1].address==a) {
            *v=r->spills[i-1].value;*origin=0;
            return 1;
        }
    }
    return 0;
}

static int processor(void *ctx,unsigned kind,uint64_t pc,uint64_t operand,uint64_t *out) {
    request_bus *bus=ctx;
    return bus->action(bus->opaque,kind,pc,operand,out);
}

int vm_monitor_cpu_request(const vm_monitor_registration_result *r,mapper_action_fn action,void *ctx,
                           vm_monitor_cpu_request_result *out) {
    if (!out) return -1;
    *out=(vm_monitor_cpu_request_result){.status=-1};
    if (!r || r->status || r->stop!=K(815b890) || !r->first.registration_pending ||
        r->first.status || r->sp<48 || (r->sp&15) || !action) return -1;
    pmap_bootstrap_dt_state input={0},final;
    for (unsigned i=0;i<31;++i) input.origin[i]=i+1;
    /* The parser's X21 is the logical index. X20 is the relocated row
     * pointer. X0 is loaded from the physical field of this same row. */
    uint64_t base=0;
    for (unsigned i=0;i<8;++i) base|=(uint64_t)r->first.output.info[0x18+i]<<(8*i);
    if (!base || r->first.logical>=10) return -1;
    out->logical=r->first.logical;
    out->row=base+out->logical*0x78;
    input.cpu.x[0]=r->first.physical;
    input.cpu.x[20]=out->row;
    input.cpu.x[21]=out->logical;
    input.cpu.x[29]=r->sp+0x110;
    input.cpu.sp=r->sp;
    input.cpu.sp_known=1;
    input.cpu.known_mask=1u|(1u<<20)|(1u<<21)|(1u<<29);
    input.origin[0]=input.origin[20]=input.origin[21]=input.origin[29]=0;
    request_bus local={out,action,ctx,r->sp};
    pmap_bootstrap_dt_bus bus={&local,read_slot,write_slot,processor};
    int rc=vm_sptm_register_cpu_entry_reference(&bus,r->stop,&input,&out->entry,&final);
    out->sp=final.cpu.sp;
    out->fp=final.cpu.x[29];
    if (rc==3 || (rc==1 && out->entry.width==4)) return out->status=1;
    return out->status=rc ? -2 : 0;
}
