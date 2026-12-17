#include "model_layout.h"
#include <string.h>

static int missing(txm_model_layout *r,uint32_t pc,uint64_t address,unsigned n) {
    r->stop=pc;
    r->missing=address;
    r->width=n;
    return 1;
}

int txm_model_layout_read(const txm_model_result *model,uint64_t image,
                          txm_command_read read,void *ctx,txm_model_layout *r) {
    if (!model || !read || !r || model->stop!=0x1b258) return -1;
    *r=(txm_model_layout){.stop=0x1b258};
    const unsigned id=model->identity;
    if (id!=1 && id!=2) return 2;
    uint64_t slot=image+0x1b4d0+4*id;
    uint8_t raw[4];
    if (!read(ctx,0x1b274,slot,sizeof raw,raw)) return missing(r,0x1b274,slot,sizeof raw);
    uint32_t displacement=(uint32_t)raw[0]|(uint32_t)raw[1]<<8|
                          (uint32_t)raw[2]<<16|(uint32_t)raw[3]<<24;
    /* Both observed LDRSW entries point forwards and are relative to
     * the ADR at 1b278. Each destination has its own ADR of the table. */
    r->branch=0x1b278+displacement;
    if (r->branch!=(id==1 ? 0x1b2a4u : 0x1b290u)) {r->stop=0x1b280;return 3;}
    r->source=image+(r->branch==0x1b2a4 ? 0x10a98 : 0x10ad8);
    for (unsigned offset=0;offset<64;offset+=32) {
        const unsigned pc=offset ? 0x1b30c : 0x1b304;
        uint8_t pair[32];
        for (unsigned lane=0;lane<32;lane+=16) {
            uint64_t address=r->source+offset+lane;
            if (!read(ctx,pc,address,16,pair+lane)) return missing(r,pc,address,16);
        }
        memcpy(r->bytes+offset,pair,sizeof pair);
        r->count+=sizeof pair;
    }
    uint64_t state=image+0x10428;
    r->table_link=state+0x128;
    r->related_link=state+0x48;
    r->stop=0x1b324;
    return 0;
}

static int obtain(void *opaque,uint32_t pc,uint64_t a,unsigned n,uint8_t *p) {
    (void)pc;
    return vm_monitor_region_read(opaque,a,p,n);
}

int txm_monitor_layout(const txm_monitor_options *o,const txm_monitor_run *run,
                       vm_monitor_read read,void *ctx,txm_model_layout *r) {
    if (!o || !run || !read || !r || run->stage!=TXM_MONITOR_MODEL ||
        run->component_status || run->memory_status || run->model.stop!=0x1b258) return -1;
    uint64_t header=run->inventory.catalog.images[1].header;
    if (header<0x4000) return -1;
    vm_monitor_regions m;
    int rc=vm_monitor_regions_open(&m,read,ctx,o->count_pa,o->rows_pa);
    if (rc) {
        *r=(txm_model_layout){.missing=m.missing,.width=(uint32_t)m.width};
        return -2;
    }
    rc=txm_model_layout_read(&run->model,header-0x4000,obtain,&m,r);
    vm_monitor_regions_close(&m);
    return rc;
}
