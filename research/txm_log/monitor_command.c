#include "monitor_command.h"
#include <string.h>

typedef struct {
    vm_monitor_regions memory;
    uint64_t image,pointer;
    uint8_t slot[8];
    unsigned published;
} command_reader;

static int read_command(void *opaque,uint32_t pc,uint64_t a,unsigned n,uint8_t *out) {
    command_reader *s=opaque;
    /* Zero denotes our software input object, never a monitor VA. */
    if (pc==0x18454 && a==0x58 && n==8) {
        memcpy(out,&s->pointer,8);
        return 1;
    }
    if (a==s->image+0x10670 && n==8 && s->published) {
        memcpy(out,s->slot,8);
        return 1;
    }
    return vm_monitor_region_read(&s->memory,a,out,n);
}

static int publish_command(void *opaque,uint32_t pc,uint64_t a,unsigned n,const uint8_t *data) {
    command_reader *s=opaque;
    if (pc!=0x18458 || a!=s->image+0x10670 || n!=8) return 0;
    memcpy(s->slot,data,8);
    s->published=1;
    return 1;
}

int txm_monitor_command(const txm_monitor_options *o,const txm_monitor_run *run,
                        vm_monitor_read physical,void *context,txm_monitor_command_result *r) {
    return txm_monitor_command_resume(o,run,NULL,physical,context,r);
}

int txm_monitor_command_resume(const txm_monitor_options *o,const txm_monitor_run *run,
                               const txm_log_state *published,vm_monitor_read physical,
                               void *context,txm_monitor_command_result *r) {
    if (!r) return -1;
    *r=(txm_monitor_command_result){.component_status=-1};
    if (!o || !run || !physical || run->stage<TXM_MONITOR_COLD ||
        run->inventory.resolved!=5 || run->inventory.catalog.images[1].header<0x4000)
        return -1;
    r->image=run->inventory.catalog.images[1].header-0x4000;
    r->pointer=published ? published->bootargs : run->input.log.bootargs;
    if (r->image>UINT64_MAX-0x23960) return -1;
    command_reader source={.image=r->image,.pointer=r->pointer};
    r->stage=TXM_COMMAND_REGIONS;
    int rc=vm_monitor_regions_open(&source.memory,physical,context,o->count_pa,o->rows_pa);
    if (rc) goto done;
    if (published) {
        memcpy(source.slot,&published->bootargs,sizeof source.slot);
        source.published=1;
    } else {
        r->stage=TXM_COMMAND_PUBLISH;
        rc=txm_command_publish(read_command,publish_command,&source,r->image,0,&r->publication);
        if (rc) goto done;
    }
    r->stage=TXM_COMMAND_LENGTH;
    rc=txm_command_length(read_command,&source,r->image,r->image+0x833c,&r->length);
    if (!rc) r->stage=TXM_COMMAND_DONE;
done:
    r->reads=source.memory.reads;
    r->bytes=source.memory.bytes;
    r->missing=source.memory.missing;
    r->width=source.memory.width;
    r->memory_status=source.memory.status;
    r->component_status=rc;
    vm_monitor_regions_close(&source.memory);
    return rc;
}
