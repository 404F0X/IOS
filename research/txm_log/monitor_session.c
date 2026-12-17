#include "monitor_session.h"
#include <string.h>

static int kernel_store(void *opaque,uint64_t pc,uint64_t a,unsigned n,uint64_t value) {
    txm_session_state *r=opaque;
    const uint64_t base=UINT64_C(0xfffffe0007ad6468);
    (void)pc;
    if (n>8 || a<base || a-base>sizeof r->kernel_config-n) return 0;
    size_t offset=(size_t)(a-base);
    memcpy(r->kernel_config+offset,&value,n);
    memset(r->kernel_written+offset,1,n);
    return 1;
}

static size_t tree_read(void *opaque,uint64_t a,void *dst,size_t n) {
    return vm_monitor_region_read(opaque,a,dst,n) ? n : 0;
}

static int tree(const txm_monitor_options *o,vm_monitor_publication *view,txm_session_state *r) {
    vm_monitor_regions memory;
    int rc=vm_monitor_regions_open(&memory,vm_monitor_published_read,view,o->count_pa,o->rows_pa);
    if (rc) {
        r->tree.failed_address=memory.missing;
        r->tree.failed_width=memory.width;
        return VM_MONITOR_TREE_SHORT;
    }
    const txm_log_inputs *in=&r->txm.input.log;
    rc=vm_monitor_tree(tree_read,&memory,in->dt,in->dt_length,0,&r->tree);
    vm_monitor_regions_close(&memory);
    return rc;
}

int txm_monitor_session(const vm_monitor_source *s,uint32_t offset,
                        const sptm_boot_allocate_state *entry,const txm_session_input *input,
                        unsigned char log[TXM_LOG_BYTES],unsigned char *table,size_t room,
                        txm_session_state *r) {
    if (!s || !entry || !input || !log || !table || !r ||
        (offset!=0x75d50 && offset!=0x75e3c)) return -1;
    *r=(txm_session_state){.attempted=TXM_SESSION_PRODUCER};
    vm_monitor_publication *view=NULL;
    const sptm_boot_allocate_state *current=entry;
    if (offset==0x75d50) {
        r->producer_status=vm_monitor_publish_constructor(s,entry,&r->prefix,&r->publication,&view);
        current=&r->prefix.entry;
    } else {
        r->producer_status=vm_monitor_publish(s,entry,&r->publication,&view);
    }
    if (r->producer_status) return r->failed=TXM_SESSION_PRODUCER;

    uint64_t args=r->publication.address;
    txm_monitor_options o={s->base,args,s->count_pa,s->rows_pa,
                           input->features,input->extra,input->list,input->records,input->entries};
    r->attempted|=TXM_SESSION_KERNEL;
    mapper_bus recipient={.opaque=r,.write=kernel_store};
    if (vm_monitor_kernel_config(vm_monitor_published_read,view,s->count_pa,s->rows_pa,
                                 args,&recipient,&r->kernel) || !r->kernel.published)
        r->failed|=TXM_SESSION_KERNEL;

    r->attempted|=TXM_SESSION_TXM;
    if (txm_monitor_start_list(&o,vm_monitor_published_read,view,log,table,room,&r->txm,
                               input->list_read,input->list_context,&r->record))
        r->failed|=TXM_SESSION_TXM;

    /* The catalog and the BootArgs capacity are available even if a later
     * TXM fragment stopped. Only the serialized root determines tree_bytes. */
    if (r->txm.stage>=TXM_MONITOR_COLD) {
        r->attempted|=TXM_SESSION_TREE;
        r->tree_status=tree(&o,view,r);
        if (r->tree_status) r->failed|=TXM_SESSION_TREE;
        else if (current->known_mask&(UINT64_C(1)<<8)) {
            r->attempted|=TXM_SESSION_CPU;
            vm_monitor_boot_cpu_options cpu={s->count_pa,s->rows_pa,args,current->x[8],
                                             r->tree.consumed};
            if (vm_monitor_boot_cpu(vm_monitor_published_read,view,&cpu,r->slots,
                                    sizeof r->slots/sizeof *r->slots,&r->cpu))
                r->failed|=TXM_SESSION_CPU;
        }
    }
    if (!(r->failed&TXM_SESSION_TXM) && r->txm.stage==TXM_MONITOR_MODEL &&
        r->txm.model.stop==0x1b258) {
        r->attempted|=TXM_SESSION_LAYOUT;
        r->layout_status=txm_monitor_layout(&o,&r->txm,vm_monitor_published_read,view,&r->layout);
        if (r->layout_status) r->failed|=TXM_SESSION_LAYOUT;
    }
    vm_monitor_publication_release(view);
    return (int)r->failed;
}
