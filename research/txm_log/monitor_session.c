#include "monitor_session.h"
#include <stdlib.h>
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

typedef struct {
    txm_global_stream stream;
    txm_session_state *state;
} cold_receiver;

static int receive_cold(void *context,const txm_monitor_run *run,txm_cold_state *next,
                        const txm_startup_metadata *metadata) {
    cold_receiver *sink=context;
    txm_session_state *r=sink->state;
    r->attempted|=TXM_SESSION_GLOBALS;
    int rc=txm_monitor_global_cold(&sink->stream,run);
    if (!rc) rc=txm_monitor_global_resume(&r->globals,next,&r->transfer);
    if (!rc) rc=txm_monitor_global_metadata(&sink->stream,metadata);
    if (rc) r->failed|=TXM_SESSION_GLOBALS;
    return rc;
}

static void account_changed(void *context,uint32_t value) {
    txm_monitor_global_counter(context,value);
}

static int tree(const txm_monitor_options *o,vm_monitor_publication *view,txm_session_state *r,
                const txm_session_input *input,const txm_cold_state *cold,txm_global_stream *stream) {
    vm_monitor_regions memory;
    int rc=vm_monitor_regions_open(&memory,vm_monitor_published_read,view,o->count_pa,o->rows_pa);
    if (rc) {
        r->tree.failed_address=memory.missing;
        r->tree.failed_width=memory.width;
        return VM_MONITOR_TREE_SHORT;
    }
    if (input->account && r->startup.attempted && !r->startup.status) {
        r->attempted|=TXM_SESSION_ACCOUNT;
        vm_monitor_regions child=memory;
        uint64_t image=r->txm.inventory.catalog.images[1].header-0x4000;
        if (txm_monitor_account_progress(cold,&r->startup.metadata,image,vm_monitor_region_read,
                &child,input->observe_account,input->account_context,input->account,
                stream ? account_changed : NULL,stream))
            r->failed|=TXM_SESSION_ACCOUNT;
    }
    const txm_log_inputs *in=&r->txm.input.log;
    uint64_t dt=in->dt,capacity=in->dt_length;
    if ((r->origin.known&(VM_ORIGIN_POINTER_MATCH|VM_ORIGIN_TREE_MAPPING|VM_ORIGIN_CAPACITY))==
        (VM_ORIGIN_POINTER_MATCH|VM_ORIGIN_TREE_MAPPING|VM_ORIGIN_CAPACITY)) {
        dt=r->origin.tree_va;
        capacity=r->origin.tree_capacity;
    }
    rc=vm_monitor_tree(tree_read,&memory,dt,capacity,0,&r->tree);
    vm_monitor_regions_close(&memory);
    if (!rc && input->capture_state) {
        r->attempted|=TXM_SESSION_CPU_INVENTORY;
        if (vm_monitor_cpu_inventory(vm_monitor_published_read,view,o->count_pa,o->rows_pa,
                                     dt,r->tree.consumed,r->declarations,10,&r->inventory))
            r->failed|=TXM_SESSION_CPU_INVENTORY;
    }
    return rc;
}

typedef struct {
    const txm_session_input *input;
    txm_session_state *state;
} identity_reader;

static void projected_identity(void *opaque,const unsigned char *tree,size_t n) {
    identity_reader *reader=opaque;
    txm_session_state *r=reader->state;
    const txm_session_input *input=reader->input;
    r->attempted|=TXM_SESSION_AP_TEMPLATE_CLOCK;
    if (vm_monitor_cpu_identity(&r->platform,input->ap,input->pe_seed,input->identity_seed,tree,n,
                                input->observe_names,input->names_context,&r->template_identity)) {
        r->failed|=TXM_SESSION_AP_TEMPLATE_CLOCK;
    } else if (input->timer) {
        r->attempted|=TXM_SESSION_AP_TIMER;
        int rc=vm_monitor_arm_timer(&r->platform,input->ap,&r->template_identity,input->timer,&r->timer);
        if (rc<0 || rc==2) r->failed|=TXM_SESSION_AP_TIMER;
        if (!rc && input->matrix) {
            r->attempted|=TXM_SESSION_AP_MATRIX;
            rc=vm_monitor_arm_matrix(&r->timer,&r->platform,input->ap,input->matrix,&r->matrix);
            if (rc<0 || rc==2) r->failed|=TXM_SESSION_AP_MATRIX;
            if (!rc) {
                r->attempted|=TXM_SESSION_AP_REGISTRATION;
                rc=vm_monitor_arm_registration(&r->timer,&r->matrix,&r->platform,input->ap,input->pe_seed,
                                               input->cpu_seed,tree,n,&r->registration);
                if (rc<0) r->failed|=TXM_SESSION_AP_REGISTRATION;
                if (!rc && input->request_action) {
                    r->attempted|=TXM_SESSION_AP_REQUEST;
                    if (vm_monitor_cpu_request(&r->registration,input->request_action,
                                               input->request_context,&r->request)<0)
                        r->failed|=TXM_SESSION_AP_REQUEST;
                }
            }
        }
    }
}

static void runtime_identity(const vm_monitor_source *s,vm_monitor_publication *view,
                             const txm_session_input *input,txm_session_state *r) {
    r->attempted|=TXM_SESSION_AP_CLOCK;
    vm_monitor_identity_result *out=&r->runtime_identity;
    vm_monitor_regions memory;
    int rc=vm_monitor_regions_open(&memory,vm_monitor_published_read,view,s->count_pa,s->rows_pa);
    size_t size=(size_t)r->platform.serialized;
    unsigned char *tree=rc ? NULL : malloc(size);
    if (!tree || !vm_monitor_region_read(&memory,r->platform.tree,tree,size)) {
        out->status=rc ? rc : -1;
        out->missing=memory.missing;out->width=memory.width;
        r->failed|=TXM_SESSION_AP_CLOCK;
    } else {
        rc=vm_monitor_cpu_identity(&r->platform,input->ap,input->pe_seed,input->identity_seed,tree,size,
                                   NULL,NULL,out);
        /* An explicit property dependency is a recognized stop, not a return. */
        if (rc && !out->timing.required_property) r->failed|=TXM_SESSION_AP_CLOCK;
    }
    free(tree);
    vm_monitor_regions_close(&memory);
}

static void vm_prefix(const vm_monitor_source *s,vm_monitor_publication *view,
                      const txm_session_input *input,txm_session_state *r) {
    txm_session_vm *vm=input->vm;
    r->attempted|=TXM_SESSION_VM_PUBLIC;
    int rc=vm_monitor_vm_prefix(input->ap,r->kernel_config,r->kernel_written,NULL,NULL,
                                vm->registers,vm->sp,0,&vm->primary);
    /* The first unreadable capacity field is an expected, visible stop.
     * No region reader is installed on the public-only branch. */
    if (rc!=1 || vm->primary.dependency!=VM_PREFIX_PUBLIC_BOOT_LIMIT) {
        r->failed|=TXM_SESSION_VM_PUBLIC;
        return;
    }
    if (!vm->compare_tail) return;
    r->attempted|=TXM_SESSION_VM_TRAILER;
    vm_monitor_regions memory;
    rc=vm_monitor_regions_open(&memory,vm_monitor_published_read,view,s->count_pa,s->rows_pa);
    if (rc) {
        vm->software.status=rc;
        vm->software.dependency=VM_PREFIX_MONITOR_HOLE;
        vm->software.missing=memory.missing;
        vm->software.width=memory.width;
    } else {
        rc=vm_monitor_vm_prefix(input->ap,r->kernel_config,r->kernel_written,
                                vm_monitor_region_read,&memory,vm->registers,vm->sp,1,&vm->software);
    }
    vm_monitor_regions_close(&memory);
    if (rc || !vm->software.vm.reached_layout) r->failed|=TXM_SESSION_VM_TRAILER;
}

static int run(const vm_monitor_source *s,uint32_t offset,
               const sptm_boot_allocate_state *entry,const txm_session_input *input,
               unsigned char log[TXM_LOG_BYTES],unsigned char *table,size_t room,
               txm_session_state *r,vm_monitor_return *tail,const txm_firmware_sample *sample) {
    if (!s || !entry || !input || !log || !table || !r ||
        (offset!=0x75d50 && offset!=0x75e3c) || (tail && offset!=0x75d50) ||
        (input->current_fields && !tail) || (input->vm && !input->ap) ||
        (input->cpu_seed && (!input->capture_state || !input->ap || !input->pe_seed)) ||
        (input->timer && (!sample || !input->cpu_seed || !input->identity_seed)) ||
        (input->matrix && !input->timer) ||
        (input->request_action && !input->matrix) ||
        (input->project_rows && !input->cpu_seed) || (input->observe_row && !input->project_rows))
        return -1;
    if (sample) memset(sample->out,0,sizeof *sample->out);
    if (input->ap) memset(input->ap,0,sizeof *input->ap);
    if (input->account) *input->account=(txm_account_result){0};
    if (input->vm) {
        memset(&input->vm->primary,0,sizeof input->vm->primary);
        memset(&input->vm->software,0,sizeof input->vm->software);
    }
    *r=(txm_session_state){.attempted=TXM_SESSION_PRODUCER};
    vm_monitor_publication *view=NULL;
    const sptm_boot_allocate_state *current=entry;
    if (offset==0x75d50) {
        if (input->current_fields)
            r->producer_status=vm_monitor_publish_current(s,entry,&r->prefix,&r->publication,
                                                          tail,input->current_fields,&view);
        else if (tail)
            r->producer_status=vm_monitor_publish_return(s,entry,&r->prefix,&r->publication,tail,&view);
        else
            r->producer_status=vm_monitor_publish_constructor(s,entry,&r->prefix,&r->publication,&view);
        current=&r->prefix.entry;
    } else {
        r->producer_status=vm_monitor_publish(s,entry,&r->publication,&view);
    }
    if (r->producer_status) return r->failed=TXM_SESSION_PRODUCER;

    uint64_t args=r->publication.address;
    if (input->ap || input->capture_state) {
        int rc=vm_monitor_boot_origin(vm_monitor_published_read,view,s->count_pa,s->rows_pa,
                                      args,&r->origin);
        if (input->capture_state) {
            r->attempted|=TXM_SESSION_ORIGIN;
            if (rc) r->failed|=TXM_SESSION_ORIGIN;
        }
    }
    txm_monitor_options o={s->base,args,s->count_pa,s->rows_pa,
                           input->features,input->extra,input->list,input->records,input->entries};
    r->attempted|=TXM_SESSION_TXM;
    txm_cold_state resumed={0};
    cold_receiver sink={{&r->globals,input->observe_global,input->global_context,
                          input->observe_progress,input->progress_context},r};
    txm_start_transfer transfer={receive_cold,&sink,&resumed,input->observe_progress,
                                 input->progress_context};
    if (txm_monitor_start_connected(&o,vm_monitor_published_read,view,log,table,room,&r->txm,
                                    input->list_read,input->list_context,&r->record,
                                    sample ? &sample->out->diagnostic : NULL,&r->startup,
                                    input->capture_state ? &transfer : NULL))
        r->failed|=TXM_SESSION_TXM;
    const txm_cold_state *cold=input->capture_state ? &resumed : &r->txm.cold;
    if (r->startup.attempted) {
        r->attempted|=TXM_SESSION_METADATA;
        if (r->startup.status) r->failed|=TXM_SESSION_METADATA;
        else if (input->account) {
            r->attempted|=TXM_SESSION_RANGE;
            txm_monitor_range_options options={s->base,s->count_pa,s->rows_pa};
            if (txm_monitor_range(&r->startup.metadata.range,vm_monitor_published_read,view,
                                  &options,&r->range)) r->failed|=TXM_SESSION_RANGE;
        }
    }

    mapper_bus recipient={.opaque=r,.write=kernel_store};
    if (input->ap) {
        r->attempted|=TXM_SESSION_AP_COPY;
        vm_monitor_boot_recipient_result *ap=input->ap;
        /* The AP locates its source through SPTM's own metadata.
         * The COPY fragment publishes the new Args pointer in its return
         * register. Resume the later initialize ABI with that value. */
        uint64_t ro=(r->origin.known&VM_ORIGIN_SPTM_HEADER) ? r->origin.sptm_header : 0;
        if (vm_monitor_boot_recipient(vm_monitor_published_read,view,s->count_pa,s->rows_pa,
                                      ro,args,input->ap_sp,input->ap_fp,0xcc,ap) ||
            ap->copy.stage!=VM_KERNEL_COPY_DONE) {
            r->failed|=TXM_SESSION_AP_COPY;
        } else {
            r->attempted|=TXM_SESSION_KERNEL;
            if (vm_monitor_kernel_config_local(vm_monitor_boot_recipient_read,ap,
                                                ap->copy.copy.value,&recipient,&r->kernel) ||
                !r->kernel.published) r->failed|=TXM_SESSION_KERNEL;
            else if (input->vm) vm_prefix(s,view,input,r);
        }
    } else {
        r->attempted|=TXM_SESSION_KERNEL;
        if (vm_monitor_kernel_config(vm_monitor_published_read,view,s->count_pa,s->rows_pa,
                                     args,&recipient,&r->kernel) || !r->kernel.published)
            r->failed|=TXM_SESSION_KERNEL;
    }

    /* The catalog and the BootArgs capacity are available even if a later
     * TXM fragment stopped. Only the serialized root determines tree_bytes. */
    if (r->txm.stage>=TXM_MONITOR_COLD ||
        (r->origin.known&(VM_ORIGIN_POINTER_MATCH|VM_ORIGIN_TREE_MAPPING|VM_ORIGIN_CAPACITY))==
        (VM_ORIGIN_POINTER_MATCH|VM_ORIGIN_TREE_MAPPING|VM_ORIGIN_CAPACITY)) {
        r->attempted|=TXM_SESSION_TREE;
        r->tree_status=tree(&o,view,r,input,cold,input->capture_state ? &sink.stream : NULL);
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
    if (input->cpu_seed && (r->attempted&TXM_SESSION_TREE) &&
        !(r->failed&(TXM_SESSION_TREE|TXM_SESSION_AP_COPY))) {
        r->attempted|=TXM_SESSION_AP_PLATFORM;
        if (vm_monitor_cpu_pe(vm_monitor_published_read,view,s->count_pa,s->rows_pa,
                              input->ap,r->tree.consumed,input->pe_seed,
                              input->observe_pe,input->pe_context,&r->platform))
            r->failed|=TXM_SESSION_AP_PLATFORM;
    }
    int identify=input->identity_seed && (r->attempted&TXM_SESSION_AP_PLATFORM) &&
                 !(r->failed&TXM_SESSION_AP_PLATFORM);
    if (identify) runtime_identity(s,view,input,r);
    if (sample && sample->out->diagnostic.image) {
        identity_reader reader={input,r};
        r->attempted|=TXM_SESSION_FIRMWARE;
        if (txm_firmware_with_projection(&o,vm_monitor_published_read,view,sample,
                                         identify ? projected_identity : NULL,&reader))
            r->failed|=TXM_SESSION_FIRMWARE;
    }
    if (input->capture_state) {
        if ((r->attempted&TXM_SESSION_AP_PLATFORM) && !(r->failed&TXM_SESSION_AP_PLATFORM)) {
            r->attempted|=TXM_SESSION_AP_CPU_FIRST;
            if (vm_monitor_cpu_from_pe(vm_monitor_published_read,view,s->count_pa,s->rows_pa,
                                        input->ap,&r->platform,input->cpu_seed,&r->first_cpu,
                                        input->project_rows ? &r->cpu_rows : NULL,
                                        input->observe_row,input->row_context))
                r->failed|=TXM_SESSION_AP_CPU_FIRST;
            else if (input->project_rows) {
                r->attempted|=TXM_SESSION_AP_CPU_ROWS;
                if (r->cpu_rows.status) r->failed|=TXM_SESSION_AP_CPU_ROWS;
                else {
                    r->attempted|=TXM_SESSION_AP_REVISION;
                    if (vm_monitor_cpu_revision(vm_monitor_published_read,view,s->count_pa,s->rows_pa,
                                                &r->platform,r->cpu_rows.output.info,&r->revision))
                        r->failed|=TXM_SESSION_AP_REVISION;
                }
            }
        }
        if ((r->attempted&TXM_SESSION_CPU) && !(r->failed&TXM_SESSION_CPU)) {
            vm_monitor_slot_field_evidence proof[3];
            size_t count=0;
            r->attempted|=TXM_SESSION_SLOT_FIELDS;
            if (input->current_fields) {
                if (vm_monitor_cpu_stores(view,r->cpu.record,r->cpu.slot,proof)) count=3;
                else r->failed|=TXM_SESSION_SLOT_FIELDS;
            }
            if (!(r->failed&TXM_SESSION_SLOT_FIELDS) &&
                vm_monitor_slot_fields(vm_monitor_published_read,view,s->count_pa,s->rows_pa,
                    s->base,r->slots,10,proof,count,r->slot_fields,10,&r->field_result))
                r->failed|=TXM_SESSION_SLOT_FIELDS;
        }
        if (resumed.stop==0x20894) {
            r->attempted|=TXM_SESSION_COMMAND;
            if (txm_monitor_command_resume(&o,&r->txm,&resumed.log,vm_monitor_published_read,
                                           view,&r->command))
                r->failed|=TXM_SESSION_COMMAND;
            const txm_account_result *account=(r->attempted&TXM_SESSION_ACCOUNT) ? input->account : NULL;
            if (txm_monitor_global_finish(&sink.stream,&r->startup,account))
                r->failed|=TXM_SESSION_GLOBALS;
            if ((r->attempted&TXM_SESSION_LAYOUT) && !r->layout_status) {
                r->attempted|=TXM_SESSION_RUNTIME_WRITES;
                if (txm_monitor_diagnostic_writes(&resumed.log,&r->txm.model,&r->layout,
                                                  NULL,NULL,&r->runtime_writes))
                    r->failed|=TXM_SESSION_RUNTIME_WRITES;
            }
            if ((r->attempted&TXM_SESSION_FIRMWARE) && !(r->failed&TXM_SESSION_FIRMWARE)) {
                r->attempted|=TXM_SESSION_FIRMWARE_WRITES;
                if (txm_monitor_diagnostic_writes(&resumed.log,&sample->out->model,
                        &sample->out->layout,NULL,NULL,&r->firmware_writes))
                    r->failed|=TXM_SESSION_FIRMWARE_WRITES;
            }
        } else if (r->txm.stage==TXM_MONITOR_RECORD) {
            /* The list path stops earlier and has no array-return image. */
            r->attempted|=TXM_SESSION_COMMAND;
            if (txm_monitor_command(&o,&r->txm,vm_monitor_published_read,view,&r->command))
                r->failed|=TXM_SESSION_COMMAND;
        }
    }
    vm_monitor_publication_release(view);
    return (int)r->failed;
}

int txm_monitor_session(const vm_monitor_source *s,uint32_t offset,
                        const sptm_boot_allocate_state *entry,const txm_session_input *input,
                        unsigned char log[TXM_LOG_BYTES],unsigned char *table,size_t room,
                        txm_session_state *r) {
    return run(s,offset,entry,input,log,table,room,r,NULL,NULL);
}

int txm_monitor_return_session(const vm_monitor_source *s,const sptm_boot_allocate_state *entry,
                               const txm_session_input *input,unsigned char log[TXM_LOG_BYTES],
                               unsigned char *table,size_t room,txm_session_state *r,
                               vm_monitor_return *tail) {
    if (!tail) return -1;
    return run(s,0x75d50,entry,input,log,table,room,r,tail,NULL);
}

int txm_monitor_compare_session(const vm_monitor_source *s,uint32_t offset,
                                const sptm_boot_allocate_state *entry,const txm_session_input *input,
                                unsigned char log[TXM_LOG_BYTES],unsigned char *table,size_t room,
                                txm_session_state *r,vm_monitor_return *tail,
                                const txm_firmware_sample *sample) {
    if (!sample || !sample->out || !sample->source || !sample->size) return -1;
    return run(s,offset,entry,input,log,table,room,r,tail,sample);
}
