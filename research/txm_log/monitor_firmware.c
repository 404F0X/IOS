#include "monitor_firmware.h"
#include <stdlib.h>
#include <string.h>

typedef struct {
    vm_monitor_regions memory;
    const uint8_t *tree;
    size_t size;
    txm_firmware_profile *output;
} projection;

static int read_projected(void *ctx,uint32_t pc,uint64_t a,unsigned n,uint8_t *out) {
    (void)pc;
    projection *p=ctx;
    txm_firmware_profile *r=p->output;
    const txm_log_state *s=&r->diagnostic.state;
    if (a>=s->dt && a-s->dt<s->dt_length) {
        uint64_t offset=a-s->dt;
        if (n>p->size || offset>p->size-n) return 0;
        memcpy(out,p->tree+offset,n);
        r->tree_reads++;
        if (offset+n>r->highest_exclusive) r->highest_exclusive=offset+n;
        return 1;
    }
    if (a<s->dt && n>s->dt-a) return 0;
    return vm_monitor_region_read(&p->memory,a,out,n);
}

int txm_firmware_with_projection(const txm_monitor_options *o,vm_monitor_read physical,void *ctx,
                                 const txm_firmware_sample *sample,txm_projection_reader reader,
                                 void *reader_context) {
    if (!o || !sample || !sample->out || !physical || !sample->source || !sample->size) return -1;
    txm_firmware_profile *r=sample->out;
    txm_model_seed *seed=&r->diagnostic;
    if (!seed->image || sample->size>seed->state.dt_length) return r->status=-2;
    unsigned char *out=malloc(sample->size);
    if (!out) return r->status=-3;
    projection p={.tree=out,.size=sample->size,.output=r};
    r->initial_messages=seed->state.completed;
    int rc=vm_monitor_tree_project(sample->source,sample->size,out,sample->size,&r->file);
    if (!rc && reader) reader(reader_context,out,sample->size);
    if (!rc)
        rc=vm_monitor_regions_open(&p.memory,physical,ctx,o->count_pa,o->rows_pa);
    if (!rc)
        rc=txm_model_bus(&seed->state,seed->buffer,seed->image,read_projected,&p,&r->model);
    if (!rc)
        rc=txm_model_layout_read(&r->model,seed->image,read_projected,&p,&r->layout);
    vm_monitor_regions_close(&p.memory);
    free(out);
    r->status=rc;
    return rc;
}

int txm_firmware_diagnostic(const txm_monitor_options *o,vm_monitor_read physical,void *ctx,
                            const txm_firmware_sample *sample) {
    return txm_firmware_with_projection(o,physical,ctx,sample,NULL,NULL);
}
