#include "monitor_publication.h"
#include "sptm_boot_args_return.h"
#include <stdlib.h>
#include <string.h>

/* Newest store wins. The only external memory interface is a byte reader. */
typedef struct saved_word {
    struct saved_word *older;
    uint64_t address,pc,va;
    unsigned width;
    unsigned char data[8];
} saved_word;

struct vm_monitor_publication {
    vm_monitor_read physical;
    void *context;
    saved_word *last;
};

typedef struct {
    const vm_monitor_source *source;
    vm_monitor_publication *view;
    vm_monitor_regions memory;
    vm_monitor_publish_result *result;
} producer;

void vm_monitor_publication_release(vm_monitor_publication *v) {
    if (!v) return;
    while (v->last) {
        saved_word *s=v->last;
        v->last=s->older;
        free(s);
    }
    free(v);
}

int vm_monitor_published_read(void *opaque,uint64_t address,void *out,size_t n) {
    vm_monitor_publication *v=opaque;
    if (!v || !out || !n || n>UINT64_MAX-address) return 0;
    unsigned char *p=out;
    while (n) {
        size_t span=n;
        saved_word *s=v->last;
        /* Older data can only be used up to the next newer interval.
         * Never ask the source for a byte produced by a retired store. */
        for (;s;s=s->older) {
            if (address>=s->address) {
                if (address-s->address<s->width) break;
            } else if (s->address-address<span) {
                span=(size_t)(s->address-address);
            }
        }
        if (s) {
            size_t offset=(size_t)(address-s->address);
            if (s->width-offset<span) span=s->width-offset;
            memcpy(p,s->data+offset,span);
        } else if (!v->physical(v->context,address,p,span)) return 0;
        address+=span;
        p+=span;
        n-=span;
    }
    return 1;
}

static int read_word(void *ctx,uint64_t pc,uint64_t va,unsigned n,uint64_t *value) {
    producer *p=ctx;
    uint64_t pa;
    if (n>8 || !vm_monitor_region_location(&p->memory,va,n,&pa)) return 0;
    *value=0;
    if (!vm_monitor_published_read(p->view,pa,value,n)) {
        p->memory.status=VM_REGION_PHYSICAL;
        p->memory.missing=pa;
        p->memory.width=n;
        return 0;
    }
    if (p->source->observe) p->source->observe(p->source->context,0,pc,va,pa,n,*value);
    return 1;
}

static int private_store(void *ctx,uint64_t pc,uint64_t va,unsigned n,uint64_t value) {
    producer *p=ctx;
    uint64_t pa;
    if (n>8 || !vm_monitor_region_location(&p->memory,va,n,&pa)) return 0;
    saved_word *s=malloc(sizeof *s);
    if (!s) {
        p->memory.status=VM_REGION_STORAGE;
        return 0;
    }
    s->older=p->view->last;
    s->address=pa;
    s->pc=pc;
    s->va=va;
    s->width=n;
    memcpy(s->data,&value,n);
    p->view->last=s;
    p->result->stores++;
    p->result->stored_bytes+=n;
    if (p->source->observe) p->source->observe(p->source->context,1,pc,va,pa,n,value);
    return 1;
}

int vm_monitor_cpu_stores(const vm_monitor_publication *view,uint64_t record,uint64_t slot,
                          vm_monitor_slot_field_evidence out[3]) {
    if (!view || !out || record>UINT64_MAX-0x448 || slot>=10) return 0;
    static const unsigned offsets[]={0x410,0x440,0x438};
    static const unsigned widths[]={1,8,1};
    static const unsigned fields[]={VM_SLOT_BYTE410,VM_SLOT_WORD440,VM_SLOT_BYTE438};
    const saved_word *w=view->last;
    for (int j=2;j>=0;j--,w=w->older) {
        if (!w || w->va!=record+offsets[j] || w->width!=widths[j]) return 0;
        uint64_t value=0;
        memcpy(&value,w->data,w->width);
        out[j]=(vm_monitor_slot_field_evidence){slot,fields[j],w->pc,w->address,value,
                                                VM_SLOT_CURRENT_STORE};
    }
    return 1;
}

static int action(void *ctx,unsigned kind,uint64_t pc,uint64_t operand,uint64_t *value) {
    producer *p=ctx;
    return p->source->action && p->source->action(p->source->context,kind,pc,operand,value);
}

static int publish(const vm_monitor_source *s,const sptm_boot_allocate_state *entry,
                   vm_monitor_prefix *prefix,vm_monitor_publish_result *r,
                   vm_monitor_return *tail,vm_monitor_current_fields *fields,
                   vm_monitor_publication **out) {
    if (!out) return -1;
    *out=NULL;
    if (!s || !entry || !r || !s->physical) return -1;
    *r=(vm_monitor_publish_result){.stage=1};
    const sptm_boot_args_entry_tags tags={entry->sp,entry->known_mask,entry->sp_known};
    vm_monitor_publication *v=calloc(1,sizeof *v);
    if (!v) {r->memory_status=VM_REGION_STORAGE;return -2;}
    v->physical=s->physical;
    v->context=s->context;
    producer p={.source=s,.view=v,.result=r};
    mapper_bus bus={.opaque=&p,.read=read_word,.write=private_store,.action=action};
    int rc=vm_monitor_regions_open(&p.memory,vm_monitor_published_read,v,s->count_pa,s->rows_pa);
    if (rc) goto done;
    if (prefix) {
        r->stage=5;
        rc=vm_sptm_boot_args_state_reference(&bus,s->base,s->base+0x75d50,entry,
                                             s->base+0x75e3c,&prefix->result,&prefix->entry);
        if (rc || prefix->result.stop!=s->base+0x75e3c) goto done;
        entry=&prefix->entry;
    }
    r->stage=2;
    rc=vm_monitor_caller(&bus,s->base,entry,&r->args,&r->handoff);
    if (rc || r->args.stop!=s->base+0x76024) goto done;
    r->stage=3;
    rc=vm_sptm_shared_export_state_at_reference(&bus,s->base,r->args.stop,&r->handoff,
                                                8,&r->shared,&r->exit);
    if (rc || r->shared.stop!=s->base+0x760f0) goto done;
    if (tail) {
        r->stage=6;
        rc=vm_sptm_boot_args_tail_reference(&bus,s->base,&r->exit,&tags,&tail->result,&tail->frame);
        if (rc || !tail->result.returned || tail->result.stop!=s->base+0x75d54) goto done;
    }
    if (fields) {
        r->stage=7;
        vm_monitor_return *next=&fields->update;
        rc=vm_sptm_boot_cpu_fields(&bus,s->base,&tail->frame,&next->result,&next->frame);
        if (rc || next->result.stop!=s->base+0x75de8 || !(next->frame.known_mask&(1<<8))) goto done;
        fields->record=next->frame.x[8];
        if (fields->record>UINT64_MAX-0x448 ||
            !vm_monitor_region_read(&p.memory,fields->record+0x410,&fields->byte410,1) ||
            !vm_monitor_region_read(&p.memory,fields->record+0x438,&fields->byte438,1) ||
            !vm_monitor_region_read(&p.memory,fields->record+0x440,&fields->word440,8)) goto done;
    }
    r->stage=4;
    r->address=s->base+0xa5018;
    *out=v;
done:
    r->regions=p.memory.count;
    r->memory_status=p.memory.status;
    r->missing=p.memory.missing;
    r->width=p.memory.width;
    vm_monitor_regions_close(&p.memory);
    if (!*out) vm_monitor_publication_release(v);
    return rc ? rc : (*out ? 0 : -3);
}

int vm_monitor_publish(const vm_monitor_source *s,const sptm_boot_allocate_state *entry,
                       vm_monitor_publish_result *r,vm_monitor_publication **out) {
    return publish(s,entry,NULL,r,NULL,NULL,out);
}

int vm_monitor_publish_constructor(const vm_monitor_source *s,const sptm_boot_allocate_state *entry,
                                   vm_monitor_prefix *prefix,vm_monitor_publish_result *r,
                                   vm_monitor_publication **out) {
    if (!prefix) {
        if (out) *out=NULL;
        return -1;
    }
    *prefix=(vm_monitor_prefix){0};
    return publish(s,entry,prefix,r,NULL,NULL,out);
}

int vm_monitor_publish_return(const vm_monitor_source *s,const sptm_boot_allocate_state *entry,
                              vm_monitor_prefix *prefix,vm_monitor_publish_result *r,
                              vm_monitor_return *tail,vm_monitor_publication **out) {
    if (!prefix || !tail) {
        if (out) *out=NULL;
        return -1;
    }
    *prefix=(vm_monitor_prefix){0};
    *tail=(vm_monitor_return){0};
    return publish(s,entry,prefix,r,tail,NULL,out);
}

int vm_monitor_publish_current(const vm_monitor_source *s,const sptm_boot_allocate_state *entry,
                               vm_monitor_prefix *prefix,vm_monitor_publish_result *r,
                               vm_monitor_return *tail,vm_monitor_current_fields *fields,
                               vm_monitor_publication **out) {
    if (!prefix || !tail || !fields) {
        if (out) *out=NULL;
        return -1;
    }
    *prefix=(vm_monitor_prefix){0};
    *tail=(vm_monitor_return){0};
    *fields=(vm_monitor_current_fields){0};
    return publish(s,entry,prefix,r,tail,fields,out);
}
