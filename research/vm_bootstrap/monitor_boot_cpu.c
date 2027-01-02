#include "monitor_boot_cpu.h"
#include "secure_dt.h"
#include <string.h>

#define K(x) (UINT64_C(0xfffffe0000000000) + UINT64_C(0x##x))
#define STACK UINT64_C(0x1000000)
#define KEY UINT64_C(0x2000000)
#define OUTPUT UINT64_C(0x2000100)
#define RETURN UINT64_C(0x3000000)

typedef struct {
    vm_monitor_regions memory;
    vm_monitor_boot_cpu_result *result;
    unsigned char stack[0x4000], output[16];
    const char *key;
} query;

static uint64_t little(const unsigned char *p, unsigned width) {
    uint64_t value = 0;
    for (unsigned i = 0; i < width; ++i) value |= (uint64_t)p[i] << (8 * i);
    return value;
}

static int within(uint64_t address, unsigned width, uint64_t base, size_t size) {
    return width <= size && address >= base && address - base <= size - width;
}

static int query_read(void *ctx, uint64_t pc, uint64_t address, unsigned width, uint64_t *out) {
    query *q = ctx;
    (void)pc;
    const unsigned char *p = NULL;
    if (within(address, width, STACK, sizeof q->stack)) p = q->stack + address - STACK;
    else if (within(address, width, OUTPUT, sizeof q->output)) p = q->output + address - OUTPUT;
    else if (q->key && within(address, width, KEY, strlen(q->key) + 1))
        p = (const unsigned char *)q->key + address - KEY;
    if (p) { *out = little(p, width); return 1; }
    if (address == K(7ad53d8) && width == 8) { *out = q->result->tree; return 1; }
    if (address == K(7ad53e8) && width == 8) {
        *out = q->result->tree + q->result->tree_bytes;
        return 1;
    }
    if (width > 8 || !within(address, width, q->result->tree, (size_t)q->result->tree_bytes)) return 0;
    unsigned char raw[8];
    if (!vm_monitor_region_read(&q->memory, address, raw, width)) return 0;
    *out = little(raw, width);
    return 1;
}

static int query_write(void *ctx, uint64_t pc, uint64_t address, unsigned width, uint64_t value) {
    query *q = ctx;
    (void)pc;
    unsigned char *p = NULL;
    if (within(address, width, STACK, sizeof q->stack)) p = q->stack + address - STACK;
    else if (within(address, width, OUTPUT, sizeof q->output)) p = q->output + address - OUTPUT;
    if (!p || width > 8) return 0;
    for (unsigned i = 0; i < width; ++i) p[i] = (unsigned char)(value >> (8 * i));
    return 1;
}

static int call(query *q, uint64_t entry, uint64_t x[31], uint64_t *value) {
    mapper_bus bus = {.opaque=q, .read=query_read, .write=query_write};
    secure_dt_result r;
    int rc = vm_secure_dt_reference(&bus, entry, x, STACK + sizeof q->stack,
                                    RETURN, 7, NULL, NULL, &r);
    q->result->dt_reads += r.reads;
    if (rc || !r.returned) {
        q->result->status = q->memory.status ? VM_BOOT_CPU_READ : VM_BOOT_CPU_DT_HELPER;
        q->result->dt_status = r.status;
        q->result->dt_stop = r.stop;
        q->result->missing = r.missing;
        q->result->width = r.width;
        return 0;
    }
    *value = r.value;
    return 1;
}

/* Returns 1 for present, 0 for absent, -1 for a real helper dependency. */
static int property(query *q, uint64_t node, const char *name, uint64_t *data, uint64_t *size) {
    uint64_t x[31] = {0}, value;
    q->key = name;
    memset(q->output, 0, sizeof q->output);
    x[0]=node; x[1]=KEY; x[2]=OUTPUT; x[3]=OUTPUT+8;
    x[4]=q->result->tree; x[5]=q->result->tree_bytes;
    if (!call(q, K(8700d6c), x, &value)) return -1;
    if (value != 1) return 0;
    *data=little(q->output,8); *size=little(q->output+8,4);
    return 1;
}

static int skip(query *q, uint64_t node, int subtree, uint64_t *next) {
    uint64_t x[31] = {0};
    x[0] = node;
    return call(q, subtree ? K(8700f14) : K(8700c70), x, next);
}

static int read_data(query *q, uint64_t address, void *out, size_t bytes) {
    if (!bytes || bytes > q->result->tree_bytes || address < q->result->tree ||
        address - q->result->tree > q->result->tree_bytes - bytes) {
        q->result->status=VM_BOOT_CPU_LAYOUT;
        q->result->missing=address; q->result->width=bytes;
        return 0;
    }
    if (!vm_monitor_region_read(&q->memory,address,out,bytes)) {
        q->result->status=VM_BOOT_CPU_READ;
        return 0;
    }
    return 1;
}

static int number(query *q, uint64_t node, const char *name, uint64_t *out) {
    uint64_t data, size;
    int rc=property(q,node,name,&data,&size);
    if (rc<=0) return rc;
    unsigned char raw[8];
    if (!size || size>sizeof raw) {q->result->status=VM_BOOT_CPU_LAYOUT;return -1;}
    if (!read_data(q,data,raw,(size_t)size)) return -1;
    *out=little(raw,(unsigned)size);
    return 1;
}

static int text(query *q,uint64_t node,const char *name,char *out,size_t capacity,
                uint64_t *bytes,unsigned field,unsigned truncated) {
    uint64_t data,size;
    int rc=property(q,node,name,&data,&size);
    if (rc<=0) return rc;
    *bytes=size;
    size_t n=size<capacity ? (size_t)size : capacity-1;
    if (n && !read_data(q,data,out,n)) return -1;
    out[n]=0;
    q->result->fields|=field;
    if (size>=capacity) q->result->fields|=truncated;
    return 1;
}

int vm_monitor_boot_cpu(vm_monitor_read physical,void *ctx,
    const vm_monitor_boot_cpu_options *o,struct vm_monitor_slot *slots,size_t capacity,
    vm_monitor_boot_cpu_result *r) {
    if (!r) return VM_BOOT_CPU_ARGUMENT;
    *r=(vm_monitor_boot_cpu_result){.slot=UINT64_MAX,.cpu_id=UINT64_MAX};
    if (!physical || !o || !slots || !capacity || !o->tree_bytes ||
        o->current_record>UINT64_MAX-0xdca || o->args>UINT64_MAX-16 || o->tree_bytes>SIZE_MAX)
        return r->status=VM_BOOT_CPU_ARGUMENT;
    r->record=o->current_record; r->tree_bytes=o->tree_bytes;
    int rc=vm_monitor_physical_slots(physical,ctx,o->count_pa,o->rows_pa,o->args,
                                      slots,capacity,&r->slots);
    if (rc) {
        r->memory_status=r->slots.memory_status; r->missing=r->slots.missing; r->width=r->slots.width;
        return r->status=VM_BOOT_CPU_SLOTS;
    }
    for (uint64_t i=0;i<r->slots.completed;++i) if (slots[i].record==o->current_record) {
        r->slot=i; ++r->slot_matches;
    }
    if (!r->slot_matches) return r->status=VM_BOOT_CPU_SLOT_ABSENT;
    if (r->slot_matches>1) return r->status=VM_BOOT_CPU_SLOT_AMBIGUOUS;
    query q={.result=r};
    rc=vm_monitor_regions_open(&q.memory,physical,ctx,o->count_pa,o->rows_pa);
    if (rc) {r->status=VM_BOOT_CPU_READ;goto done;}
    unsigned char raw[8];
    if (!vm_monitor_region_read(&q.memory,o->current_record+0xdc0,raw,8)) {r->status=VM_BOOT_CPU_READ;goto done;}
    r->affinity=little(raw,8);
    if (!vm_monitor_region_read(&q.memory,o->current_record+0xdc8,raw,2)) {r->status=VM_BOOT_CPU_READ;goto done;}
    r->ordinal=little(raw,2);
    if (!vm_monitor_region_read(&q.memory,o->args+8,raw,8)) {r->status=VM_BOOT_CPU_READ;goto done;}
    r->tree=little(raw,8);
    if (r->tree>UINT64_MAX-r->tree_bytes) {r->status=VM_BOOT_CPU_LAYOUT;goto done;}
    if (!read_data(&q,r->tree+4,raw,4)) goto done;
    uint64_t children=little(raw,4),node;
    if (children>r->tree_bytes/8) {r->status=VM_BOOT_CPU_LAYOUT;goto done;}
    if (!skip(&q,r->tree,0,&node)) goto done;
    for (uint64_t i=0;i<children;++i) {
        char name[64]={0}; uint64_t bytes=0; unsigned fields=r->fields;
        rc=text(&q,node,"name",name,sizeof name,&bytes,VM_BOOT_CPU_NAME,VM_BOOT_CPU_NAME_TRUNCATED);
        r->fields=fields;
        if (rc<0) goto done;
        if (rc && !strcmp(name,"cpus")) {r->cpus=node;break;}
        if (!skip(&q,node,1,&node)) goto done;
    }
    if (!r->cpus) {r->status=VM_BOOT_CPU_NODE_ABSENT;goto done;}
    if (!read_data(&q,r->cpus+4,raw,4)) goto done;
    children=little(raw,4);
    if (children>r->tree_bytes/8) {r->status=VM_BOOT_CPU_LAYOUT;goto done;}
    if (!skip(&q,r->cpus,0,&node)) goto done;
    for (uint64_t i=0;i<children;++i) {
        uint64_t affinity;
        ++r->cpu_nodes;
        rc=number(&q,node,"reg",&affinity);
        if (rc<0) goto done;
        if (rc && affinity==r->affinity) {
            ++r->node_matches;
            if (r->node_matches==1) {
                r->node=node;
                rc=number(&q,node,"cpu-id",&r->cpu_id);
                if (rc<0) goto done;
                if (rc) r->fields|=VM_BOOT_CPU_ID;
                if (text(&q,node,"name",r->name,sizeof r->name,&r->name_bytes,
                         VM_BOOT_CPU_NAME,VM_BOOT_CPU_NAME_TRUNCATED)<0) goto done;
                if (text(&q,node,"state",r->state,sizeof r->state,&r->state_bytes,
                         VM_BOOT_CPU_STATE,VM_BOOT_CPU_STATE_TRUNCATED)<0) goto done;
            }
        }
        if (!skip(&q,node,1,&node)) goto done;
    }
    if (!r->node_matches) r->status=VM_BOOT_CPU_NODE_ABSENT;
    else if (r->node_matches>1) r->status=VM_BOOT_CPU_NODE_AMBIGUOUS;
    else if (!(r->fields&VM_BOOT_CPU_ID)) r->status=VM_BOOT_CPU_ID_ABSENT;
done:
    r->reads=q.memory.reads; r->bytes=q.memory.bytes;
    r->memory_status=q.memory.status;
    if (q.memory.status) {r->missing=q.memory.missing;r->width=q.memory.width;}
    vm_monitor_regions_close(&q.memory);
    return r->status;
}
