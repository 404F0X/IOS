#include "monitor_cpu_inventory.h"
#include "secure_dt.h"
#include <string.h>

#define K(x) (UINT64_C(0xfffffe0000000000) + UINT64_C(0x##x))
#define STACK UINT64_C(0x1000000)
#define KEY UINT64_C(0x2000000)
#define OUTPUT UINT64_C(0x2000100)
#define RETURN UINT64_C(0x3000000)

typedef struct {
    vm_monitor_regions memory;
    vm_monitor_cpu_inventory_result *result;
    unsigned char stack[0x4000], output[16];
    const char *key;
} query;

static uint64_t little(const unsigned char *p, unsigned width) {
    uint64_t value = 0;
    for (unsigned i = 0; i < width; ++i) value |= (uint64_t)p[i] << (8 * i);
    return value;
}

static int within(uint64_t address, size_t width, uint64_t base, size_t size) {
    return width <= size && address >= base && address - base <= size - width;
}

static int query_read(void *ctx, uint64_t pc, uint64_t address, unsigned width, uint64_t *out) {
    query *q = ctx;
    (void)pc;
    const unsigned char *p = NULL;
    if (within(address, width, STACK, sizeof q->stack)) p = q->stack + (address - STACK);
    else if (within(address, width, OUTPUT, sizeof q->output)) p = q->output + (address - OUTPUT);
    else if (q->key && within(address, width, KEY, strlen(q->key) + 1))
        p = (const unsigned char *)q->key + (address - KEY);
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
    if (within(address, width, STACK, sizeof q->stack)) p = q->stack + (address - STACK);
    else if (within(address, width, OUTPUT, sizeof q->output)) p = q->output + (address - OUTPUT);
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
        q->result->status = q->memory.status ? VM_CPU_INVENTORY_READ : VM_CPU_INVENTORY_HELPER;
        q->result->dt_status = r.status;
        q->result->dt_stop = r.stop;
        q->result->missing = r.missing;
        q->result->width = r.width;
        return 0;
    }
    *value = r.value;
    return 1;
}

/* 1 present, 0 absent, -1 dependency/error. */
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
    if (!within(address,bytes,q->result->tree,(size_t)q->result->tree_bytes)) {
        q->result->status=VM_CPU_INVENTORY_LAYOUT;
        q->result->missing=address; q->result->width=bytes;
        return 0;
    }
    if (bytes && !vm_monitor_region_read(&q->memory,address,out,bytes)) {
        q->result->status=VM_CPU_INVENTORY_READ;
        return 0;
    }
    return 1;
}

static int number(query *q, uint64_t node, const char *name, uint64_t *out, unsigned *fields, unsigned bit) {
    uint64_t data, size;
    int rc=property(q,node,name,&data,&size);
    if (rc<=0) return rc;
    unsigned char raw[8];
    if (!size || size>sizeof raw) {
        q->result->status=VM_CPU_INVENTORY_LAYOUT;
        q->result->missing=data; q->result->width=size;
        return -1;
    }
    if (!read_data(q,data,raw,(size_t)size)) return -1;
    *out=little(raw,(unsigned)size); *fields|=bit;
    return 1;
}

static int text(query *q,uint64_t node,const char *name,char *out,size_t capacity,
                uint64_t *bytes,unsigned *fields,unsigned field,unsigned truncated) {
    uint64_t data,size;
    int rc=property(q,node,name,&data,&size);
    if (rc<=0) return rc;
    *bytes=size;
    size_t n=size<capacity ? (size_t)size : capacity-1;
    if (!read_data(q,data,out,n)) return -1;
    out[n]=0;
    *fields|=field;
    if (size>=capacity) *fields|=truncated;
    return 1;
}

int vm_monitor_cpu_inventory(vm_monitor_read physical,void *context,
    uint64_t count_pa,uint64_t rows_pa,uint64_t tree_va,uint64_t tree_bytes,
    vm_monitor_cpu_inventory_row *rows,size_t capacity,
    vm_monitor_cpu_inventory_result *r) {
    if (!r) return VM_CPU_INVENTORY_ARGUMENT;
    *r=(vm_monitor_cpu_inventory_result){.tree=tree_va,.tree_bytes=tree_bytes};
    if (!physical || (!rows && capacity) || !tree_bytes || tree_bytes>SIZE_MAX ||
        tree_va>UINT64_MAX-tree_bytes) return r->status=VM_CPU_INVENTORY_ARGUMENT;
    query q={.result=r};
    if (vm_monitor_regions_open(&q.memory,physical,context,count_pa,rows_pa)) {
        r->status=VM_CPU_INVENTORY_READ; goto done;
    }
    unsigned char raw[4];
    if (!read_data(&q,tree_va+4,raw,4)) goto done;
    uint64_t children=little(raw,4),node;
    if (children>tree_bytes/8) {r->status=VM_CPU_INVENTORY_LAYOUT;goto done;}
    if (!skip(&q,tree_va,0,&node)) goto done;
    for (uint64_t i=0;i<children;++i) {
        char name[64]={0}; uint64_t bytes=0; unsigned fields=0;
        int rc=text(&q,node,"name",name,sizeof name,&bytes,&fields,1,2);
        if (rc<0) goto done;
        if (rc && !(fields&2) && !strcmp(name,"cpus")) {r->cpus=node; ++r->cpus_matches;}
        if (!skip(&q,node,1,&node)) goto done;
    }
    if (!r->cpus_matches) {r->status=VM_CPU_INVENTORY_CPUS_ABSENT;goto done;}
    if (r->cpus_matches>1) {r->status=VM_CPU_INVENTORY_CPUS_AMBIGUOUS;goto done;}
    if (!read_data(&q,r->cpus+4,raw,4)) goto done;
    r->declared_children=little(raw,4);
    if (r->declared_children>tree_bytes/8) {r->status=VM_CPU_INVENTORY_LAYOUT;goto done;}
    if (!skip(&q,r->cpus,0,&node)) goto done;
    for (uint64_t i=0;i<r->declared_children;++i) {
        if (i>=capacity) {r->status=VM_CPU_INVENTORY_CAPACITY;goto done;}
        vm_monitor_cpu_inventory_row *row=&rows[i];
        *row=(vm_monitor_cpu_inventory_row){.node=node};
        if (text(&q,node,"name",row->name,sizeof row->name,&row->name_bytes,&row->fields,
                 VM_CPU_INVENTORY_NAME,VM_CPU_INVENTORY_NAME_TRUNCATED)<0 ||
            number(&q,node,"cpu-id",&row->cpu_id,&row->fields,VM_CPU_INVENTORY_ID)<0 ||
            number(&q,node,"reg",&row->reg,&row->fields,VM_CPU_INVENTORY_REG)<0 ||
            number(&q,node,"cluster-id",&row->cluster_id,&row->fields,VM_CPU_INVENTORY_CLUSTER_ID)<0 ||
            text(&q,node,"cluster-type",row->cluster_type,sizeof row->cluster_type,&row->cluster_type_bytes,
                 &row->fields,VM_CPU_INVENTORY_CLUSTER_TYPE,VM_CPU_INVENTORY_CLUSTER_TYPE_TRUNCATED)<0 ||
            text(&q,node,"device_type",row->device_type,sizeof row->device_type,&row->device_type_bytes,
                 &row->fields,VM_CPU_INVENTORY_DEVICE_TYPE,VM_CPU_INVENTORY_DEVICE_TYPE_TRUNCATED)<0 ||
            text(&q,node,"state",row->state,sizeof row->state,&row->state_bytes,&row->fields,
                 VM_CPU_INVENTORY_STATE,VM_CPU_INVENTORY_STATE_TRUNCATED)<0) goto done;
        ++r->completed;
        if (!skip(&q,node,1,&node)) goto done;
    }
    r->cpus_end=node;
done:
    r->reads=q.memory.reads; r->bytes=q.memory.bytes; r->memory_status=q.memory.status;
    if (q.memory.status) {r->missing=q.memory.missing;r->width=q.memory.width;}
    vm_monitor_regions_close(&q.memory);
    return r->status;
}
