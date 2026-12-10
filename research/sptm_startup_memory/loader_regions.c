/* Readable original890a8..89384 and required-property callee72858.
 * Only query726a0 and PA fallback8d558 are external semantic services.
 * Required loader data remains caller-supplied runtime input, not a template
 * rewrite. The output lives in the actual65008..6502f target fields. */
#include "loader_regions.h"
#include <string.h>
struct loader {const struct loader_region_services *s;struct loader_region_result *o;uint64_t b;};
#define TRY(operation) do {int status_=(operation);if(status_)return status_;}while(0)
static int fault(struct loader *a,int status) {
    if(status)a->o->stop_pc=0;
    return status;
}
static int read_value(struct loader *a,uint64_t address,unsigned n,uint64_t *out) {
    uint8_t bytes[8];int rc=a->s->read(a->s->context,address,bytes,n);
    if(rc)return fault(a,rc);
    *out=0;for(unsigned i=0;i<n;i++)*out|=(uint64_t)bytes[i]<<(i*8);
    return 0;
}
static int write_value(struct loader *a,uint64_t address,unsigned n,uint64_t value) {
    uint8_t bytes[8];for(unsigned i=0;i<n;i++)bytes[i]=(uint8_t)(value>>(i*8));
    return fault(a,a->s->write(a->s->context,address,bytes,n));
}
static int diagnostic(struct loader *a,uint64_t entry,uint64_t origin,
                      uint64_t format,uint64_t name,uint64_t detail) {
    a->o->stop_pc=a->b+0x947d4;a->o->diagnostic_pc=a->b+entry;
    a->o->diagnostic_origin=a->b+origin;a->o->format=a->b+format;
    a->o->property=name;a->o->detail=detail;return 1;
}
static int query_property(struct loader *a,uint64_t caller,uint64_t name,int required,
                          struct loader_property *property) {
    uint64_t node,wrapper,dt,length;
    a->o->query_caller=a->b+caller;a->o->property=name;
    TRY(read_value(a,a->b+0x586f8,8,&node));
    if(!node)return diagnostic(a,0x94a84,required?0x728e0:0x89c34,0x6b1e,0,0);
    TRY(read_value(a,a->b+0x589a0,8,&wrapper));
    TRY(read_value(a,wrapper,8,&dt));TRY(read_value(a,wrapper+8,8,&length));
    uint64_t query=a->b+(required?0x728a0:0x892f0);
    if(!a->s->query){a->o->stop_pc=query;return 1;}
    int rc=a->s->query(a->s->context,query,node,name,dt,length,property);
    if(rc)return fault(a,rc);
    if(required&&property->status!=1)
        return diagnostic(a,0x94a44,0x728ec,0x6b34,name,(uint32_t)property->status);
    if(property->status==1&&property->size!=16)
        return diagnostic(a,0x94a84,required?0x72908:0x89d2c,0x8146,name,property->size);
    return 0;
}
static int physical_to_virtual(struct loader *a,uint64_t physical,
                               uint64_t fallback_site,uint64_t *virtual) {
    uint64_t flags,base,pa,count;
    TRY(read_value(a,a->b+0xa53f8,8,&flags));
    if(!(flags&0x100)) {
        TRY(read_value(a,a->b+0x5bb40,8,&pa));TRY(read_value(a,a->b+0x59220,8,&base));
        *virtual=physical-pa+base;return 0;
    }
    TRY(read_value(a,a->b+0xa5a58,4,&count));
    for(uint64_t i=0;i<count;i++) {
        uint64_t row=a->b+0xa5a60+i*24,pages;
        TRY(read_value(a,row,8,&pa));
        if(physical<pa)continue;
        TRY(read_value(a,row+16,4,&pages));
        if(physical>=pa+(pages<<14))continue;
        TRY(read_value(a,row+8,8,&base));*virtual=physical-pa+base;return 0;
    }
    if(!a->s->physical_fallback){a->o->stop_pc=a->b+fallback_site;return 1;}
    int rc=a->s->physical_fallback(a->s->context,a->b+fallback_site,physical,virtual);
    if(rc)return fault(a,rc);
    return 0;
}
/* Preserve the target's observable byte-store order, including partial state
 * if a byte callback fails. The final value is a little-endian64-bit field. */
static int store_region(struct loader *a,uint64_t address,uint64_t value) {
    static const uint8_t order[8]={0,5,3,2,1,4,7,6};
    for(unsigned i=0;i<8;i++)TRY(write_value(a,address+order[i],1,value>>(8*order[i])));
    return 0;
}
int sptm_loader_regions(const struct loader_region_services *s,uint64_t b,
                        struct loader_region_result *out) {
    struct loader a={s,out,b};memset(out,0,sizeof *out);
    static const uint32_t names[3]={0x66ec,0x66f4,0x66fe};
    static const uint32_t callers[3]={0x890b0,0x89164,0x8920c};
    static const uint32_t fallback[3]={0x8910c,0x891bc,0x89264};
    for(unsigned i=0;i<3;i++) {
        struct loader_property property;uint64_t physical,virtual;
        TRY(query_property(&a,callers[i],b+names[i],1,&property));
        TRY(read_value(&a,property.address,8,&physical));
        TRY(physical_to_virtual(&a,physical,fallback[i],&virtual));
        TRY(store_region(&a,b+0x65010+i*8,virtual));
    }
    TRY(write_value(&a,b+0x65009,1,0));TRY(write_value(&a,b+0x65008,1,3));
    TRY(write_value(&a,b+0x6500b,1,0));TRY(write_value(&a,b+0x6500a,1,0));
    struct loader_property debug;uint64_t virtual=0;
    TRY(query_property(&a,0x892f0,b+0x6705,0,&debug));
    if(debug.status==1&&debug.address) {
        uint64_t physical;TRY(read_value(&a,debug.address,8,&physical));
        TRY(physical_to_virtual(&a,physical,0x89374,&virtual));
    }
    TRY(write_value(&a,b+0x65028,8,virtual));out->stop_pc=b+0x89384;return 0;
}
