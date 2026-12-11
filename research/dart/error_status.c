/* Independent behavioral reconstruction of SPTM class3/request9.
 * MMIO and resolved-registry lookup are explicit method services.  This does
 * not implement a GENTER transition or claim hardware W1C completion.
 */
#include <stdint.h>
#include <string.h>

enum { READ32=1, WRITE32=2, DSB=3, CPU_FEATURE=4 };
enum { RETURNED=0, INVALID_HANDLE=1, INVALID_INSTANCE=2, INVALID_REVISION=3,
       INVALID_MASK=4, SECONDARY_UNSUPPORTED=5, FEATURE_WRITE_TRAP=6,
       NEED_ERROR_READBACK=7, NEED_DIAG_RECOVERY=8 };
struct input {
    uint32_t revision, instances, instance, requested;
    uint32_t error, secondary, diag_lock, secondary_supported;
    uint32_t registry_valid, w1c_service;
    uint64_t cpu_features;
};
struct event { uint32_t kind, offset; uint64_t value; };
struct result {
    uint32_t status, count, effective_mask, final_error, final_secondary;
    struct event events[32];
};
static void emit(struct result *r,uint32_t kind,uint32_t offset,uint64_t value) {
    r->events[r->count++]=(struct event){kind,offset,value};
}
static int ordered_write(struct input *s,struct result *r,uint32_t offset,uint32_t value) {
    emit(r,WRITE32,offset,value);
    if(s->w1c_service) {
        if(offset==0x100)s->error&=~value;
        else s->secondary&=~value;
    }
    emit(r,DSB,0,0);
    emit(r,CPU_FEATURE,0,s->cpu_features);
    if(s->cpu_features&(UINT64_C(1)<<36)) {
        r->status=FEATURE_WRITE_TRAP;return 0;
    }
    return 1;
}
void dart_error_status(const struct input *input,struct result *r) {
    struct input s=*input;
    memset(r,0,sizeof(*r));
    r->final_error=s.error;r->final_secondary=s.secondary;
    if(!s.registry_valid){r->status=INVALID_HANDLE;return;}
    if(s.instance>=s.instances){r->status=INVALID_INSTANCE;return;}
    if(s.revision>=0x202){r->status=INVALID_REVISION;return;}
    uint32_t family=s.revision&0xfffeu;
    uint32_t allowed=family==0x100?0x7fdu:0x7fffu;
    emit(r,READ32,0x100,s.error);
    if(s.error&(1u<<19)) {
        if(!s.secondary_supported){r->status=SECONDARY_UNSUPPORTED;return;}
        emit(r,READ32,0x1c0,s.secondary);
        if(!ordered_write(&s,r,0x1c0,s.secondary))goto done;
    }
    uint32_t mask=s.requested&allowed;
    r->effective_mask=mask;
    if(__builtin_popcount(mask)!=1){r->status=INVALID_MASK;goto done;}
    if(!ordered_write(&s,r,0x100,mask))goto done;
    if(!s.w1c_service){r->status=NEED_ERROR_READBACK;goto done;}
    emit(r,READ32,0x100,s.error);
    if(!ordered_write(&s,r,0x100,mask))goto done;
    emit(r,READ32,0x100,s.error);
    if(family!=0x100) {
        emit(r,READ32,0x210,s.diag_lock);
        if(s.diag_lock&2)r->status=NEED_DIAG_RECOVERY;
    }
done:
    r->final_error=s.error;r->final_secondary=s.secondary;
}
