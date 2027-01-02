/* Observable TXM data accesses in 18438..18460, 18470..184AC and 23A00.
 * The command field address is a software projection, not a captured call. */
#include "command.h"
#include <string.h>

int txm_command_project(const uint8_t *carrier,size_t size,uint64_t base,
                        txm_command_view *out) {
    if (!carrier || !out || size<2 || base>UINT64_MAX-108) return -1;
    *out=(txm_command_view){0};
    out->revision=(unsigned)carrier[0]|((unsigned)carrier[1]<<8);
    if (out->revision!=2 && out->revision!=3) return -2;
    out->capacity=out->revision==2?608:1024;
    out->total=128+out->capacity;
    out->complete=size>=out->total;
    if (size<=108) return 1;
    out->available=size-108<out->capacity?size-108:out->capacity;
    const uint8_t *start=carrier+108;
    const uint8_t *end=memchr(start,0,out->available);
    if (!end) return 1;
    out->pointer=base+108;
    out->length=(uint64_t)(end-start);
    return 0;
}

static int missing(txm_command_result *s,uint32_t pc,uint64_t a,unsigned n) {
    s->stop=pc;
    s->missing=a;
    s->width=n;
    return 1;
}

static uint64_t scalar(const uint8_t v[8]) {
    uint64_t x=0;
    for (unsigned i=0;i<8;i++) x|=(uint64_t)v[i]<<(8*i);
    return x;
}

int txm_command_publish(txm_command_read read,txm_command_write write,void *ctx,
                        uint64_t image,uint64_t input,txm_command_result *s) {
    if (!s || !read || !write) return -1;
    *s=(txm_command_result){0};
    uint8_t raw[8];
    uint64_t slot=image+0x10670;
    if (!read(ctx,0x1844c,slot,8,raw)) return missing(s,0x1844c,slot,8);
    if (scalar(raw)) {s->stop=0x18464;return 2;}
    if (!read(ctx,0x18454,input+0x58,8,raw)) return missing(s,0x18454,input+0x58,8);
    if (!write(ctx,0x18458,slot,8,raw)) return missing(s,0x18458,slot,8);
    s->address=scalar(raw);
    s->published=1;
    s->stop=0x18460;
    return 0;
}

int txm_command_length(txm_command_read read,void *ctx,uint64_t image,
                       uint64_t query,txm_command_result *s) {
    if (!s || !read) return -1;
    *s=(txm_command_result){0};
    uint8_t data[8];
#define READ(pc,a,n,dest) do { if (!read(ctx,pc,a,n,dest)) return missing(s,pc,a,n); } while (0)
    READ(0x18488,query,1,data);
    if (data[0]!='-') {s->stop=0x185b0;return 2;}
    READ(0x184a0,image+0x10670,8,data);
    int rc=txm_vector_length(read,ctx,image,scalar(data),s);
    if (!rc) s->stop=0x184ac;
    return rc;
}

int txm_vector_length(txm_command_read read,void *ctx,uint64_t image,
                      uint64_t address,txm_command_result *s) {
    if (!s || !read) return -1;
    *s=(txm_command_result){.address=address};
    uint8_t data[16],index[16],mask[16];
    uint64_t offset=s->address&15,block=s->address-offset;
    READ(0x23a08,block,16,data);
    READ(0x23a10,image+0x23940,16,index);
    READ(0x23a1c,image+0x23950-offset,16,mask);
    for (unsigned i=0;i<16;i++) data[i]|=mask[i];
    for (;;) {
        s->vectors++;
        unsigned best=255;
        for (unsigned i=0;i<16;i++)
            if (!data[i] && index[i]<best) best=index[i];
        if (best!=255) {
            s->length=block-s->address+best;
            s->stop=0x23a5c;
            return 0;
        }
        block+=16;
        READ(0x23a30,block,16,data);
    }
#undef READ
}
