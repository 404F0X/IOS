/* 21G101 TXM 1b23c..1b258 diagnostic call and model lookup at 20e64.
 * Input is a serialized runtime ADT. The storage bound may be much smaller
 * than the capacity published by the caller. */
#include "start.h"
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static uint32_t get32(const unsigned char *p) {
    uint32_t n;
    memcpy(&n,p,sizeof n);
    return n;
}

int txm_device_model(txm_log_state *s,unsigned char *log,const unsigned char *tree,
                     size_t bytes,uint8_t *identity) {
    if (!s->dt_ready || !s->dt || !tree || !identity || !log ||
        !s->base || s->capacity<TXM_LOG_BYTES) return -1;
    if (s->dt_length<bytes) bytes=(size_t)s->dt_length;
    if (bytes<8) return -2;
    uint32_t count=get32(tree);
    const char *model=NULL;
    size_t offset=8;
    for (uint32_t i=0;i<count;i++) {
        if (bytes-offset<36) return -2;
        const unsigned char *property=tree+offset;
        size_t n=get32(property+32);
        offset+=36;
        if (n>bytes-offset) return -2;
        if (!memcmp(property,"model",6)) {
            if (!memchr(tree+offset,0,n)) return -3;
            model=(const char *)(tree+offset);
            break;
        }
        size_t padding=(4-(n&3))&3;
        if (padding>bytes-offset-n) return -2;
        offset+=n+padding;
    }
    /* 24e88 is substring search. The first matching family wins. */
    static const char *const families[]={
        "Mac","iPhone","iPad","Watch","AppleTV","RealityDevice","iBridge"
    };
    uint8_t kind=1;
    if (!model) {
        if (txm_log_publish(s,log,"unable to find model property in /")) return -4;
    } else {
        for (unsigned i=0;i<sizeof families/sizeof *families;i++)
            if (strstr(model,families[i])) {
                kind=(uint8_t)i;
                break;
            }
    }
    *identity=kind;
    char message[TXM_SLOT_SIZE];
    int n=snprintf(message,sizeof message,"resolved device type identity: %u",(unsigned)kind);
    if (n<0 || n>=TXM_SLOT_SIZE) return -4;
    return txm_log_publish(s,log,message);
}
