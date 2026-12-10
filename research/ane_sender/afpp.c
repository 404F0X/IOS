/* Readable AP205 wire writer and pre-content server consumer semantics. */
#include "afpp.h"
#include <string.h>

static void put_le(uint8_t *out,uint64_t value,unsigned bytes) {
    for(unsigned n=0;n<bytes;n++)out[n]=(uint8_t)(value>>(n*8));
}
static int stopped(struct afpp_stop *s,int status,uint64_t pc,
                   unsigned operation,uint64_t address,unsigned width,uint64_t argument) {
    *s=(struct afpp_stop){pc,address,argument,width,operation};
    return status;
}

int afpp_write_descriptor(uint8_t out[48],const struct afpp_ap_input *in,struct afpp_stop *s) {
    memset(out,0,48);
    put_le(out,1,4);
    if(!(in->known_fields&AFPP_KNOWN_MODE))
        return stopped(s,AFPP_NEEDS_INPUT,UINT64_C(0xfffffe0008f05cb4),
                       AFPP_READ,in->driver_mode_address,1,0);
    put_le(out+0x10,in->driver_mode?3:1,4);
    if(!(in->known_fields&AFPP_KNOWN_PHYSICAL))
        return stopped(s,AFPP_NEEDS_INPUT,UINT64_C(0xfffffe0008f05cc8),
                       AFPP_READ,in->surface_descriptor_address+0x10,8,0);
    put_le(out+0x18,in->physical_address,8);
    if(!(in->known_fields&AFPP_KNOWN_LENGTH))
        return stopped(s,AFPP_NEEDS_INPUT,UINT64_C(0xfffffe0008f05cd0),
                       AFPP_READ,in->surface_descriptor_address,8,0);
    put_le(out+0x20,in->length,8);
    memset(s,0,sizeof(*s));
    return AFPP_READY;
}
int afpp_write_packet(uint8_t out[56],const struct afpp_ap_input *in,struct afpp_stop *s) {
    memset(out,0,8);
    put_le(out+4,0x205,2);
    return afpp_write_descriptor(out+8,in,s);
}

int afpp_server_prefix(struct afpp_server *server,uint64_t command,uint64_t length,
                       const struct afpp_services *svc,uint64_t *program_pa,struct afpp_stop *s) {
    /* Diagnostic/log calls are external operations, not silently skipped. */
    if((int32_t)server->log_level>=0x32)
        return stopped(s,AFPP_NEEDS_INPUT,0x8852c,AFPP_LOG,0,0,server->loaded);
    if(server->log_level&(UINT32_C(1)<<30))
        return stopped(s,AFPP_NEEDS_INPUT,0x88540,AFPP_READ,0x508840,8,0);
    if(!command)
        return stopped(s,AFPP_DIAGNOSTIC,0x885e4,AFPP_ASSERT,0,0,0x12a);
    if(length!=0x40)
        return stopped(s,AFPP_DIAGNOSTIC,0x8862c,AFPP_ASSERT,0,0,0x12b);
    if(server->loaded)
        return stopped(s,AFPP_DIAGNOSTIC,0x8857c,AFPP_LOG,0,0,0x12f);
    if(server->running)
        return stopped(s,AFPP_DIAGNOSTIC,0x8867c,AFPP_LOG,0,0,0x137);
    if(!server->scratch) {
        uint64_t allocated;
        if(!svc || !svc->allocate || !svc->allocate(svc->context,0xc110,&allocated))
            return stopped(s,AFPP_NEEDS_INPUT,0x886f0,AFPP_ALLOCATE,0,0,0xc110);
        server->scratch=allocated;
        if(!allocated)
            return stopped(s,AFPP_DIAGNOSTIC,0x88768,AFPP_ASSERT,0,0,0x140);
    }
    uint64_t pa;
    if(!svc || !svc->read64 || !svc->read64(svc->context,command+0x28,&pa))
        return stopped(s,AFPP_NEEDS_INPUT,0x886fc,AFPP_READ,command+0x28,8,0);
    *program_pa=pa;
    return stopped(s,AFPP_NEEDS_REMAINDER,0x88700,AFPP_NO_OPERATION,0,0,0);
}
