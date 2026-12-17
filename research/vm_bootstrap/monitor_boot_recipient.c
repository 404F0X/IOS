#include "monitor_boot_recipient.h"
#include <string.h>

#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
static int byte(vm_monitor_boot_recipient_result *r,uint64_t address,
                unsigned char **value,unsigned char **written) {
    const uint64_t bases[7]={K(79d89e8),K(79d8e68),K(7a65650),K(7ad54b0),
                            K(79d8ff0),K(79d8948),r->sp-16};
    const size_t sizes[7]={sizeof(r->boot),sizeof(r->args),8,8,8,8,sizeof(r->stack)};
    unsigned char *values[7]={r->boot,r->args,r->globals,r->globals+8,r->globals+16,r->globals+24,r->stack};
    unsigned char *masks[7]={r->boot_written,r->args_written,r->globals_written,
        r->globals_written+8,r->globals_written+16,r->globals_written+24,r->stack_written};
    for(unsigned i=0;i<7;i++)if(address>=bases[i] && address-bases[i]<sizes[i]) {
        *value=values[i]+(address-bases[i]);*written=masks[i]+(address-bases[i]);return 1;
    }
    return 0;
}
int vm_monitor_boot_recipient_read(void *opaque,uint64_t address,void *data,size_t width) {
    vm_monitor_boot_recipient_result *r=opaque;
    if(!r || !data || !width || width>UINT64_MAX-address)return 0;
    for(size_t i=0;i<width;i++) {
        unsigned char *value,*mask;
        if(!byte(r,address+i,&value,&mask) || !*mask) {
            r->missing=address+i;r->width=1;return 0;
        }
    }
    for(size_t i=0;i<width;i++) {
        unsigned char *value,*mask;
        if(!byte(r,address+i,&value,&mask))return 0;
        ((unsigned char *)data)[i]=*value;
    }
    return 1;
}
static int read_word(void *opaque,mapper_word pc,mapper_word address,unsigned width,mapper_word *out) {
    vm_monitor_boot_recipient_result *r=opaque;unsigned char raw[8];(void)pc;
    if(!out || !width || width>sizeof(raw) || !vm_monitor_boot_recipient_read(r,address,raw,width)) {
        r->missing=address;r->width=width;return 0;
    }
    *out=0;for(unsigned i=0;i<width;i++)*out|=(mapper_word)raw[i]<<(i*8);
    r->reads++;return 1;
}
static int write_word(void *opaque,mapper_word pc,mapper_word address,unsigned width,mapper_word value) {
    vm_monitor_boot_recipient_result *r=opaque;(void)pc;
    unsigned char *values[8],*masks[8];
    if(!width || width>8 || width>UINT64_MAX-address)goto missing;
    for(unsigned i=0;i<width;i++)if(!byte(r,address+i,&values[i],&masks[i]))goto missing;
    for(unsigned i=0;i<width;i++) {
        *values[i]=(unsigned char)(value>>(8*i));
        if(!*masks[i])r->written_bytes++;
        *masks[i]=1;
    }
    r->writes++;return 1;
missing:
    r->missing=address;r->width=width;return 0;
}
int vm_monitor_boot_recipient(vm_monitor_read physical,void *context,
    uint64_t count_pa,uint64_t rows_pa,uint64_t ro_header,uint64_t publication_address,
    uint64_t sp,uint64_t fp,unsigned char fill,vm_monitor_boot_recipient_result *out) {
    if(!out)return -1;
    memset(out,0,sizeof(*out));out->sp=sp;out->fp=fp;
    memset(out->boot,fill,sizeof(out->boot));memset(out->args,fill,sizeof(out->args));
    memset(out->globals,fill,sizeof(out->globals));memset(out->stack,fill,sizeof(out->stack));
    if(ro_header<0x4000 || ro_header-0x4000>UINT64_MAX-0x58258 || sp<16) {
        out->status=-1;return -1;
    }
    mapper_bus bus={.opaque=out,.read=read_word,.write=write_word};
    out->status=vm_monitor_kernel_copy(physical,context,count_pa,rows_pa,
        ro_header-0x4000+0x58258,publication_address,&bus,sp,fp,&out->copy);
    return out->status;
}
