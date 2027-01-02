#include "monitor_kernel_config.h"

#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {
    vm_monitor_read read;
    void *context;
    const mapper_bus *recipient;
    vm_monitor_kernel_config_result *result;
} kernel_reader;

static int read_word(void *opaque,mapper_word pc,mapper_word address,
                     unsigned width,mapper_word *out) {
    kernel_reader *reader=opaque;
    unsigned char raw[8];
    (void)pc;
    if(!out || !width || width>sizeof(raw))return 0;
    if(!reader->read(reader->context,address,raw,width)) {
        reader->result->missing=address;
        reader->result->width=width;
        return 0;
    }
    reader->result->reads++;
    reader->result->bytes+=width;
    mapper_word value=0;
    for(unsigned i=0;i<width;i++)value|=(mapper_word)raw[i]<<(i*8);
    *out=value;return 1;
}
static int write_word(void *opaque,mapper_word pc,mapper_word address,
                      unsigned width,mapper_word value) {
    kernel_reader *reader=opaque;
    const mapper_bus *recipient=reader->recipient;
    if(!recipient->write(recipient->opaque,pc,address,width,value))return 0;
    reader->result->output_writes++;
    reader->result->output_bytes+=width;
    if(pc==K(8726980) && address==K(7ad6468) && width==1 && value==1)
        reader->result->published=1;
    return 1;
}
static int initialize(vm_monitor_read read,void *context,uint64_t args,
    const mapper_bus *recipient,vm_monitor_kernel_config_result *result) {
    result->stage=VM_KERNEL_CONFIG_INITIALIZE;
    kernel_reader reader={read,context,recipient,result};
    mapper_bus bus={.opaque=&reader,.read=read_word,.write=write_word};
    mapper_word registers[31]={0};registers[20]=args;
    int status=vm_libsptm_initialize_reference(&bus,K(814f824),registers,0,
        K(814f82c),7,NULL,NULL,&result->initialize);
    if(!status && result->initialize.returned)result->stage=VM_KERNEL_CONFIG_DONE;
    result->component_status=status;
    return status;
}
int vm_monitor_kernel_config_local(vm_monitor_read read,void *context,uint64_t args,
    const mapper_bus *recipient,vm_monitor_kernel_config_result *result) {
    if(!result)return -1;
    *result=(vm_monitor_kernel_config_result){.component_status=-1};
    if(!read || !recipient || !recipient->write || args>UINT64_MAX-0x15c)return -1;
    result->source=args+0xd0;
    return initialize(read,context,args,recipient,result);
}
int vm_monitor_kernel_config(vm_monitor_read physical,void *context,
    uint64_t count_pa,uint64_t rows_pa,uint64_t args,
    const mapper_bus *recipient,vm_monitor_kernel_config_result *result) {
    if(!result)return -1;
    *result=(vm_monitor_kernel_config_result){.stage=VM_KERNEL_CONFIG_REGIONS};
    if(!physical || !recipient || !recipient->write || args>UINT64_MAX-0x15c) {
        result->component_status=-1;return -1;
    }
    result->source=args+0xd0;
    vm_monitor_regions memory;
    int status=vm_monitor_regions_open(&memory,physical,context,count_pa,rows_pa);
    if(!status)status=initialize(vm_monitor_region_read,&memory,args,recipient,result);
    result->regions=memory.count;
    result->reads=memory.reads;result->bytes=memory.bytes;
    result->missing=memory.missing;result->width=memory.width;
    result->memory_status=memory.status;result->component_status=status;
    vm_monitor_regions_close(&memory);
    return status;
}
