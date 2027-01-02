#include "monitor_kernel_copy.h"

#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {
    vm_monitor_regions *memory;
    const mapper_bus *recipient;
    vm_monitor_kernel_copy_result *result;
} copy_reader;

static int contains(uint64_t start,uint64_t size,uint64_t address,unsigned width) {
    return address>=start && width<=size && address-start<=size-width;
}
static int read_word(void *opaque,mapper_word pc,mapper_word address,
                     unsigned width,mapper_word *out) {
    copy_reader *reader=opaque;
    if(contains(reader->result->boot,0x480,address,width) ||
       contains(reader->result->args,0x188,address,width)) {
        unsigned char raw[8];
        if(!out || !width || width>sizeof(raw))return 0;
        if(!vm_monitor_region_read(reader->memory,address,raw,width))return 0;
        *out=0;
        for(unsigned i=0;i<width;i++)*out|=(mapper_word)raw[i]<<(8*i);
        return 1;
    }
    const mapper_bus *recipient=reader->recipient;
    if(!recipient->read(recipient->opaque,pc,address,width,out))return 0;
    reader->result->recipient_reads++;return 1;
}
static int write_word(void *opaque,mapper_word pc,mapper_word address,
                      unsigned width,mapper_word value) {
    copy_reader *reader=opaque;
    const mapper_bus *recipient=reader->recipient;
    if(!recipient->write(recipient->opaque,pc,address,width,value))return 0;
    reader->result->recipient_writes++;return 1;
}
int vm_monitor_kernel_copy(vm_monitor_read physical,void *context,
    uint64_t count_pa,uint64_t rows_pa,uint64_t boot,uint64_t args,
    const mapper_bus *recipient,uint64_t sp,uint64_t fp,
    vm_monitor_kernel_copy_result *result) {
    if(!result)return -1;
    *result=(vm_monitor_kernel_copy_result){.stage=VM_KERNEL_COPY_REGIONS,.boot=boot,.args=args};
    if(!physical || !recipient || !recipient->read || !recipient->write ||
       boot>UINT64_MAX-0x480 || args>UINT64_MAX-0x188) {
        result->component_status=-1;return -1;
    }
    vm_monitor_regions memory;
    int status=vm_monitor_regions_open(&memory,physical,context,count_pa,rows_pa);
    if(!status) {
        result->stage=VM_KERNEL_COPY_COPY;
        copy_reader reader={&memory,recipient,result};
        mapper_bus bus={.opaque=&reader,.read=read_word,.write=write_word};
        mapper_word x[31]={0};x[20]=boot;x[21]=args;x[29]=fp;
        status=vm_arm_vm_handoff_reference(&bus,K(814f6d8),x,sp,K(814f730),7,
                                          NULL,NULL,&result->copy);
        if(!status && result->copy.stop==K(814f730))result->stage=VM_KERNEL_COPY_DONE;
    }
    result->regions=memory.count;result->reads=memory.reads;result->bytes=memory.bytes;
    result->missing=memory.missing;result->width=memory.width;
    result->memory_status=memory.status;result->component_status=status;
    vm_monitor_regions_close(&memory);return status;
}
