#include "monitor_vm_prefix.h"
#include <string.h>

#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
const uint64_t vm_monitor_vm_prefix_globals[VM_PREFIX_GLOBALS]={
    K(7a64ca0),K(7a93b30),K(79d90f0),K(ab9bfb0),K(7a93b38),K(ab8edf8),K(aba1328),
    K(7a65690),K(7a9aa38),K(7a64c90),K(79d90e8),K(79d90f8),K(79d9100),
    K(79d9108),K(7a64c70),K(7a64c78),K(79d9110)};
typedef struct {
    vm_monitor_boot_recipient_result *ap;
    const unsigned char *config,*mask;
    vm_monitor_read monitor;void *context;vm_monitor_vm_prefix_result *r;
} Prefix;
static int within(uint64_t a,unsigned n,uint64_t start,uint64_t bytes) {
    return n && n<=bytes && a>=start && a-start<=bytes-n;
}
static int failure(Prefix *p,unsigned dependency,uint64_t a,unsigned n) {
    p->r->dependency=dependency;p->r->missing=a;p->r->width=n;return 0;
}
static int private_byte(vm_monitor_vm_prefix_result *r,uint64_t a,unsigned char **data,unsigned char **mask) {
    if(within(a,1,r->sp-VM_PREFIX_STACK_BYTES,VM_PREFIX_STACK_BYTES)) {
        uint64_t off=a-(r->sp-VM_PREFIX_STACK_BYTES);*data=r->stack+off;*mask=r->stack_written+off;return 1;
    }
    for(unsigned i=0;i<VM_PREFIX_GLOBALS;i++)if(within(a,1,vm_monitor_vm_prefix_globals[i],8)) {
        uint64_t off=i*8+a-vm_monitor_vm_prefix_globals[i];*data=r->globals+off;*mask=r->globals_written+off;return 1;
    }
    return 0;
}
static int read_word(void *opaque,mapper_word pc,mapper_word a,unsigned n,mapper_word *out) {
    Prefix *p=opaque;unsigned char data[8];(void)pc;
    if(!out || !n || n>8)return failure(p,VM_PREFIX_PRIVATE_HOLE,a,n);
    if(within(a,n,K(79d89e8),0x480)) {
        if(!p->r->allow_software_tail && !within(a,n,K(79d89e8),736))
            return failure(p,VM_PREFIX_PUBLIC_BOOT_LIMIT,a,n);
        if(!vm_monitor_boot_recipient_read(p->ap,a,data,n))return failure(p,VM_PREFIX_AP_HOLE,a,n);
        p->r->boot_reads++;
    } else if(within(a,n,K(79d8e68),0x188) || within(a,n,K(7a65650),8) ||
              within(a,n,K(7ad54b0),8) || within(a,n,K(79d8ff0),8) || within(a,n,K(79d8948),8)) {
        if(!vm_monitor_boot_recipient_read(p->ap,a,data,n))return failure(p,VM_PREFIX_AP_HOLE,a,n);
        p->r->boot_reads++;
    } else if(within(a,n,K(7ad6468),0x90)) {
        for(unsigned i=0;i<n;i++)if(!p->mask[a-K(7ad6468)+i])return failure(p,VM_PREFIX_CONFIG_HOLE,a,n);
        memcpy(data,p->config+(a-K(7ad6468)),n);p->r->config_reads++;
    } else {
        unsigned char *value,*mask;
        if(private_byte(p->r,a,&value,&mask)) {
            for(unsigned i=0;i<n;i++) {
                if(!private_byte(p->r,a+i,&value,&mask) || !*mask)return failure(p,VM_PREFIX_PRIVATE_HOLE,a,n);
                data[i]=*value;
            }
            p->r->private_reads++;
        } else {
            if(!p->monitor || !p->monitor(p->context,a,data,n))return failure(p,VM_PREFIX_MONITOR_HOLE,a,n);
            p->r->monitor_reads++;
        }
    }
    *out=0;for(unsigned i=0;i<n;i++)*out|=(mapper_word)data[i]<<(8*i);return 1;
}
static int write_word(void *opaque,mapper_word pc,mapper_word a,unsigned n,mapper_word value) {
    Prefix *p=opaque;unsigned char *data[8],*mask[8];(void)pc;
    if(!n || n>8)return failure(p,VM_PREFIX_PRIVATE_HOLE,a,n);
    for(unsigned i=0;i<n;i++)if(!private_byte(p->r,a+i,&data[i],&mask[i]))return failure(p,VM_PREFIX_PRIVATE_HOLE,a,n);
    for(unsigned i=0;i<n;i++) {
        *data[i]=(unsigned char)(value>>(8*i));if(!*mask[i])p->r->written_bytes++;*mask[i]=1;
    }
    p->r->writes++;return 1;
}
int vm_monitor_vm_prefix(vm_monitor_boot_recipient_result *ap,
    const unsigned char config[0x90],const unsigned char config_written[0x90],
    vm_monitor_read monitor_virtual,void *context,const mapper_word registers[31],
    mapper_word sp,unsigned allow_software_tail,vm_monitor_vm_prefix_result *out) {
    if(!out)return -1;
    memset(out,0,sizeof(*out));out->sp=sp;out->allow_software_tail=!!allow_software_tail;
    memset(out->globals,0xcc,sizeof(out->globals));memset(out->stack,0xcc,sizeof(out->stack));
    if(!ap || !config || !config_written || !registers || sp<VM_PREFIX_STACK_BYTES) {
        out->status=-1;return -1;
    }
    Prefix p={ap,config,config_written,monitor_virtual,context,out};
    mapper_bus bus={.opaque=&p,.read=read_word,.write=write_word};
    mapper_word x[31];memcpy(x,registers,sizeof(x));x[1]=K(79d89e8);
    out->status=vm_arm_vm_handoff_reference(&bus,K(814fedc),x,sp,K(8150028),7,NULL,NULL,&out->vm);
    return out->status;
}
