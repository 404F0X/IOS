/* Independent wire implementation of pinned m1n1 HV._write_boot_args.
 * AsahiLinux/m1n1@1c6e5d8914628250709350418546f6bdc426f8cd,
 * proxyclient/m1n1/hv/__init__.py:1823-1837; tgtypes.py:6-82.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "sptm_bootargs_source.h"
#include <string.h>
static void put64(uint8_t *p,uint64_t v)
{ for(unsigned i=0;i<8;i++)p[i]=(uint8_t)(v>>(8*i)); }
static int missing(vm_sptm_bootargs_result *r,size_t n,size_t o,size_t w)
{
    if(n>=o+w)return 0;
    r->status=VM_BOOTARGS_MISSING_RAW;r->missing_offset=o;
    r->missing_width=w;r->available=n>o?n-o:0;return 1;
}
int vm_sptm_bootargs_source_reference(const uint8_t *raw,size_t raw_size,
    const vm_sptm_bootargs_layout *l,vm_sptm_bootargs_write write,
    void *context,vm_sptm_bootargs_result *r)
{
    uint8_t out[0x480];size_t cmd;
    if(!r)return VM_BOOTARGS_MISSING_ARGUMENT;
    memset(r,0,sizeof(*r));
    if((!raw&&raw_size)||!l){r->status=VM_BOOTARGS_MISSING_ARGUMENT;return r->status;}
    if(missing(r,raw_size,0,2))return r->status;
    r->revision=(uint32_t)raw[0]|((uint32_t)raw[1]<<8);
    if(r->revision>3){r->status=VM_BOOTARGS_UNSUPPORTED_REVISION;return r->status;}
    cmd=r->revision<=1?256:r->revision==2?608:1024;
    r->required_size=128+cmd;
    /* Original parse consumes all fields and padding, even fields overwritten. */
    const size_t offsets[]={2,4,8,16,24,32,40,48,56,64,72,80,88,92,96,104,108,
                            108+cmd,112+cmd,120+cmd};
    const size_t widths[]={2,4,8,8,8,8,8,8,8,8,8,8,4,4,8,4,cmd,4,8,8};
    for(size_t i=0;i<sizeof(offsets)/sizeof(offsets[0]);i++)
        if(missing(r,raw_size,offsets[i],widths[i]))return r->status;
    for(size_t i=108;i<108+cmd;i++)if(raw[i]&0x80){
        r->status=VM_BOOTARGS_NONASCII;r->missing_offset=i;r->missing_width=1;return r->status;
    }
    const uint64_t vbase=UINT64_C(0xfffffe0010000000)+(l->phys_base&((UINT64_C(32)<<20)-1));
    if(l->adt_base>=l->phys_base){
        if(l->adt_base-l->phys_base>UINT64_MAX-vbase){r->status=VM_BOOTARGS_BUILD_RANGE;return r->status;}
    }else if(l->phys_base-l->adt_base>vbase){r->status=VM_BOOTARGS_BUILD_RANGE;return r->status;}
    memcpy(out,raw,(size_t)r->required_size);
    /* Construct.Padding rebuilds zero bytes; all unmodified fields retain bytes. */
    memset(out+4,0,4);memset(out+92,0,4);memset(out+108+cmd,0,4);
    put64(out+8,vbase);put64(out+16,l->phys_base);put64(out+24,l->mem_size);
    put64(out+32,l->top_of_kernel_data);put64(out+96,l->adt_base-l->phys_base+vbase);
    r->updated_fields=31;
    if(l->bootargs_off>UINT64_MAX-l->guest_base){r->status=VM_BOOTARGS_BUILD_RANGE;return r->status;}
    r->write_address=l->guest_base+l->bootargs_off;r->write_size=r->required_size;
    if(!write||!write(context,r->write_address,out,(size_t)r->write_size)){
        r->status=VM_BOOTARGS_PUBLICATION_PENDING;return r->status;
    }
    r->status=VM_BOOTARGS_WRITTEN;return r->status;
}
