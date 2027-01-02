#include "apfs_nx_metazone.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static uint32_t le32(const uint8_t*p){
    return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;
}
static uint64_t le64(const uint8_t*p){return le32(p)|(uint64_t)le32(p+4)<<32;}
static void put(uint8_t*p,uint64_t v,unsigned n){
    for(unsigned i=0;i<n;i++){p[i]=(uint8_t)v;v>>=8;}
}
static uint64_t minimum(uint64_t a,uint64_t b){return a<b?a:b;}
uint64_t apfs_nx_metazone_blocks(uint64_t total,uint32_t block_size){
    if(!block_size)return 0;
    uint64_t bytes=total>UINT64_MAX/block_size ? UINT64_C(1)<<42 : total*block_size;
    uint64_t scale=block_size>>12;
    if(!bytes||bytes<((scale*3)<<31))return 0;
    uint64_t budget;
    if(!(bytes>>34))budget=UINT64_C(0x20000000);
    else{
        const uint64_t tier=UINT64_C(0x1000000000); /* 64 GiB, not 16 GiB. */
        budget=minimum(bytes,tier)>>5;
        if(bytes>tier)budget+=minimum(bytes-tier,tier)/40;
        if(bytes>2*tier)budget+=minimum(bytes-2*tier,2*tier)>>7;
        if(bytes>4*tier)budget+=(bytes-4*tier)/160;
    }
    /* Unsigned multiplication follows MUL's 64-bit wrap, then the 1/4 cap. */
    return minimum(budget*scale,bytes>>2)/block_size;
}
static int address(uint64_t a,uint64_t n){return a&&!(a&7)&&a<=UINT64_MAX-n;}
int apfs_nx_metazone_initialize(const apfs_nx_metazone_config*c,
    const uint8_t sm[APFS_NX_METAZONE_SM_SIZE],const uint8_t data[4096],
    const uint8_t seed[4096],const uint32_t*chunks,size_t count,
    apfs_nx_metazone_output*out,uint32_t*changed,size_t capacity){
    if(!c||!sm||!data||!seed||!out||!chunks||!changed||capacity<count||
       count>SIZE_MAX/sizeof(*chunks)||!memchr(c->device_name,0,sizeof(c->device_name))||
       !address(c->nx_address,0x138)||!address(c->spaceman_address,APFS_NX_METAZONE_SM_SIZE)||
       !address(c->data_address,4096)||!address(c->allocation_address,4096)||!c->mutex_thread_id)
        return 22;
    uint64_t total=le64(data+0x30),width=le32(data+0x24);
    if(c->nx_flag_137||le32(data+0x20)!=4096||!(le32(data+0x90)&1)||
       le32(data+0x150)!=1||le64(data+0x60)||le64(sm+0x400)||
       sm[0x250]||sm[0x2b8]||le64(sm+0xd0)||!width||!total||
       le64(sm+0xc0)!=c->data_address||!le64(sm+0x3d0))return 45;
    /* The observed path validates all eight empty descriptors on each device. */
    for(unsigned i=0x158;i<0x9d8;i++)if(data[i])return 45;
    for(unsigned i=0;i<4;i++)if(sm[0x2c0+32*i+0x18])return 45;
    uint64_t blocks=apfs_nx_metazone_blocks(total,4096);
    if(!blocks||le64(data+0x38)<8)return 45;
    uint64_t first=(total-blocks)/width,last=(total-1)/width;
    if(last>=count||le64(data+0x38)>count)return 22;

    apfs_nx_metazone_output r;
    memset(&r,0,sizeof(r));memcpy(r.spaceman,sm,sizeof(r.spaceman));
    memcpy(r.table,seed,sizeof(r.table));
    r.reserved_blocks=blocks;r.end=total;r.start=total-blocks;
    r.middle=r.start+blocks/2;
    r.first_changed_chunk=first;r.last_changed_chunk=last;
    r.apfs_bytes_after=c->apfs_bytes_before+4096;
    r.io_bytes_after=c->io_bytes_before+4096;
    r.setup_pc=UINT64_C(0xfffffe000a7cf214);
    r.argument_nx=c->nx_address;r.argument_spaceman=c->spaceman_address;
    put(r.spaceman+0xd0,c->mutex_thread_id,8);
    /* A76AB20: a 32-bit store at +3FA, followed by STRH at +3FE. */
    put(r.spaceman+0x3fa,256,4);put(r.spaceman+0x3fe,0,2);
    put(r.spaceman+0x400,c->allocation_address,8);
    /* Two 0x68-byte device windows, including zero-sized absent device 1. */
    memset(r.spaceman+0x1f0,0,2*0x68);
    put(r.spaceman+0x1f0,r.start,8);put(r.spaceman+0x1f8,r.middle,8);
    put(r.spaceman+0x200,r.start,8);r.spaceman[0x20a]=1;
    put(r.spaceman+0x210,r.middle,8);put(r.spaceman+0x218,total,8);
    put(r.spaceman+0x220,r.middle,8);r.spaceman[0x22a]=1;
    r.spaceman[0x250]=1;r.spaceman[0x251]=1;
    uint64_t cursor=le64(sm+0x1e0);
    if(cursor>=r.start&&cursor<total)put(r.spaceman+0x1e0,0,8);
    /* A76AE18..A76AF0C: first empty descriptor for each of four slot IDs.
     * All eight raw descriptor IDs are zero; searching starts at slot ID-1. */
    for(unsigned i=0;i<4;i++){
        uint8_t*slot=r.spaceman+0x2c0+i*32;
        memset(slot,0,32);put(slot+0x10,c->data_address+0x158+i*0x88,8);
        slot[0x19]=1;
    }
    r.spaceman[0x340]=1;
    (void)snprintf(r.message,sizeof(r.message),
        "spaceman_metazone_init:173: %s metazone for device 0 of size %" PRIu64
        " blocks (encrypted: %" PRIu64 "-%" PRIu64 " unencrypted: %" PRIu64 "-%" PRIu64 ")\n",
        c->device_name,blocks,r.start,r.middle,r.middle,total);
    if(changed!=chunks)memcpy(changed,chunks,count*sizeof(*chunks));
    for(uint64_t i=first;i<=last;i++)changed[i]|=UINT32_C(0x4000000);
    *out=r;return 0;
}
