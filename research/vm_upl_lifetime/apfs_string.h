#ifndef APFS_STRING_H
#define APFS_STRING_H

#include "../ane_ap_notify/mmu_runtime_device_mapper.h"

/* 7FC68C0, shared by the APFS attribute-key producer and record decoder.
 * Each reader preserves its component's strict-stop state and counters. */
typedef mapper_word (*apfs_read_fn)(void *,mapper_word,mapper_word,unsigned);

static inline void apfs_read_lanes(void *host,apfs_read_fn read,mapper_word pc,
                                   mapper_word src,unsigned char lanes[16]){
    for(unsigned i=0;i<16;i+=8){
        mapper_word chunk=read(host,pc,src+i,8);
        for(unsigned j=0;j<8;j++)lanes[i+j]=(unsigned char)(chunk>>(8*j));
    }
}

static inline mapper_word apfs_string_length(void *host,apfs_read_fn read,mapper_word src){
    const mapper_word base=UINT64_C(0xfffffe0007fc6800);
    mapper_word aligned=src&~UINT64_C(15);
    unsigned char data[16],indices[16],mask[16];
    apfs_read_lanes(host,read,base+0xd0,aligned,data);
    apfs_read_lanes(host,read,base+0xd8,base,indices);
    apfs_read_lanes(host,read,base+0xe4,base+16-(src&15),mask);
    for(unsigned j=0;j<16;j++)data[j]|=mask[j];
    for(;;){
        unsigned best=255;
        for(unsigned j=0;j<16;j++){
            if(!data[j] && indices[j]<best)best=indices[j];
        }
        if(best!=255)return aligned-src+best;
        aligned+=16;
        apfs_read_lanes(host,read,base+0xf0,aligned,data);
    }
}
#endif
