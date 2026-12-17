/* Diagnostic projection from saved SPTM constructor output and the loader's
 * revision-2 carrier. The TXM entry object itself is a software ABI.
 * The descriptor is copied from the publisher, never rebuilt field by field. */
#include "cold.h"
#include "command.h"
#include <string.h>

_Static_assert(sizeof(txm_cold_input)==0xf8,"input size");
_Static_assert(offsetof(txm_cold_input,log.bootargs)==0x58,"boot string address");
_Static_assert(offsetof(txm_cold_input,config)==0x68,"shared configuration");

static uint64_t word(const unsigned char *p) {
    uint64_t v;
    memcpy(&v,p,sizeof v);
    return v;
}

int txm_loader_input(txm_cold_input *out,const unsigned char args[0x188],
                     const unsigned char carrier[736],const unsigned char images[40],
                     const unsigned char pool[8],size_t *cmd_length) {
    if (!out || !args || !carrier || !images || !pool || !cmd_length) return -1;
    uint32_t tree_size,first,used;
    txm_command_view view;
    int rc=txm_command_project(carrier,736,word(images+8),&view);
    if (rc<0 || !view.complete || view.revision!=2) return -2;
    memcpy(&tree_size,carrier+104,4);
    memcpy(&first,pool,4);
    memcpy(&used,pool+4,4);
    uint64_t top=word(args+0xe8)+((uint64_t)first<<14);
    /* Named BootArgs and DeviceTree descriptors, each PA/VA/page count.
     * The names and locations are recovered from the actor's inventory. */
    uint32_t boot_pages,tree_pages;
    memcpy(&boot_pages,images+16,4);
    memcpy(&tree_pages,images+36,4);
    if (word(args+0x18)!=top || word(carrier+32)!=top ||
        word(images)+((uint64_t)boot_pages<<14)!=top ||
        word(args+8)!=word(carrier+96) || word(args+8)!=word(images+28) ||
        tree_size>((uint64_t)tree_pages<<14)) return -3;
    if (rc) return -4;
    *cmd_length=(size_t)view.length;
    out->log.dt=word(args+8);
    out->log.dt_length=tree_size;
    out->log.bootargs=view.pointer;
    /* Placement after the observed pool is a software test choice. */
    out->log.arena=top+((uint64_t)used<<14);
    memcpy(out->config,args+0xd0,sizeof(out->config));
    return 0;
}
