/* Diagnostic projection from saved SPTM constructor output and the loader's
 * revision-2 carrier. The TXM entry object itself is a software ABI.
 * The descriptor is copied from the publisher, never rebuilt field by field. */
#include "monitor_input.h"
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

static int compose(txm_cold_input *out,uint64_t tree,uint64_t first_available,
                   const unsigned char shared[0x90],const unsigned char carrier[736],
                   const unsigned char images[40],const unsigned char pool[8],size_t *cmd_length) {
    uint32_t tree_size,first,used;
    txm_command_view view;
    int rc=txm_command_project(carrier,736,word(images+8),&view);
    if (rc<0 || !view.complete || view.revision!=2) return -2;
    memcpy(&tree_size,carrier+104,4);
    memcpy(&first,pool,4);
    memcpy(&used,pool+4,4);
    uint64_t top=word(shared+0x18)+((uint64_t)first<<14);
    /* Named BootArgs and DeviceTree descriptors, each PA/VA/page count.
     * The names and locations are recovered from the actor's inventory. */
    uint32_t boot_pages,tree_pages;
    memcpy(&boot_pages,images+16,4);
    memcpy(&tree_pages,images+36,4);
    if (first_available!=top || word(carrier+32)!=top ||
        word(images)+((uint64_t)boot_pages<<14)!=top ||
        tree!=word(carrier+96) || tree!=word(images+28) ||
        tree_size>((uint64_t)tree_pages<<14)) return -3;
    if (rc) return -4;
    *cmd_length=(size_t)view.length;
    out->log.dt=tree;
    out->log.dt_length=tree_size;
    out->log.bootargs=view.pointer;
    /* Placement after the observed pool is a software test choice. */
    out->log.arena=top+((uint64_t)used<<14);
    memcpy(out->config,shared,sizeof(out->config));
    return 0;
}

int txm_loader_input(txm_cold_input *out,const unsigned char args[0x188],
                     const unsigned char carrier[736],const unsigned char images[40],
                     const unsigned char pool[8],size_t *cmd_length) {
    if (!out || !args || !carrier || !images || !pool || !cmd_length) return -1;
    return compose(out,word(args+8),word(args+0x18),args+0xd0,carrier,images,pool,cmd_length);
}

typedef struct {
    vm_monitor_read read;
    void *context;
    txm_monitor_report *report;
} source;

static int fetch(void *ctx,uint64_t address,void *data,size_t bytes) {
    source *s=ctx;
    if (s->read(s->context,address,data,bytes)) return 1;
    s->report->failed_address=address;
    s->report->failed_width=bytes;
    return 0;
}

static int scalar(void *ctx,uint64_t address,unsigned width,uint64_t *out) {
    *out=0;
    return width<=sizeof(*out) && fetch(ctx,address,out,width);
}

int txm_monitor_input(txm_cold_input *out,vm_monitor_read read,void *context,
                      uint64_t monitor,uint64_t args,txm_monitor_report *report) {
    if (!out || !read || !report) return -1;
    *report=(txm_monitor_report){0};
    source s={read,context,report};
    static const char *const names[]={"BootArgs","DeviceTree","SPTM-ro","TXM-ro","BootKC-ro"};
    enum { count=sizeof names/sizeof names[0] };
    uint8_t selected[count*20],row[40],carrier[736],pool[8],shared[0x90];
    uint64_t tree,first;
    /* Read only the ranges participating in this transport. In particular
     * +180 is an external counter, outside the shared object. */
    if (!scalar(&s,args+8,8,&tree) || !scalar(&s,args+0x18,8,&first) ||
        !fetch(&s,args+0xd0,shared,sizeof shared) || !fetch(&s,monitor+0x59200,pool,8) ||
        !scalar(&s,monitor+0xa5410,4,&report->count)) return 1;
    if (!report->count || report->count>40) return 2;
    for (uint64_t i=0;i<report->count;i++) {
        char name[40];
        if (!fetch(&s,monitor+0xa5418+i*40,row,sizeof row) ||
            !fetch(&s,word(row),name,sizeof name)) return 1;
        if (!memchr(name,0,sizeof name)) return 2;
        for (unsigned j=0;j<count;j++) {
            if (strcmp(name,names[j])) continue;
            uint64_t bit=UINT64_C(1)<<j;
            if (report->selected&bit) return 2;
            report->selected|=bit;
            memcpy(selected+j*20,row+16,20);
        }
    }
    if (report->selected!=(UINT64_C(1)<<count)-1) return 3;
    /* The shared region table is the independent source for the VA. Do
     * not trust an image descriptor's placement without resolving its PA. */
    for (unsigned j=0;j<count;j++) {
        txm_cold_state resolver={0};
        uint64_t va;
        memcpy(resolver.config,shared,sizeof shared);
        const uint8_t *item=selected+j*20;
        int rc=txm_cold_resolve(&resolver,scalar,&s,word(item),&va);
        if (rc<0) return 1;
        if (rc || va!=word(item+8)) return 4;
        report->resolved++;
    }
    int rc=vm_monitor_image_catalog(fetch,&s,args,&report->catalog);
    if (rc) return rc==VM_MONITOR_UNREADABLE?1:5;
    if (report->catalog.images[0].header!=word(selected+48) ||
        report->catalog.images[1].header!=word(selected+68) ||
        report->catalog.bootkc_header!=word(selected+88)) return 6;
    if (!fetch(&s,word(selected+8),carrier,sizeof carrier)) return 1;
    size_t length=0;
    rc=compose(out,tree,first,shared,carrier,selected,pool,&length);
    if (rc) return rc;
    report->command_length=length;
    report->used_pages=word(pool)>>32;
    return 0;
}
