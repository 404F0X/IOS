#include "monitor_cpu_pe.h"
#include "pe_bootstrap.h"
#include "libsptm_initialize.h"
#include <stdlib.h>
#include <string.h>

#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define AP_BOOT K(79d89e8)
#define AP_ARGS K(79d8e68)
#define LIBRARY K(7ad6468)
#define DT K(7ad53d8)
#define PE K(7ad54c8)
#define STACK UINT64_C(0x9b04000)
#define SP (STACK+0x3e80)
#define CALLER_RETURN K(814f824)
#define SOC K(abf8468)
#define NAMES K(aba4434)
#define CONFIG K(7ad53f4)
#define FACTOR K(ab3f6d0)
static const unsigned char root_keys[]="/\0target-is-fpga";
static const uint64_t chosen_base[]={K(7ad549c),K(aba43b0),K(aba4464),K(aba446c)};
static const unsigned chosen_size[]={4,128,8,4};

/* The existing readable BootCpuData producer is shared with typed_cold.c. */
void cold_cpu_data(unsigned char cpu[0x430],const unsigned char literal[16],
                   uint16_t number,uint64_t current_thread);

typedef struct {
    const vm_monitor_boot_recipient_result *ap;
    const vm_monitor_pe_seed *seed;
    vm_monitor_pe_result *out;
    vm_monitor_regions memory;
    vm_monitor_pe_observer observe;
    void *context;
    const vm_monitor_identity_seed *identity_seed;
    vm_monitor_identity_result *identity;
    const unsigned char *tree;
    unsigned char stack[0x4000];
} platform_bus;

static int within(uint64_t a,unsigned n,uint64_t base,uint64_t size) {
    return a>=base && n<=size && a-base<=size-n;
}

static uint64_t little(const unsigned char *p,unsigned n) {
    uint64_t v=0;
    for (unsigned i=0;i<n;++i) v|=(uint64_t)p[i]<<(8*i);
    return v;
}

static unsigned char *storage(platform_bus *b,uint64_t a,unsigned n) {
    vm_monitor_pe_globals *g=&b->out->globals;
    if (within(a,n,DT,sizeof g->dt)) return g->dt+(a-DT);
    if (within(a,n,PE,sizeof g->platform)) return g->platform+(a-PE);
    if (within(a,n,K(7ad54b8),sizeof g->mode)) return g->mode+(a-K(7ad54b8));
    if (b->identity) {
        if (within(a,n,SOC,8)) return b->identity->cursor+(a-SOC);
        if (within(a,n,NAMES,48)) return b->identity->names+(a-NAMES);
        if (within(a,n,CONFIG,4)) return b->identity->config.mask+(a-CONFIG);
        if (within(a,n,FACTOR,4)) return b->identity->config.factor+(a-FACTOR);
        if (b->out->stage==VM_MONITOR_PE_LIBSPTM && within(a,n,LIBRARY,0x90))
            return b->identity->library.data+(a-LIBRARY);
        if (b->out->stage==VM_MONITOR_PE_CHOSEN) {
            vm_monitor_chosen *c=&b->identity->chosen;
            unsigned char *storage[]={c->debug,c->firmware,c->chip_id,c->memory_id};
            for (unsigned i=0;i<4;++i)
                if (within(a,n,chosen_base[i],chosen_size[i])) return storage[i]+(a-chosen_base[i]);
        }
    }
    if (within(a,n,STACK,sizeof b->stack)) return b->stack+(a-STACK);
    return NULL;
}

static void event(platform_bus *b,unsigned write,uint64_t pc,uint64_t a,unsigned n,uint64_t v) {
    if (within(a,n,STACK,sizeof b->stack)) return;
    vm_monitor_pe_result *r=b->out;
    if (r->stage==VM_MONITOR_PE_INIT) ++r->pe_events;
    if (r->stage==VM_MONITOR_PE_LOOKUP) ++r->lookup_events;
    if (r->stage==VM_MONITOR_PE_EXTENT) ++r->extent_events;
    if (r->stage==VM_MONITOR_PE_CLOCK) return;
    if (r->stage==VM_MONITOR_PE_NAMES) ++b->identity->name_events;
    if (r->stage==VM_MONITOR_PE_CHOSEN) ++b->identity->chosen.events;
    if (r->stage==VM_MONITOR_PE_CONFIG) ++b->identity->config.events;
    if (r->stage==VM_MONITOR_PE_LIBSPTM) ++b->identity->library.events;
    if (b->observe) b->observe(b->context,r->stage,write,pc,a,n,v);
}

static int read_word(void *opaque,uint64_t pc,uint64_t a,unsigned n,uint64_t *v) {
    platform_bus *b=opaque;
    if (!n || n>8) return 0;
    const unsigned char *p=storage(b,a,n);
    const vm_monitor_pe_seed *seed=b->seed;
    unsigned char data[8];
    vm_monitor_pe_result *r=b->out;
    if (!p && b->ap && within(a,n,AP_BOOT,sizeof b->ap->boot)) {
        if (memchr(b->ap->boot_written+(a-AP_BOOT),0,n)) return 0;
        p=b->ap->boot+(a-AP_BOOT);
    }
    if (!p && b->ap && within(a,n,AP_ARGS,sizeof b->ap->args)) {
        if (memchr(b->ap->args_written+(a-AP_ARGS),0,n)) return 0;
        p=b->ap->args+(a-AP_ARGS);
    }
    if (!p && b->identity_seed && within(a,n,K(70afb1d),sizeof b->identity_seed->keys))
        p=b->identity_seed->keys+(a-K(70afb1d));
    if (!p && b->identity_seed && within(a,n,K(70af909),sizeof root_keys))
        p=root_keys+(a-K(70af909));
    const uint64_t bases[]={K(70afb00),K(7fc6800),K(ab4d000),K(70af9b1),K(70afc9f)};
    const unsigned char *values[]={seed->pixels,seed->lengths,seed->guard,seed->path,seed->name};
    const unsigned sizes[]={sizeof seed->pixels,sizeof seed->lengths,sizeof seed->guard,
                            sizeof seed->path,sizeof seed->name};
    for (unsigned i=0;!p && i<sizeof bases/sizeof bases[0];++i)
        if (within(a,n,bases[i],sizes[i])) p=values[i]+(a-bases[i]);
    if (!p) {
        /* The DT helpers see the PE reservation. Only bytes inside the
         * serialized root have backing in this particular software view. */
        if (r->stage==VM_MONITOR_PE_INIT || !within(a,n,r->tree,r->serialized)) return 0;
        if (b->tree) memcpy(data,b->tree+(a-r->tree),n);
        else if (!vm_monitor_region_read(&b->memory,a,data,n)) return 0;
        ++r->tree_reads;
        r->tree_bytes+=n;
        if (a-r->tree+n>r->highest_tree_end) r->highest_tree_end=a-r->tree+n;
        p=data;
    }
    *v=little(p,n);
    event(b,0,pc,a,n,*v);
    return 1;
}

static int write_word(void *opaque,uint64_t pc,uint64_t a,unsigned n,uint64_t v) {
    platform_bus *b=opaque;
    if (!n || n>8) return 0;
    unsigned char *p=storage(b,a,n);
    if (!p) return 0;
    for (unsigned i=0;i<n;++i) p[i]=(unsigned char)(v>>(8*i));
    if (b->identity && within(a,n,NAMES,48))
        b->identity->written|=a-NAMES<16 ? 1u : 2u;
    if (b->identity && b->out->stage==VM_MONITOR_PE_LIBSPTM && within(a,n,LIBRARY,0x90)) {
        memset(b->identity->library.written+(a-LIBRARY),1,n);
        if (pc==K(8726980) && a==LIBRARY && n==1 && v==1) b->identity->library.published=1;
    }
    if (b->identity && b->out->stage==VM_MONITOR_PE_CHOSEN) {
        if (a==SP+0x38 && n==8) b->identity->chosen.node=v;
        for (unsigned i=0;i<4;++i)
            if (within(a,n,chosen_base[i],chosen_size[i])) b->identity->chosen.written|=1u<<i;
    }
    event(b,1,pc,a,n,little(p,n));
    return 1;
}

static int query(platform_bus *b,mapper_bus *bus,uint64_t entry,uint64_t x[31],uint64_t sp,
                 uint64_t *value) {
    secure_dt_result result;
    int rc=vm_secure_dt_reference(bus,entry,x,sp,x[30],7,NULL,NULL,&result);
    vm_monitor_pe_result *r=b->out;
    r->stop=result.stop;
    if (rc || !result.returned) {
        r->missing=result.missing;
        r->width=result.width;
        return rc ? rc : -2;
    }
    *value=result.value;
    return 0;
}

static int find_cpus(platform_bus *b,mapper_bus *bus,uint64_t x[31],uint64_t sp) {
    vm_monitor_pe_result *r=b->out;
    r->stage=VM_MONITOR_PE_LOOKUP;
    x[0]=0; x[1]=K(70af9b1); x[2]=sp+0x70; x[29]=sp+0x110; x[30]=K(815b828);
    uint64_t found;
    int rc=query(b,bus,K(8700a50),x,sp,&found);
    if (rc) return rc;
    if (found!=1) return -4;
    r->cpus=little(b->stack+(sp+0x70-STACK),8);
    if (!within(r->cpus,8,r->tree,r->serialized)) return -5;
    /* A separate skip-tree call bounds the host's read-only subtree view. */
    r->stage=VM_MONITOR_PE_EXTENT;
    x[0]=r->cpus; x[30]=UINT64_C(0x110000);
    rc=query(b,bus,K(8700f14),x,sp,&r->cpus_end);
    if (!rc && (r->cpus_end<=r->cpus || r->cpus_end-r->tree>r->serialized)) rc=-5;
    if (!rc) r->stage=VM_MONITOR_PE_DONE;
    return rc;
}

int vm_monitor_pe_projected_cpus(const vm_monitor_pe_result *pe,const vm_monitor_pe_seed *seed,
                                 const unsigned char *tree,size_t n,uint64_t sp,
                                 vm_monitor_pe_result *r) {
    if (!r || !pe || pe->status || pe->stage!=VM_MONITOR_PE_DONE || !seed || !tree ||
        !n || n>pe->capacity || !within(sp,0x120,STACK,0x4000)) return -1;
    *r=(vm_monitor_pe_result){.globals=pe->globals,.boot=pe->boot,.tree=pe->tree,
                             .capacity=pe->capacity,.serialized=n};
    platform_bus b={.out=r,.seed=seed,.tree=tree};
    mapper_bus bus={.opaque=&b,.read=read_word,.write=write_word};
    uint64_t x[31]={0};
    return r->status=find_cpus(&b,&bus,x,sp);
}

int vm_monitor_cpu_pe(vm_monitor_read physical,void *context,uint64_t count_pa,uint64_t rows_pa,
                      const vm_monitor_boot_recipient_result *ap,uint64_t serialized,
                      const vm_monitor_pe_seed *seed,vm_monitor_pe_observer observe,void *opaque,
                      vm_monitor_pe_result *r) {
    if (!r) return -1;
    *r=(vm_monitor_pe_result){.status=-1,.serialized=serialized};
    if (!seed || !physical || !ap || ap->status || ap->copy.stage!=VM_KERNEL_COPY_DONE ||
        !serialized || serialized>SIZE_MAX) return r->status;
    platform_bus b={.seed=seed,.ap=ap,.out=r,.observe=observe,.context=opaque};
    mapper_bus bus={.opaque=&b,.read=read_word,.write=write_word};
    r->globals=seed->cold;
    r->stage=VM_MONITOR_PE_INIT;
    /* COPY published both addresses. Preserve the existing CPU number and
     * thread while executing just the 58-instruction inline initializer. */
    if (memchr(ap->globals_written,0,16) || little(ap->globals,8)!=AP_BOOT ||
        little(ap->globals+8,8)!=ap->copy.copy.value || ap->copy.copy.value!=AP_ARGS) return -1;
    memcpy(r->boot_cpu,seed->cpu,sizeof r->boot_cpu);
    cold_cpu_data(r->boot_cpu,seed->literal,(uint16_t)little(seed->cpu,2),little(seed->cpu+0x28,8));
    /* 814F818..820 calls PE with X0=0 and X1=X19. X20 is needed on return.
     * Retain the PE frame before the independent CPU lookup uses scratch. */
    uint64_t x[31]={[19]=little(ap->globals,8),[20]=ap->copy.copy.value,
                    [21]=little(r->boot_cpu+0x158,8),[29]=ap->fp,[30]=CALLER_RETURN};
    x[1]=x[19];
    static const unsigned save[]={24,23,22,21,20,19,29,30};
    for (unsigned i=0;i<8;++i)
        if (!write_word(&b,K(8702e34)+(i/2)*4,SP+0x40+8*i,8,x[save[i]])) return r->status;
    if (!write_word(&b,K(8702e50),SP+0x38,8,0) || !write_word(&b,K(8702e54),SP+0x34,4,0) ||
        !write_word(&b,K(8702e58),SP+0x28,8,0)) return r->status;
    pe_bootstrap_result pe;
    int rc=vm_pe_bootstrap_reference(&bus,K(8702e2c),x,SP+0x80,K(8702f60),7,NULL,NULL,&pe);
    r->stop=pe.stop;
    if (rc || !pe.reached_dt) {
        r->missing=pe.missing; r->width=pe.width;
        return r->status=rc ? rc : -2;
    }
    r->boot=little(r->globals.platform+0xa0,8);
    memcpy(r->frame,b.stack+(SP-STACK),sizeof r->frame);
    r->tree=little(r->globals.dt,8);
    r->capacity=little(r->globals.dt+8,8);
    if (r->boot!=AP_BOOT || !little(r->globals.dt+24,4) || serialized>r->capacity ||
        r->capacity>UINT64_MAX-r->tree || little(r->globals.dt+16,8)!=r->tree+r->capacity)
        return r->status=-3;

    r->stage=VM_MONITOR_PE_LOOKUP;
    rc=vm_monitor_regions_open(&b.memory,physical,context,count_pa,rows_pa);
    if (rc) {
        r->missing=b.memory.missing; r->width=b.memory.width;
        goto done;
    }
    rc=find_cpus(&b,&bus,x,SP);
done:
    vm_monitor_regions_close(&b.memory);
    return r->status=rc;
}

int vm_monitor_cpu_revision(vm_monitor_read physical,void *context,uint64_t count_pa,uint64_t rows_pa,
                            const vm_monitor_pe_result *pe,const unsigned char info[0x70],
                            vm_monitor_revision_result *out) {
    if (!out) return -1;
    *out=(vm_monitor_revision_result){.status=-1};
    if (!physical || !pe || pe->status || pe->stage!=VM_MONITOR_PE_DONE || !info ||
        !pe->serialized || pe->serialized>SIZE_MAX) return out->status;
    memcpy(out->info,info,sizeof out->info);
    vm_monitor_regions memory;
    int rc=vm_monitor_regions_open(&memory,physical,context,count_pa,rows_pa);
    if (!rc) {
        unsigned char *tree=malloc((size_t)pe->serialized);
        if (!tree) rc=-2;
        else if (!vm_monitor_region_read(&memory,pe->tree,tree,(size_t)pe->serialized)) rc=1;
        else if (vm_boot_topology_revision(tree,(size_t)pe->serialized,pe->tree,out->info,
                                           &out->publication)!=1) rc=-3;
        else out->revision=(uint32_t)little(out->info+0x38,4);
        free(tree);
    }
    out->missing=memory.missing;out->width=memory.width;
    vm_monitor_regions_close(&memory);
    return out->status=rc;
}

/* PE_init_platform restores the original frame and tail-calls pe_init_debug.
 * The software caller uses the same opaque LR and inactive PAuth ABI as PE.
 * Boot argument parsing is semantic. The outer accesses and DT calls keep
 * their original PCs and are observed separately from the parser. */
static int configuration(platform_bus *b,mapper_bus *bus) {
    vm_monitor_pe_result *r=b->out;
    vm_monitor_pe_config *c=&b->identity->config;
    for (unsigned pair=0;pair<4;++pair) {
        unsigned i=6-2*pair;
        uint64_t a=SP+0x40+8*i,pc=K(87031f4)+4*pair;
        if (!read_word(b,pc,a,8,&c->restored[i]) ||
            !read_word(b,pc,a+8,8,&c->restored[i+1])) return -5;
    }
    c->sp=SP+0x80;
    uint64_t sp=c->sp-0x40;
    r->stop=K(8701bac);
    for (unsigned i=4;i<8;++i)
        if (!write_word(b,K(8701bb4)+(i-4)/2*4,sp+0x20+(i-4)*8,8,c->restored[i])) return -5;
    if (!write_word(b,K(8701bc8),CONFIG,4,0)) return -5;
    static const char *keys[]={"assertions","statistics","cpu-factor"};
    static const uint64_t reads[]={K(8701bd0),K(8701c18),K(8701c60)};
    static const uint64_t loads[]={K(8701c0c),K(8701c4c)};
    for (unsigned i=0;i<3;++i) {
        uint64_t boot;
        if (!read_word(b,reads[i],PE+0xa0,8,&boot) || boot!=AP_BOOT) return -6;
        size_t room=0;
        const unsigned char *line=b->ap->boot+0x6c;
        while (room<1024 && b->ap->boot_written[0x6c+room]) {
            if (!line[room++]) break;
        }
        uint32_t value=i==2;
        int present=vm_boot_argument32(line,room,keys[i],&value);
        if (present<0) {
            r->stop=K(870136c);r->missing=boot+0x6c+room;r->width=1;
            return -6;
        }
        ++c->parsed;
        if (present) c->found|=1u<<i;
        if (i<2) {
            uint64_t mask;
            if (!read_word(b,loads[i],CONFIG,4,&mask)) return -5;
            if (present && value) mask|=1u<<i;
            if (!write_word(b,loads[i]+8,CONFIG,4,mask)) return -5;
        } else if (present && !write_word(b,K(8701c8c),FACTOR,4,value)) return -5;
    }
    if (!(c->found&4)) {
        uint64_t x[31]={[1]=K(70af909),[2]=sp+0x10,[29]=sp+0x30,[30]=K(8701cb8)};
        uint64_t value;
        c->root_lookup=1;
        int rc=query(b,bus,K(8700a50),x,sp,&value);
        if (rc) return rc;
        if (value==1) {
            if (!read_word(b,K(8701cc0),sp+0x10,8,&x[0]) ||
                !read_word(b,K(8701cc8),DT,8,&x[4]) ||
                !read_word(b,K(8701cd0),DT+16,8,&x[5])) return -5;
            x[5]-=x[4];x[1]=K(70af90b);x[2]=sp+8;x[3]=sp+4;x[30]=K(8701cec);
            rc=query(b,bus,K(8700d6c),x,sp,&value);
            if (rc) return rc;
            if (value==1) {
                c->fpga=1;
                if (!write_word(b,K(8701c8c),FACTOR,4,10)) return -5;
            }
        }
    }
    for (unsigned pair=0;pair<2;++pair) {
        unsigned i=6-2*pair;
        uint64_t a=sp+0x20+(i-4)*8,pc=K(8701c90)+4*pair;
        if (!read_word(b,pc,a,8,&c->restored[i]) ||
            !read_word(b,pc,a+8,8,&c->restored[i+1])) return -5;
    }
    c->sp=sp+0x40;
    r->stop=c->restored[7];
    c->returned=r->stop==CALLER_RETURN;
    return c->returned ? 0 : -7;
}

int vm_monitor_cpu_identity(const vm_monitor_pe_result *pe,const vm_monitor_boot_recipient_result *ap,
                            const vm_monitor_pe_seed *seed,
                            const vm_monitor_identity_seed *cold,const unsigned char *tree,size_t bytes,
                            vm_monitor_pe_observer observe,void *ctx,vm_monitor_identity_result *out) {
    if (!out) return -1;
    *out=(vm_monitor_identity_result){.status=-1,.tree_size=bytes};
    if (!pe || pe->status || pe->stage!=VM_MONITOR_PE_DONE || !ap || ap->status || !seed || !cold ||
        !tree || !bytes || bytes>pe->capacity) return -1;
    vm_monitor_pe_result local=*pe;
    local.serialized=bytes;
    local.stage=out->stage=VM_MONITOR_PE_CLOCK;
    platform_bus b={.ap=ap,.seed=seed,.out=&local,.identity_seed=cold,.identity=out,.tree=tree,
                    .observe=observe,.context=ctx};
    mapper_bus bus={.opaque=&b,.read=read_word,.write=write_word};
    memcpy(b.stack+(SP-STACK),pe->frame,sizeof pe->frame);
    out->config.factor[0]=1;
    memcpy(out->soc,cold->soc,sizeof out->soc);
    memcpy(out->clock,cold->clock,sizeof out->clock);
    memset(out->names,0xcc,sizeof out->names);
    unsigned active=(unsigned)little(local.globals.dt+24,4);
    int rc=vm_monitor_platform_clock(tree,bytes,pe->tree,active,SOC,out->soc,out->clock,
                                     &bus,&out->timing);
    memcpy(out->cursor,out->soc,sizeof out->cursor);
    if (rc || !out->timing.returned) {
        out->stop=out->timing.stop;
        out->missing=out->timing.missing;
        out->width=out->timing.width;
        return out->status=rc ? rc : -2;
    }
    /* The two searches use the PE bases and the clock's actual storage. */
    local.stage=out->stage=VM_MONITOR_PE_NAMES;
    uint64_t x[31]={[21]=K(7ad5000),[22]=K(7ad5000),[23]=K(7ad5000),
                    [29]=SP+0x70,[30]=K(8702f64)};
    pe_bootstrap_result result;
    rc=vm_pe_bootstrap_reference(&bus,K(8702f64),x,SP,K(8703088),7,NULL,NULL,&result);
    if (!rc && result.stop!=K(8703088)) rc=-4;
    if (!rc) {
        /* Reuse the name-query stack, DT bounds and cold KC declarations.
         * /chosen resolves its own node before reading any field. */
        local.stage=out->stage=VM_MONITOR_PE_CHOSEN;
        rc=vm_pe_bootstrap_reference(&bus,result.stop,x,SP,K(87031f4),7,NULL,NULL,&result);
        if (!rc && result.stop!=K(87031f4)) rc=-4;
    }
    out->stop=result.stop;
    out->missing=result.missing;
    out->width=result.width;
    if (!rc) {
        local.stage=out->stage=VM_MONITOR_PE_CONFIG;
        rc=configuration(&b,&bus);
        out->stop=local.stop;out->missing=local.missing;out->width=local.width;
    }
    if (!rc) {
        /* Run the next ADD/BL on the actual restored X20. Use only this
         * AP copy for source reads and a separate destination image. */
        local.stage=out->stage=VM_MONITOR_PE_LIBSPTM;
        uint64_t caller[31]={[19]=out->config.restored[5],[20]=out->config.restored[4]};
        out->library.source=caller[20]+0xd0;
        libsptm_initialize_result init;
        rc=vm_libsptm_initialize_reference(&bus,out->stop,caller,out->config.sp,K(814f82c),
                                           7,NULL,NULL,&init);
        out->stop=init.stop;out->missing=init.missing;out->width=init.width;
        if (!rc && (!init.returned || init.value || !out->library.published)) rc=-8;
    }
    return out->status=rc;
}
