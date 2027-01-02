/* J717AP arm_init 814F8E0 to ml_parse_cpu_topology's first call 815B890.
 * See arm_init_sptm.c:654..688 and arm64/machine_routines.c:965..1147. */
#include "monitor_arm_registration.h"

#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))

static int boot_read(const vm_monitor_pe_result *pe,vm_monitor_registration_result *r,uint64_t pc) {
    uint64_t p=0;
    for (unsigned i=0;i<8;++i) p|=(uint64_t)pe->globals.platform[0xa0+i]<<(8*i);
    ++r->pointer_reads;
    if (p==pe->boot && p==r->boot) return 1;
    r->stop=pc;r->missing=p;r->width=8;r->status=-2;
    return 0;
}

int vm_monitor_arm_registration(const vm_monitor_timer_result *timer,const vm_monitor_matrix_result *matrix,
                                const vm_monitor_pe_result *pe,
                                const vm_monitor_boot_recipient_result *ap,const vm_monitor_pe_seed *platform,
                                const vm_monitor_cpu_seed *seed,const unsigned char *tree,size_t bytes,
                                vm_monitor_registration_result *r) {
    if (!r) return -1;
    *r=(vm_monitor_registration_result){.stop=K(814f8e0),.status=-1};
    if (!timer || timer->status || !timer->completed || !timer->published ||
        !matrix || matrix->status || !matrix->completed || matrix->stop!=r->stop ||
        timer->boot!=matrix->boot || timer->sp!=matrix->sp ||
        !pe || pe->status || !ap || ap->status || !seed || !platform || !tree || !bytes) return -1;
    r->sp=matrix->sp;r->boot=matrix->boot;r->tree_bytes=bytes;
    const unsigned char *line=ap->boot+0x6c;
    size_t room=0;
    while (room<1024 && ap->boot_written[0x6c+room]) if (!line[room++]) break;

    /* This continuation follows only the unmodified AP defaults. Stop
     * before a non-default option could affect subsequent kernel state. */
    static const char *keys[]={"user_ts_jop","diversify_user_jop","sptm_stability_hacks"};
    static const uint64_t pcs[]={K(814f8e4),K(814f91c),K(814f954)};
    static const uint64_t calls[]={K(814f900),K(814f93c),K(814f978)};
    for (unsigned i=0;i<3;++i) {
        if (!boot_read(pe,r,pcs[i])) return r->status;
        uint32_t wide=1;
        uint8_t narrow=0;
        int found=i==2 ? vm_boot_argument8(line,room,keys[i],&narrow) :
                         vm_boot_argument32(line,room,keys[i],&wide);
        if (found<0) {
            r->stop=K(870136c);r->missing=r->boot+0x6c+room;r->width=1;
            return r->status=-3;
        }
        if (found) {r->stop=calls[i];return r->status=1;}
        ++r->defaults_checked;
        /* Two unconditional 32-bit publications on this kernel build. */
        if (i==1) r->kernel_shift=r->user32_shift=14;
    }
    r->sp-=0x120;
    if (!boot_read(pe,r,K(815b7bc)) || !boot_read(pe,r,K(815b7e0))) return r->status;
    vm_boot_cpu_options opts;
    if (vm_boot_cpu_arguments(line,room,&opts)) return r->status=-3;
    vm_monitor_pe_result view={0};
    if (vm_monitor_pe_projected_cpus(pe,platform,tree,bytes,r->sp,&view)) {
        r->stop=view.stop;r->missing=view.missing;r->width=view.width;
        return r->status=-4;
    }
    r->cpus=view.cpus;
    r->stop=K(815b8b8);
    /* Preserve the WFE store at 7A65290 in the captured 7A65238 window.
     * An isolated topology invocation has its own cold declaration. */
    _Static_assert(K(7a65290)-K(7a65238)==VM_MONITOR_TOPOLOGY_INFO_BYTES,"event index boundary");
    vm_monitor_cpu_seed live=*seed;
    for (unsigned i=0;i<4;++i)
        live.info[VM_MONITOR_TOPOLOGY_INFO_BYTES+i]=(unsigned char)(timer->eventi>>(i*8));
    int rc=vm_monitor_cpu_projected_first(tree,bytes,&view,&live,&opts,&r->first,&r->cursor,r->offsets);
    if (rc || !r->first.registration_pending) return r->status=rc<0 ? -5 : 2;
    r->stop=K(815b890);
    return r->status=0;
}
