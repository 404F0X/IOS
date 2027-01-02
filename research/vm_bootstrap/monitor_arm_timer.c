/* 21G93 arm_init 814F82C..814F85C and wfe_timeout_configure 815D9C8.
 * Public XNU 10063.141.1 osfmk/arm64/machine_routines.c:2362..2476.
 * The public configure_timer_apple_regs body is empty. The target writes
 * two implementation-defined registers before the architectural ISB. */
#include "monitor_arm_timer.h"

#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))

static uint64_t load64(const unsigned char *p) {
    uint64_t v=0;
    for (unsigned i=0;i<8;++i) v|=(uint64_t)p[i]<<(8*i);
    return v;
}

int vm_monitor_wfe_select(const unsigned char *line,size_t room,uint64_t hz,vm_monitor_wfe_choice *out) {
    if (!out) return -1;
    *out=(vm_monitor_wfe_choice){.timebase=hz};
    uint64_t rate=0;
    int rc=vm_boot_argument64(line,room,"wfe_events_sec",&rate);
    if (rc<0) return rc;
    out->present=(unsigned)rc;
    if (!rc || rate>1000000) rate=1000000;
    else if (!rate) rate=1;
    out->rate=rate;
    out->ticks=hz/rate;

    /* The target uses CLZ X, a variable 32-bit shift, then SXTW. Keep its
     * zero-tick result and the caller's subsequent validation observable. */
    uint32_t bits=0;
    for (uint64_t t=out->ticks;t;t>>=1) ++bits;
    uint32_t previous=bits-1u;
    uint32_t low=~(UINT32_MAX<<(previous&31));
    if (!(out->ticks&low)) bits=previous;
    out->index=bits ? bits-1u : 0;
    return 0;
}

static void action(vm_monitor_timer_result *r,uint64_t pc,uint32_t word,uint64_t value,unsigned ok) {
    r->actions[r->action_count++]=(vm_monitor_timer_action){pc,value,word,ok};
    if (!ok) {r->stop=pc;r->missing=word;r->status=1;}
}

int vm_monitor_arm_timer(const vm_monitor_pe_result *pe,const vm_monitor_boot_recipient_result *ap,
                         const vm_monitor_identity_result *identity,const vm_monitor_timer_input *input,
                         vm_monitor_timer_result *r) {
    if (!r) return -1;
    *r=(vm_monitor_timer_result){.status=-1,.eventi=UINT32_MAX,.stop=K(814f82c)};
    if (!pe || pe->status || !ap || ap->status || !identity || identity->status ||
        !identity->library.published || identity->stop!=r->stop || !input) return -1;
    r->sp=identity->config.sp;
    action(r,K(814f830),0xd519f1a8,3,!!input->record_vendor);
    if (!input->record_vendor) return r->status;
    action(r,K(814f834),0xd51cfec8,3,1);
    action(r,K(814f838),0xd5033fdf,0,1);

    r->boot=load64(pe->globals.platform+0xa0);
    if (r->boot!=K(79d89e8) || r->boot!=pe->boot) {
        r->stop=K(815d9e0);r->missing=r->boot;r->width=8;
        return r->status=-2;
    }
    const unsigned char *line=ap->boot+0x6c;
    size_t room=0;
    while (room<1024 && ap->boot_written[0x6c+room]) if (!line[room++]) break;
    if (vm_monitor_wfe_select(line,room,load64(identity->clock+0x48),&r->choice)) {
        r->stop=K(870136c);r->missing=r->boot+0x6c+room;r->width=1;
        return r->status=-3;
    }
    r->eventi=r->choice.index;
    r->published=1;
    if (r->eventi>=64) {r->stop=K(814feb4);return r->status=2;}
    r->required_bits=((uint64_t)r->eventi<<4)|15;
    action(r,K(814f850),0xd538e109,input->have_cntkctl ? input->cntkctl : 0,!!input->have_cntkctl);
    if (!input->have_cntkctl) return r->status;
    action(r,K(814f85c),0xd518e108,input->cntkctl|r->required_bits,1);
    r->completed=1;
    r->stop=K(814f860);
    return r->status=0;
}
