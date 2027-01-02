/* J717AP arm_init 814F860..814F8DC. The public configure_misc_apple_regs
 * is empty. The target itself names AMXIDR_EL1 in its diagnostic string. */
#include "monitor_arm_matrix.h"

#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))

static int step(vm_monitor_matrix_result *r,uint64_t pc,uint32_t word,uint64_t value,unsigned ok)
{
    r->actions[r->action_count++]=(vm_monitor_timer_action){pc,value,word,!!ok};
    if (ok) return 1;
    r->stop=pc;r->missing=word;r->status=1;
    return 0;
}

int vm_monitor_arm_matrix(const vm_monitor_timer_result *timer,const vm_monitor_pe_result *pe,
                          const vm_monitor_boot_recipient_result *ap,const vm_monitor_matrix_input *in,
                          vm_monitor_matrix_result *r)
{
    if (!r) return -1;
    *r=(vm_monitor_matrix_result){.status=-1,.stop=K(814f860),.enable_sme=1};
    if (!timer || timer->status || !timer->completed || timer->stop!=r->stop ||
        !pe || pe->status || !ap || ap->status || !in) return -1;
    /* BL with W0=1. The secondary CPU entry reads the previously published
     * word and is deliberately outside this boot-CPU invocation. */
    r->sp=timer->sp-32;
    unsigned mask=in->supplied;
    if (!step(r,K(815e2f4),0xd53ef2e8,(mask&VM_MATRIX_AMXIDR)?in->amxidr:0,mask&VM_MATRIX_AMXIDR))
        return r->status;
    if (in->amxidr&0xffe0) {r->stop=K(815e3a8);return r->status=2;}
    unsigned features=in->amxidr&31;
    if (!features) {r->stop=K(815e3c4);return r->status=2;}
    for (;features;features>>=1) ++r->amx_level;
    /* 7A65CA0 and 7A65688. Keep the second word distinct on level 5. */
    r->amx_second=r->amx_level==5?4:r->amx_level;
    r->amx_published=1;
    if (r->amx_level<=4) {
        if (!step(r,K(815e330),0xd53800a8,(mask&VM_MATRIX_MPIDR)?in->mpidr:0,mask&VM_MATRIX_MPIDR) ||
            !step(r,K(815e3e4),0xd51cf500,in->mpidr&255,mask&VM_MATRIX_APPLE_WRITES))
            return r->status;
    }
    if (!step(r,K(815e340),0xd51cf188,0x100,mask&VM_MATRIX_APPLE_WRITES) ||
        !step(r,K(815e344),0xd5033fdf,0,1) ||
        !step(r,K(815e348),0xd5381028,(mask&VM_MATRIX_ACTLR)?in->actlr:0,mask&VM_MATRIX_ACTLR))
        return r->status;
    r->actlr_after=in->actlr&~UINT64_C(0xe00);
    r->sp+=32;
    step(r,K(7fc60c4),0xd5181020,r->actlr_after,1);
    step(r,K(7fc60c8),0xd5033fdf,0,1);
    r->returned=1;

    /* arm_init re-reads PE_state.bootArgs. The original destination at
     * 79D89E0 is a single byte initialized to one by the kernel image. */
    for (unsigned i=0;i<8;++i) r->boot|=(uint64_t)pe->globals.platform[0xa0+i]<<(8*i);
    if (r->boot!=pe->boot || r->boot!=timer->boot) {
        r->stop=K(814f870);r->missing=r->boot;return r->status=-2;
    }
    size_t room=0;
    const unsigned char *line=ap->boot+0x6c;
    while (room<1024 && ap->boot_written[0x6c+room]) if (!line[room++]) break;
    uint8_t value=(uint8_t)r->enable_sme;
    int parsed=vm_boot_argument8(line,room,"enable_sme",&value);
    if (parsed<0) {
        r->stop=K(870136c);r->missing=r->boot+0x6c+room;return r->status=-3;
    }
    r->option_present=(unsigned)parsed;
    r->enable_sme=value;
    if (value) {
        if (!step(r,K(814f8a0),0xd5380428,(mask&VM_MATRIX_PFR1)?in->pfr1:0,mask&VM_MATRIX_PFR1))
            return r->status;
        r->sme_field=(in->pfr1>>24)&15;
        r->sme_published=1;
        if (r->sme_field) {
            if (!step(r,K(814f8b4),0xd5381048,(mask&VM_MATRIX_CPACR)?in->cpacr:0,mask&VM_MATRIX_CPACR))
                return r->status;
            r->cpacr_after=(in->cpacr&~UINT64_C(0x3000000))|UINT64_C(0x1000000);
            step(r,K(814f8c0),0xd5181048,r->cpacr_after,1);
            step(r,K(814f8c4),0xd5033fdf,0,1);
            if (!step(r,K(814f8d0),0xd51812c8,0x40000003,mask&VM_MATRIX_SME_WRITES))
                return r->status;
            step(r,K(814f8d4),0xd518129f,0,1);
            step(r,K(814f8d8),0xd51c12bf,0,1);
            step(r,K(814f8dc),0xd51bd0bf,0,1);
        }
    }
    r->stop=K(814f8e0);r->completed=1;
    return r->status=0;
}
