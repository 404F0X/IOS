/* Fixed KC21G93 start_cold after the real arm_slide_rebase_and_sign_image RETAB.
 * Raw file38C0074..38C0087; public start_sptm.s:142..147.
 * No enclosing-main state, hardware completion or successful GENTER supplied. */
#include "sptm_xnu_cold_return.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    sptm_boot_allocate_state s;
    sptm_io_ranges_result *r;
    sptm_xnu_cold_return_context tags;
    U base, pc, limit, steps;
    unsigned tags_valid;
    jmp_buf stop;
} Context;
#define K(off) (h->base + UINT64_C(0x##off))
#define BIT(n) (UINT64_C(1) << (n))

static void halt(Context *h, unsigned status, U missing, U width) {
    h->r->status=status;h->r->stop=h->pc;
    h->r->missing=missing;h->r->width=width;
    longjmp(h->stop,1);
}

static void movk_x16(Context *h, unsigned shift, U immediate) {
    if(!h->tags_valid)halt(h,5,33,0);
    U mask=UINT64_C(0xffff)<<shift;
    /* Only raw preserved bits are carried; their unknown tags stay unknown.
     * All four halfwords are eventually written by four retired instructions. */
    h->s.x[16]=(h->s.x[16]&~mask)|(immediate<<shift);
    h->tags.x16_halfwords_known|=1u<<(shift/16);
    if(h->tags.x16_halfwords_known==15)h->s.known_mask|=BIT(16);
    else h->s.known_mask&=~BIT(16);
}

static void pending_genter(Context *h) {
    if(!h->tags_valid||!(h->s.known_mask&BIT(16)))halt(h,5,16,8);
    h->r->pending=(service_table_call){.pc=h->pc,.target=h->pc,
        .return_pc=h->pc+4,.defined_argument_mask=h->s.known_mask&255};
    memcpy(h->r->pending.arguments,h->s.x,sizeof(h->r->pending.arguments));
    halt(h,4,UINT64_C(0x00201420),0);
}

static void execute(Context *h) {
    if(setjmp(h->stop))return;
    for(;;) {
        if(h->steps>=h->limit)halt(h,6,0,0);
        switch(h->pc-h->base) {
        case 0xa8c4074: /* F2E00010 MOVK X16,#0,LSL#48 */ movk_x16(h,48,0);break;
        case 0xa8c4078: /* F2C00010 MOVK X16,#0,LSL#32 */ movk_x16(h,32,0);break;
        case 0xa8c407c: /* F2A00010 MOVK X16,#0,LSL#16 */ movk_x16(h,16,0);break;
        case 0xa8c4080: /* F28001F0 MOVK X16,#15 */ movk_x16(h,0,15);break;
        case 0xa8c4084: /* 00201420 GENTER X16 */ pending_genter(h);break;
        default:halt(h,4,h->pc,0);
        }
        h->steps++;h->pc+=4;
    }
}

static int reference(const mapper_bus *bus,U base,U entry,
    const sptm_boot_allocate_state *input,U limit,
    const sptm_xnu_cold_return_context *in_context,
    sptm_io_ranges_result *result,sptm_boot_allocate_state *out,U *steps,
    sptm_xnu_cold_return_context *out_context) {
    if(!bus||!input||!result||!out||!steps)return 1;
    memset(result,0,sizeof(*result));*steps=0;
    Context h={.bus=bus,.s=*input,.r=result,.base=base,.pc=entry,.limit=limit};
    unsigned whole=!!(input->known_mask&BIT(16));
    if(in_context&&in_context->active) {
        h.tags=*in_context;
        h.tags_valid=in_context->next_pc==entry&&in_context->x16_halfwords_known<=15&&
            (in_context->x16_halfwords_known==15)==whole;
    } else if(entry==base+UINT64_C(0xa8c4074)||whole) {
        h.tags=(sptm_xnu_cold_return_context){.next_pc=entry,
            .x16_halfwords_known=whole?15u:0u,.active=1};
        h.tags_valid=1;
    }
    execute(&h);
    *out=h.s;*steps=h.steps;result->value=h.s.x[0];
    h.tags.next_pc=h.pc;h.tags.active=h.tags_valid;
    if(out_context)*out_context=h.tags;
    return (int)result->status;
}

int vm_sptm_xnu_cold_return_bounded_reference(const mapper_bus *bus,U base,U entry,
    const sptm_boot_allocate_state *input,U limit,sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out,U *steps) {
    return reference(bus,base,entry,input,limit,NULL,result,out,steps,NULL);
}

int vm_sptm_xnu_cold_return_bounded_with_context_reference(const mapper_bus *bus,
    U base,U entry,const sptm_boot_allocate_state *input,U limit,
    const sptm_xnu_cold_return_context *in_context,sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out,U *steps,sptm_xnu_cold_return_context *out_context) {
    if(!out_context)return 1;
    return reference(bus,base,entry,input,limit,in_context,result,out,steps,out_context);
}
