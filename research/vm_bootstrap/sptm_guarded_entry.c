/* T8132 GENTER and its first guarded routine. No native GXF enforcement is
 * inferred; its PC/SP/PSTATE effect requires an explicit transition backend. */
#include "sptm_guarded_entry.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    sptm_boot_allocate_result *r;
    sptm_boot_allocate_state s;
    U base, pstate;
    jmp_buf fault;
} H;
#define S(n) (h->base + UINT64_C(0x##n))

static void halt(H *h, unsigned code, U pc, U missing, U width) {
    h->r->status=code;h->r->stop=pc;h->r->missing=missing;h->r->width=width;
    longjmp(h->fault,1);
}
static U reg(H *h,U pc,unsigned i) {
    if (!(h->s.known_mask>>i&1)) halt(h,5,pc,i,8);
    return h->s.x[i];
}
static void set(H *h,unsigned i,U value) {
    h->s.x[i]=value;h->s.known_mask|=UINT64_C(1)<<i;
}
static U action(H *h,unsigned kind,U pc,U word,U operand) {
    U value=0;h->r->actions++;
    if (!h->bus || !h->bus->action ||
        !h->bus->action(h->bus->opaque,kind,pc,operand,&value))
        halt(h,3,pc,word,0);
    return value;
}
static void msr(H *h,U pc,U word) { (void)action(h,13,pc,word,reg(h,pc,0)); }
static void movk(H *h,unsigned half,unsigned shift) {
    /* X0 is known: the first guarded instruction consumed it at6B838. */
    U mask=UINT64_C(0xffff)<<shift;
    set(h,0,(h->s.x[0]&~mask)|((U)half<<shift));
}
static void guarded(H *h) {
    msr(h,S(6b838),UINT64_C(0xd51efb20)); /* TPIDR_GL2, original m1n1 REMAP */
    movk(h,0x2020,48);movk(h,0xa52a,32);movk(h,0x302a,16);movk(h,0xfae6,0);
    msr(h,S(6b84c),UINT64_C(0xd51ef1c0)); /* SPRR_PERM_EL1 */
    movk(h,0,48);movk(h,0,32);movk(h,0,16);movk(h,0xff,0);
    msr(h,S(6b860),UINT64_C(0xd51ef100)); /* SPRR_CONFIG_EL1 */
    (void)action(h,11,S(6b864),UINT64_C(0xd5033fdf),UINT64_C(0xd5033fdf));
    (void)action(h,14,S(6b868),UINT64_C(0xd508871f),UINT64_C(0xd508871f));
    (void)action(h,11,S(6b86c),UINT64_C(0xd5033b9f),UINT64_C(0xd5033b9f));
    (void)action(h,11,S(6b870),UINT64_C(0xd508751f),UINT64_C(0xd508751f));
    h->s.sp=action(h,13,S(6b874),UINT64_C(0xd50040bf),0);
    h->s.sp_known=1;h->pstate&=~UINT64_C(1);
    h->s.sp=reg(h,S(6b878),1);h->s.sp_known=1;
    (void)action(h,13,S(6b87c),UINT64_C(0xd500409f),0);
    h->pstate&=~(UINT64_C(1)<<22);
    h->r->stop=reg(h,S(6b880),30);h->r->returned=1;
}
static void execute(H *h,U entry,unsigned input_valid,sptm_genter_fn enter,void *opaque) {
    if (setjmp(h->fault)) return;
    if (!input_valid || (entry!=S(6b8ac) && entry!=S(6b838)))
        halt(h,4,entry,entry,0);
    if (!h->s.nzcv_known) halt(h,5,entry,32,8);
    h->pstate=(h->pstate&~(UINT64_C(15)<<28))|(h->s.nzcv<<28);
    if (entry==S(6b8ac)) {
        if (!h->s.sp_known) halt(h,5,entry,31,8);
        sptm_gxf_transition in={entry,h->s.sp,h->pstate},out={0};
        h->r->actions++;
        if (!enter || !enter(opaque,entry,UINT64_C(0x00201420),&in,&out))
            halt(h,3,entry,UINT64_C(0x00201420),0);
        h->s.sp=out.sp;h->s.sp_known=1;
        h->pstate=out.pstate;h->s.nzcv=out.pstate>>28&15;
        if (out.pc!=S(6b838)) halt(h,4,out.pc,out.pc,0);
    }
    guarded(h);
}

int vm_sptm_guarded_entry_state_at_reference(const mapper_bus *bus,U base,U entry,
    const sptm_boot_allocate_state *input,U *pstate,sptm_genter_fn enter,void *opaque,
    sptm_boot_allocate_result *result,sptm_boot_allocate_state *output) {
    if (!result) return 4;
    H storage={.bus=bus,.r=result,.base=base,.pstate=pstate?*pstate:0};
    H *h=&storage;
    if (input) h->s=*input;
    memset(result,0,sizeof(*result));
    execute(h,entry,input!=NULL && pstate!=NULL,enter,opaque);
    result->value=h->s.x[0];
    if (pstate && input) *pstate=h->pstate;
    if (output) *output=h->s;
    return (int)result->status;
}
