/* Actual request-19 handler, using CPU records produced by registration. */
#include "sptm_boot_allocate.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
typedef struct {
    U stop, missing, width, reads, writes, actions, stage, returned;
    unsigned status;
} Result;
typedef struct {
    const mapper_bus *b;
    U base, end;
    sptm_boot_allocate_state *s;
    Result *r;
    jmp_buf fault;
} Context;
#define P(n) (h->base + UINT64_C(0x##n))
static void stop(Context*h,unsigned status,U pc,U a,U n) {
    h->r->status=status;h->r->stop=pc;h->r->missing=a;h->r->width=n;
    longjmp(h->fault,1);
}
static U reg(Context*h,U pc,unsigned j) {
    if(!(h->s->known_mask>>j&1))stop(h,5,pc,j,8);
    return h->s->x[j];
}
static void set(Context*h,unsigned j,U value) {
    h->s->x[j]=value;h->s->known_mask|=UINT64_C(1)<<j;
}
static U read_word(Context*h,U pc,U a,unsigned n) {
    U value=0;
    if(!h->b->read(h->b->opaque,pc,a,n,&value))stop(h,1,pc,a,n);
    h->r->reads++;
    return n==2?(uint16_t)value:value;
}
static void write_word(Context*h,U pc,U a,U v) {
    if(!h->b->write(h->b->opaque,pc,a,8,v))stop(h,2,pc,a,8);
    h->r->writes++;
}
static U action(Context*h,unsigned kind,U pc,U operand,U modifier) {
    U value=modifier;
    if(!h->b->action(h->b->opaque,kind,pc,operand,&value))stop(h,3,pc,operand,0);
    h->r->actions++;return value;
}
static void run(Context*h) {
    if(!h->s->sp_known)stop(h,5,P(734e4),31,8);
    set(h,30,action(h,17,P(734e4),reg(h,P(734e4),30),h->s->sp));
    h->s->sp-=0x40;
    write_word(h,P(734ec),h->s->sp+0x30,reg(h,P(734ec),29));
    write_word(h,P(734ec),h->s->sp+0x38,reg(h,P(734ec),30));
    set(h,29,h->s->sp+0x30);
    unsigned index;
    for(index=0;index<10;index++) {
        U pc=P(734f8)+(U)index*0x18;
        set(h,8,read_word(h,pc,P(9cdf0)+(U)index*0xe40,8));
        U a=h->s->x[8],b=reg(h,pc+4,0),v=a-b;
        h->s->nzcv=(v>>63?8:0)|(!v?4:0)|(a>=b?2:0)|(((a^b)&(a^v))>>63);
        h->s->nzcv_known=1;
        if(a==b)break;
    }
    if(index==10)stop(h,4,P(73600),P(73600),0);
    set(h,8,index);
    set(h,9,0xe40);set(h,10,P(9c030));
    set(h,8,h->s->x[10]+(U)index*0xe40);
    set(h,0,read_word(h,P(735f0),h->s->x[8]+0xdc8,2));
    set(h,29,read_word(h,P(735f4),h->s->sp+0x30,8));
    set(h,30,read_word(h,P(735f4),h->s->sp+0x38,8));
    h->s->sp+=0x40;
    U next=action(h,18,P(735fc),reg(h,P(735fc),30),h->s->sp);
    if(next!=h->end)stop(h,4,P(735fc),next,0);
    h->r->returned=1;h->r->stop=next;
}
static void execute(Context*h) {
    if(!setjmp(h->fault))run(h);
}
int vm_sptm_cpu_id_lookup_reference(const mapper_bus*b,U base,U entry,
    const sptm_boot_allocate_state*input,U end,Result*r,sptm_boot_allocate_state*out) {
    if(!b||!input||!r||!out)return 4;
    memset(r,0,sizeof(*r));*out=*input;
    Context context={.b=b,.base=base,.end=end,.s=out,.r=r};
    if(entry!=base+0x734e4){r->status=4;r->stop=entry;r->missing=entry;return 4;}
    execute(&context);return (int)r->status;
}
