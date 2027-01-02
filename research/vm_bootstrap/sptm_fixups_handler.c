/* Fixed sptm.t8132.release: actual BLRAAZ dispatch and handler prologue.
 * The provider authenticates the own live signed X11. The allowlisted target
 * is checked only after that action returns its actual branch PC. */
#include "sptm_fixups_handler.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    sptm_boot_allocate_state s;
    sptm_io_ranges_result *r;
    U base,pc,limit,steps;
    jmp_buf fault;
} Context;
#define S(off) (h->base+UINT64_C(0x##off))
#define BIT(n) (UINT64_C(1)<<(n))

static void halt(Context *h,unsigned status,U missing,U width) {
    h->r->status=status;h->r->stop=h->pc;
    h->r->missing=missing;h->r->width=width;longjmp(h->fault,1);
}
static U reg(Context *h,unsigned n) {
    if(n==31){if(!h->s.sp_known)halt(h,5,31,8);return h->s.sp;}
    if(!(h->s.known_mask&BIT(n)))halt(h,5,n,8);
    return h->s.x[n];
}
static void set(Context *h,unsigned n,U value) {
    if(n==31){h->s.sp=value;h->s.sp_known=1;}
    else{h->s.x[n]=value;h->s.known_mask|=BIT(n);}
}
static U read_word(Context *h,U address,unsigned width) {
    U value=0;
    if(!h->bus->read||!h->bus->read(h->bus->opaque,h->pc,address,width,&value))
        halt(h,1,address,width);
    h->r->reads++;return width==1?(uint8_t)value:value;
}
static void write_word(Context *h,U address,U value) {
    if(!h->bus->write||!h->bus->write(h->bus->opaque,h->pc,address,8,value))
        halt(h,2,address,8);
    h->r->writes++;
}
static void pair(Context *h,U address,unsigned a,unsigned b) {
    write_word(h,address,h->s.x[a]);write_word(h,address+8,h->s.x[b]);
}
static U action(Context *h,unsigned kind,U word,U operand,U initial) {
    U value=initial;h->r->actions++;
    if(!h->bus->action||!h->bus->action(h->bus->opaque,kind,h->pc,operand,&value))
        halt(h,3,word,0);
    return value;
}
static void pending_call(Context *h,U target) {
    U ret=h->pc+4;
    h->r->pending=(service_table_call){.pc=h->pc,.target=target,.return_pc=ret,
        .defined_argument_mask=h->s.known_mask&255};
    memcpy(h->r->pending.arguments,h->s.x,sizeof(h->r->pending.arguments));
    set(h,30,ret);h->steps++;h->pc=target;halt(h,4,target,0);
}
/* Context is owned by the caller of this helper, outside setjmp's function. */
static void execute(Context *h) {
    if(setjmp(h->fault))return;
    for(;;){
        if(h->steps>=h->limit)halt(h,6,0,0);
        U next=h->pc+4;
        switch(h->pc-h->base){
        case 0x60320: { /* D63F097F BLRAAZ X11 */
            U target=action(h,24,UINT64_C(0xd63f097f),reg(h,11),reg(h,31));
            set(h,30,h->pc+4);h->steps++;h->pc=target;
            if(target!=S(76248))halt(h,4,target,0);
            continue;
        }
        case 0x76248: /* D503237F PACIBSP */ set(h,30,action(h,17,UINT64_C(0xd503237f),reg(h,30),reg(h,31)));break;
        case 0x7624c: /* D10103FF SUB SP,SP,#40 */ set(h,31,reg(h,31)-0x40);break;
        case 0x76250: /* A9024FF4 STP X20,X19,[SP,#20] */ pair(h,reg(h,31)+0x20,20,19);break;
        case 0x76254: /* A9037BFD STP X29,X30,[SP,#30] */ pair(h,reg(h,31)+0x30,29,30);break;
        case 0x76258: /* 9100C3FD ADD X29,SP,#30 */ set(h,29,reg(h,31)+0x30);break;
        case 0x7625c: /* 10178CF3 ADR X19,A53F8 */ set(h,19,S(a53f8));break;
        case 0x76260: /* D503201F NOP */ break;
        case 0x76264: /* F8BFC268 LDAPR X8,[X19] */ set(h,8,read_word(h,reg(h,19),8));break;
        case 0x76268: /* 378002E8 TBNZ W8,#16,762C4 */ if(reg(h,8)&BIT(16))next=S(762c4);break;
        case 0x7626c: /* D0FFFF08 ADRP X8,58000 */ set(h,8,S(58000));break;
        case 0x76270: /* 39488502 LDRB W2,[X8,#221] */ set(h,2,read_word(h,reg(h,8)+0x221,1));break;
        case 0x76274: /* 30C838C0 ADR X0,698D */ set(h,0,S(698d));break;
        case 0x76278: /* D503201F NOP */ break;
        case 0x7627c: /* 52800161 MOV W1,#B */ set(h,1,11);break;
        case 0x76280: /* 94004892 BL 884C8 */ pending_call(h,S(884c8));break;
        default:halt(h,4,h->pc,0);
        }
        h->steps++;h->pc=next;
    }
}
int vm_sptm_fixups_handler_reference(const mapper_bus *bus,U base,U entry,
    const sptm_boot_allocate_state *input,U limit,sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out,U *steps) {
    if(!bus||!input||!result||!out||!steps)return 1;
    memset(result,0,sizeof(*result));*steps=0;
    Context h={.bus=bus,.s=*input,.r=result,.base=base,.pc=entry,.limit=limit};
    execute(&h);*out=h.s;*steps=h.steps;result->value=h.s.x[0];
    return(int)result->status;
}
