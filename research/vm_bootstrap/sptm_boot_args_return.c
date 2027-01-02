/* Fixed ordinary caller/handoff words, no decoder or synthetic call frame. */
#include "sptm_boot_args_return.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    sptm_boot_allocate_state s;
    sptm_io_ranges_result *r;
    U base,pc,bits[31];
    U *pstate;
    sptm_boot_args_world_fn world;
    void *world_opaque;
    jmp_buf fault;
} Context;
#define S(off) (h->base+UINT64_C(0x##off))
#define BIT(n) (UINT64_C(1)<<(n))
static void halt(Context*h,unsigned status,U pc,U missing,U width) {
    h->r->status=status;h->r->stop=pc;h->r->missing=missing;h->r->width=width;
    longjmp(h->fault,1);
}
static U reg(Context*h,unsigned n) {
    if(n==32)return 0;
    if(n==31){if(!h->s.sp_known)halt(h,5,h->pc,31,8);return h->s.sp;}
    if(!(h->s.known_mask&BIT(n)))halt(h,5,h->pc,n,8);
    return h->s.x[n];
}
static void set(Context*h,unsigned n,U value) {
    if(n==32)return;
    if(n==31){h->s.sp=value;h->s.sp_known=1;return;}
    h->s.x[n]=value;h->s.known_mask|=BIT(n);h->bits[n]=UINT64_MAX;
}
static void movk(Context*h,unsigned n,U value,unsigned shift) {
    U mask=UINT64_C(0xffff)<<shift;
    h->s.x[n]=(h->s.x[n]&~mask)|((value<<shift)&mask);
    h->bits[n]|=mask;
    if(h->bits[n]==UINT64_MAX)h->s.known_mask|=BIT(n);
}
static U read_word(Context*h,U address,unsigned width) {
    U value=0;
    if(!h->bus->read||!h->bus->read(h->bus->opaque,h->pc,address,width,&value))
        halt(h,1,h->pc,address,width);
    h->r->reads++;return value;
}
static void write_word(Context*h,U address,unsigned width,U value) {
    if(width<8)value&=(BIT(width*8)-1);
    if(!h->bus->write||!h->bus->write(h->bus->opaque,h->pc,address,width,value))
        halt(h,2,h->pc,address,width);
    h->r->writes++;
}
static U action(Context*h,unsigned kind,U word,U operand) {
    U value=0;h->r->actions++;
    if(!h->bus->action||!h->bus->action(h->bus->opaque,kind,h->pc,operand,&value))
        halt(h,3,h->pc,word,0);
    return value;
}
static U world(Context*h,U word) {
    if(!h->s.nzcv_known)halt(h,5,h->pc,32,0);
    sptm_boot_args_world_frame in={h->pc,reg(h,31),
        (*h->pstate&UINT64_C(0x0fffffff))|(h->s.nzcv<<28)},out={0};
    h->r->actions++;
    if(!h->world||!h->world(h->world_opaque,h->pc,word,&in,&out))
        halt(h,3,h->pc,word,0);
    *h->pstate=out.pstate;set(h,31,out.sp);
    h->s.nzcv=(out.pstate>>28)&15;h->s.nzcv_known=1;
    return out.pc;
}
static void pending(Context*h,U target) {
    h->r->pending=(service_table_call){.pc=h->pc,.target=target,
        .return_pc=h->pc+4,.defined_argument_mask=h->s.known_mask&255};
    memcpy(h->r->pending.arguments,h->s.x,sizeof(h->r->pending.arguments));
    set(h,30,h->pc+4);halt(h,4,target,target,0);
}
static void execute(Context*h,int fields_only) {
    if(setjmp(h->fault))return;
    for(;;){
        if(fields_only && h->pc==S(75de8)) {
            h->r->stop=h->pc;
            return;
        }
        U next=h->pc+4;
        switch(h->pc-h->base){
/* BEGIN FIXED WORDS */
        case 0x75d54: /* D53EF808 mrs x8, s3_6_c15_c8_0 */ set(h,8,action(h,12,UINT64_C(0xd53ef808),UINT64_C(0xd53ef808))); break;
        case 0x75d58: /* B5000288 cbnz x8, #0x75da8 */ if(reg(h,8)!=0)next=S(75da8); break;
        case 0x75d5c: /* D53CD048 mrs x8, tpidr_el2 */ set(h,8,action(h,12,UINT64_C(0xd53cd048),UINT64_C(0xd53cd048))); break;
        case 0x75d60: /* 14000013 b #0x75dac */ next=S(75dac); break;
        case 0x75d64: /* 30C86CC8 adr x8, #0x6afd */ set(h,8,S(6afd)); break;
        case 0x75d68: /* D503201F nop  */  break;
        case 0x75d6c: /* A9004FE8 stp x8, x19, [sp] */ {U first=reg(h,8),second=reg(h,19),address=reg(h,31)+0;write_word(h,address,8,first);write_word(h,address+8,8,second);} break;
        case 0x75d70: /* 30C86AC0 adr x0, #0x6ac9 */ set(h,0,S(6ac9)); break;
        case 0x75d74: /* D503201F nop  */  break;
        case 0x75d78: /* 94007B43 bl #0x94a84 */ pending(h,S(94a84)); break;
        case 0x75d7c: /* 10C869C0 adr x0, #0x6ab4 */ set(h,0,S(6ab4)); break;
        case 0x75d80: /* D503201F nop  */  break;
        case 0x75d84: /* 94007B30 bl #0x94a44 */ pending(h,S(94a44)); break;
        case 0x75d88: /* 52900009 mov w9, #0x8000 */ set(h,9,(uint32_t)(UINT64_C(0x8000))); break;
        case 0x75d8c: /* 30CB702A adr x10, #0xcb91 */ set(h,10,S(cb91)); break;
        case 0x75d90: /* D503201F nop  */  break;
        case 0x75d94: /* A900A7E8 stp x8, x9, [sp, #8] */ {U first=reg(h,8),second=reg(h,9),address=reg(h,31)+8;write_word(h,address,8,first);write_word(h,address+8,8,second);} break;
        case 0x75d98: /* F90003EA str x10, [sp] */ write_word(h,reg(h,31)+0,8,reg(h,10)); break;
        case 0x75d9c: /* 70CB6D20 adr x0, #0xcb43 */ set(h,0,S(cb43)); break;
        case 0x75da0: /* D503201F nop  */  break;
        case 0x75da4: /* 94007B38 bl #0x94a84 */ pending(h,S(94a84)); break;
        case 0x75da8: /* D53EFB28 mrs x8, s3_6_c15_c11_1 */ set(h,8,action(h,12,UINT64_C(0xd53efb28),UINT64_C(0xd53efb28))); break;
        case 0x75dac: /* 52800089 mov w9, #4 */ set(h,9,(uint32_t)(UINT64_C(0x4))); break;
        case 0x75db0: /* 39104109 strb w9, [x8, #0x410] */ write_word(h,reg(h,8)+1040,1,(uint32_t)reg(h,9)); break;
        case 0x75db4: /* D53EF808 mrs x8, s3_6_c15_c8_0 */ set(h,8,action(h,12,UINT64_C(0xd53ef808),UINT64_C(0xd53ef808))); break;
        case 0x75db8: /* B5000068 cbnz x8, #0x75dc4 */ if(reg(h,8)!=0)next=S(75dc4); break;
        case 0x75dbc: /* D53CD048 mrs x8, tpidr_el2 */ set(h,8,action(h,12,UINT64_C(0xd53cd048),UINT64_C(0xd53cd048))); break;
        case 0x75dc0: /* 14000002 b #0x75dc8 */ next=S(75dc8); break;
        case 0x75dc4: /* D53EFB28 mrs x8, s3_6_c15_c11_1 */ set(h,8,action(h,12,UINT64_C(0xd53efb28),UINT64_C(0xd53efb28))); break;
        case 0x75dc8: /* F902211F str xzr, [x8, #0x440] */ write_word(h,reg(h,8)+1088,8,reg(h,32)); break;
        case 0x75dcc: /* D53EF808 mrs x8, s3_6_c15_c8_0 */ set(h,8,action(h,12,UINT64_C(0xd53ef808),UINT64_C(0xd53ef808))); break;
        case 0x75dd0: /* B5000068 cbnz x8, #0x75ddc */ if(reg(h,8)!=0)next=S(75ddc); break;
        case 0x75dd4: /* D53CD048 mrs x8, tpidr_el2 */ set(h,8,action(h,12,UINT64_C(0xd53cd048),UINT64_C(0xd53cd048))); break;
        case 0x75dd8: /* 14000002 b #0x75de0 */ next=S(75de0); break;
        case 0x75ddc: /* D53EFB28 mrs x8, s3_6_c15_c11_1 */ set(h,8,action(h,12,UINT64_C(0xd53efb28),UINT64_C(0xd53efb28))); break;
        case 0x75de0: /* 528000A9 mov w9, #5 */ set(h,9,(uint32_t)(UINT64_C(0x5))); break;
        case 0x75de4: /* 3910E109 strb w9, [x8, #0x438] */ write_word(h,reg(h,8)+1080,1,(uint32_t)reg(h,9)); break;
        case 0x75de8: /* D2A60208 mov x8, #0x30100000 */ set(h,8,UINT64_C(0x30100000)); break;
        case 0x75dec: /* F2C00408 movk x8, #0x20, lsl #32 */ movk(h,8,UINT64_C(0x20),32); break;
        case 0x75df0: /* F2E40208 movk x8, #0x2010, lsl #48 */ movk(h,8,UINT64_C(0x2010),48); break;
        case 0x75df4: /* D51EF1A8 msr s3_6_c15_c1_5, x8 */ (void)action(h,13,UINT64_C(0xd51ef1a8),reg(h,8)); break;
        case 0x75df8: /* 10F12301 adr x1, #0x58258 */ set(h,1,S(58258)); break;
        case 0x75dfc: /* D503201F nop  */  break;
        case 0x75e00: /* 101790C2 adr x2, #0xa5018 */ set(h,2,S(a5018)); break;
        case 0x75e04: /* D503201F nop  */  break;
        case 0x75e08: /* 52800000 mov w0, #0 */ set(h,0,(uint32_t)(UINT64_C(0x0))); break;
        case 0x75e0c: /* 97FFAC11 bl #0x60e50 */ set(h,30,next);next=S(60e50); break;
        case 0x75e10: /* D4200020 brk #1 */ halt(h,4,h->pc,UINT64_C(0xd4200020),0); break;
        case 0x60e50: /* D53EFB28 mrs x8, s3_6_c15_c11_1 */ set(h,8,action(h,12,UINT64_C(0xd53efb28),UINT64_C(0xd53efb28))); break;
        case 0x60e54: /* 91104108 add x8, x8, #0x410 */ set(h,8,reg(h,8)+UINT64_C(0x410)); break;
        case 0x60e58: /* F9400D09 ldr x9, [x8, #0x18] */ set(h,9,read_word(h,reg(h,8)+24,8)); break;
        case 0x60e5c: /* 9100013F mov sp, x9 */ set(h,31,reg(h,9)); break;
        case 0x60e60: /* D280001D mov x29, #0 */ set(h,29,UINT64_C(0x0)); break;
        case 0x60e64: /* D280001E mov x30, #0 */ set(h,30,UINT64_C(0x0)); break;
        case 0x60e68: /* 90FFFFC3 adrp x3, #0x58000 */ set(h,3,S(58000)); break;
        case 0x60e6c: /* 911BC063 add x3, x3, #0x6f0 */ set(h,3,reg(h,3)+UINT64_C(0x6f0)); break;
        case 0x60e70: /* F9400063 ldr x3, [x3] */ set(h,3,read_word(h,reg(h,3)+0,8)); break;
        case 0x60e74: /* D51EFAC3 msr s3_6_c15_c10_6, x3 */ (void)action(h,13,UINT64_C(0xd51efac3),reg(h,3)); break;
        case 0x60e78: /* D53EFA64 mrs x4, s3_6_c15_c10_3 */ set(h,4,action(h,12,UINT64_C(0xd53efa64),UINT64_C(0xd53efa64))); break;
        case 0x60e7c: /* F2FFFFE5 movk x5, #0xffff, lsl #48 */ movk(h,5,UINT64_C(0xffff),48); break;
        case 0x60e80: /* F2DFFFE5 movk x5, #0xffff, lsl #32 */ movk(h,5,UINT64_C(0xffff),32); break;
        case 0x60e84: /* F2BFFFE5 movk x5, #0xffff, lsl #16 */ movk(h,5,UINT64_C(0xffff),16); break;
        case 0x60e88: /* F29FFC05 movk x5, #0xffe0 */ movk(h,5,UINT64_C(0xffe0),0); break;
        case 0x60e8c: /* 8A050084 and x4, x4, x5 */ set(h,4,reg(h,4)&reg(h,5)); break;
        case 0x60e90: /* F2E00005 movk x5, #0, lsl #48 */ movk(h,5,UINT64_C(0x0),48); break;
        case 0x60e94: /* F2C00005 movk x5, #0, lsl #32 */ movk(h,5,UINT64_C(0x0),32); break;
        case 0x60e98: /* F2A00005 movk x5, #0, lsl #16 */ movk(h,5,UINT64_C(0x0),16); break;
        case 0x60e9c: /* F2800105 movk x5, #8 */ movk(h,5,UINT64_C(0x8),0); break;
        case 0x60ea0: /* AA050084 orr x4, x4, x5 */ set(h,4,reg(h,4)|reg(h,5)); break;
        case 0x60ea4: /* D51EFA64 msr s3_6_c15_c10_3, x4 */ (void)action(h,13,UINT64_C(0xd51efa64),reg(h,4)); break;
        case 0x60ea8: /* D2800004 mov x4, #0 */ set(h,4,UINT64_C(0x0)); break;
        case 0x60eac: /* D51EFA84 msr s3_6_c15_c10_4, x4 */ (void)action(h,13,UINT64_C(0xd51efa84),reg(h,4)); break;
        case 0x60eb0: /* 00201400 GEXIT */ next=world(h,UINT64_C(0x201400)); break;
/* END FIXED WORDS */
        default:halt(h,4,h->pc,h->pc,0);
        }
        h->pc=next;
    }
}
int vm_sptm_boot_args_return_reference(const mapper_bus*bus,U base,
    const sptm_boot_allocate_state*input,U*pstate,sptm_boot_args_world_fn enter,
    void*opaque,sptm_io_ranges_result*r,
    sptm_boot_allocate_state*out) {
    if(!r||!out)return 4;
    memset(r,0,sizeof(*r));Context h={.bus=bus,.base=base,.pc=base+UINT64_C(0x75d54),.r=r,
        .pstate=pstate,.world=enter,.world_opaque=opaque};
    if(input){h.s=*input;for(unsigned i=0;i<31;i++)
        h.bits[i]=(input->known_mask&BIT(i))?UINT64_MAX:0;}
    if(!bus||!input||!pstate){r->status=4;r->stop=r->missing=h.pc;}
    else execute(&h,0);
    r->value=h.s.x[0];*out=h.s;return(int)r->status;
}

int vm_sptm_boot_cpu_fields(const mapper_bus*bus,U base,
    const sptm_boot_allocate_state*input,sptm_io_ranges_result*r,
    sptm_boot_allocate_state*out) {
    if(!bus || !input || !r || !out)return 4;
    *r=(sptm_io_ranges_result){0};
    Context h={.bus=bus,.base=base,.pc=base+UINT64_C(0x75d54),.r=r,.s=*input};
    execute(&h,1);
    *out=h.s;
    return (int)r->status;
}
