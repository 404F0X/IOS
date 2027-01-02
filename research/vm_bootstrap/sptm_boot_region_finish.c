/* Fixed T8132 SPTM; fileoff=instruction offset-4000. No frame is invented. */
#include "sptm_boot_region_finish.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    sptm_boot_allocate_state s;
    sptm_io_ranges_result *r;
    sptm_boot_region_finish_tags tags;
    sptm_boot_region_finish_services services;
    U base,pc;
    unsigned writer_return_only;
    jmp_buf fault;
} Context;
#define S(off) (h->base+UINT64_C(0x##off))
#define BIT(n) (UINT64_C(1)<<(n))
static void halt(Context *h,unsigned status,U pc,U missing,U width) {
    h->r->status=status;h->r->stop=pc;h->r->missing=missing;
    h->r->width=width;longjmp(h->fault,1);
}
static U reg(Context *h,unsigned n) {
    if(n==31){if(!h->s.sp_known)halt(h,5,h->pc,31,8);return h->s.sp;}
    if(!(h->s.known_mask&BIT(n)))halt(h,5,h->pc,n,8);
    return h->s.x[n];
}
static void set(Context *h,unsigned n,U value) {
    if(n==31){h->s.sp=value;h->s.sp_known=1;}
    else{h->s.x[n]=value;h->s.known_mask|=BIT(n);}
}
static void move(Context *h,unsigned dest,unsigned source) {
    h->s.x[dest]=h->s.x[source];
    h->s.known_mask=(h->s.known_mask&~BIT(dest))|
        ((h->s.known_mask&BIT(source))?BIT(dest):0);
}
static U read_word(Context *h,U address,unsigned width) {
    U value=0;
    if(!h->bus->read||!h->bus->read(h->bus->opaque,h->pc,address,width,&value))
        halt(h,1,h->pc,address,width);
    h->r->reads++;return width==1?(uint8_t)value:width==2?(uint16_t)value:
        width==4?(uint32_t)value:value;
}
static void write_word(Context *h,U address,unsigned width,U value) {
    if(!h->bus->write||!h->bus->write(h->bus->opaque,h->pc,address,width,value))
        halt(h,2,h->pc,address,width);
    h->r->writes++;
}
static void pair(Context *h,U address,unsigned a,unsigned b) {
    write_word(h,address,8,h->s.x[a]);write_word(h,address+8,8,h->s.x[b]);
}
static void restore(Context *h,U address,unsigned a,unsigned b,U mask) {
    h->s.x[a]=read_word(h,address,8);
    h->s.known_mask=(h->s.known_mask&~BIT(a))|(mask&BIT(a));
    h->s.x[b]=read_word(h,address+8,8);
    h->s.known_mask=(h->s.known_mask&~BIT(b))|(mask&BIT(b));
}
static U action(Context *h,unsigned kind,U word,U operand,U carrier) {
    U value=carrier;h->r->actions++;
    if(!h->bus->action||!h->bus->action(h->bus->opaque,kind,h->pc,operand,&value))
        halt(h,3,h->pc,word,0);
    return value;
}
static U sub_flags(Context *h,U a,U b,unsigned bits) {
    U mask=bits==32?UINT64_C(0xffffffff):UINT64_MAX;
    a&=mask;b&=mask;U value=(a-b)&mask;
    h->s.nzcv=(((value>>(bits-1))&1)<<3)|(!value?4:0)|
        (a>=b?2:0)|((((a^b)&(a^value))>>(bits-1))&1);
    h->s.nzcv_known=1;return value;
}
static unsigned condition(Context *h,unsigned code) {
    if(!h->s.nzcv_known)halt(h,5,h->pc,32,4);
    if(code==0)return !!(h->s.nzcv&4);
    if(code==1)return !(h->s.nzcv&4);
    if(code==3)return !(h->s.nzcv&2);
    if(code==9)return !(h->s.nzcv&2)||!!(h->s.nzcv&4);
    halt(h,4,h->pc,h->pc,0);return 0;
}
static void pending(Context *h,U target,U ret) {
    h->r->pending=(service_table_call){.pc=h->pc,.target=target,.return_pc=ret,
        .defined_argument_mask=h->s.known_mask&255};
    memcpy(h->r->pending.arguments,h->s.x,sizeof(h->r->pending.arguments));
    halt(h,4,target,target,0);
}
static U call(Context *h,sptm_boot_region_service_fn fn,U target,U ret) {
    set(h,30,ret);
    if(!fn)pending(h,target,ret);
    U caller_sp=reg(h,31);
    sptm_boot_allocate_state out=h->s;sptm_io_ranges_result child={0};
    int status=fn(h->bus,h->base,&h->s,&child,&out);
    h->s=out;h->r->reads+=child.reads;h->r->writes+=child.writes;
    h->r->actions+=child.actions;
    if(child.status||status||child.stop!=ret||!child.returned){
        h->r->pending=child.pending;
        halt(h,child.status?child.status:status?(unsigned)status:4,
            child.stop,child.missing,child.width);
    }
    if(!h->s.sp_known)halt(h,5,ret,31,8);
    if(h->s.sp!=caller_sp)halt(h,4,ret,h->s.sp,8);
    return ret;
}
static U return_to(Context *h,U expected) {
    U target=action(h,18,UINT64_C(0xd65f0fff),reg(h,30),reg(h,31));
    if(target!=expected)halt(h,4,target,target,0);
    return target;
}
static void execute(Context *h) {
    if(setjmp(h->fault))return;
    for(;;){
        U next=h->pc+4;
        switch(h->pc-h->base){
        case 0x87840: /* D5033B9F dsb ish */ (void)action(h,11,UINT64_C(0xd5033b9f),UINT64_C(0xd5033b9f),0);break;
        case 0x87844: /* D5033FDF isb */ (void)action(h,11,UINT64_C(0xd5033fdf),UINT64_C(0xd5033fdf),0);break;
        case 0x87848: /* A9427BFD ldp x29, x30, [sp, #0x20] */ restore(h,reg(h,31)+0x20,29,30,h->tags.writer_known_mask);break;
        case 0x8784c: /* A9414FF4 ldp x20, x19, [sp, #0x10] */ restore(h,reg(h,31)+0x10,20,19,h->tags.writer_known_mask);break;
        case 0x87850: /* 9100C3FF add sp, sp, #0x30 */ set(h,31,reg(h,31)+0x30);break;
        case 0x87854: /* D65F0FFF retab */
            next=return_to(h,S(87d24));
            if(h->writer_return_only){h->r->stop=next;h->r->returned=1;return;}
            break;
        case 0x87c28: /* 9400164C bl #0x8d558 */ next=call(h,h->services.physical_record_va,S(8d558),next);break;
        case 0x87c2c: /* 52800021 mov w1, #1 */ set(h,1,1);break;
        case 0x87c30: /* 97FFFF1B bl #0x8789c */ next=call(h,h->services.restrict_pages,S(8789c),next);break;
        case 0x87c34: /* 9100075A add x26, x26, #1 */ set(h,26,reg(h,26)+1);break;
        case 0x87c38: /* EB18035F cmp x26, x24 */ (void)sub_flags(h,reg(h,26),reg(h,24),64);break;
        case 0x87c3c: /* 540008E0 b.eq #0x87d58 */ if(condition(h,0))next=S(87d58);break;
        case 0x87c40: /* F9427388 ldr x8, [x28, #0x4e0] */ set(h,8,read_word(h,reg(h,28)+0x4e0,8));break;
        case 0x87c44: /* 7103FE9F cmp w20, #0xff */ (void)sub_flags(h,reg(h,20),0xff,32);break;
        case 0x87c48: /* 540000A0 b.eq #0x87c5c */ if(condition(h,0))next=S(87c5c);break;
        case 0x87c4c: /* 8B1A1109 add x9, x8, x26, lsl #4 */ set(h,9,reg(h,8)+(reg(h,26)<<4));break;
        case 0x87c50: /* 39400929 ldrb w9, [x9, #2] */ set(h,9,read_word(h,reg(h,9)+2,1));break;
        case 0x87c54: /* 6B14013F cmp w9, w20 */ (void)sub_flags(h,reg(h,9),reg(h,20),32);break;
        case 0x87c58: /* 54FFFEE1 b.ne #0x87c34 */ if(condition(h,1))next=S(87c34);break;
        case 0x87c5c: /* 8B1A1108 add x8, x8, x26, lsl #4 */ set(h,8,reg(h,8)+(reg(h,26)<<4));break;
        case 0x87c60: /* 39000913 strb w19, [x8, #2] */ write_word(h,reg(h,8)+2,1,(uint8_t)reg(h,19));break;
        case 0x87c64: /* 39400335 ldrb w21, [x25] */ set(h,21,read_word(h,reg(h,25),1));break;
        case 0x87c68: /* F945A2E8 ldr x8, [x23, #0xb40] */ set(h,8,read_word(h,reg(h,23)+0xb40,8));break;
        case 0x87c6c: /* 8B1A3900 add x0, x8, x26, lsl #14 */ set(h,0,reg(h,8)+(reg(h,26)<<14));break;
        case 0x87c70: /* 100EBC48 adr x8, #0xa53f8 */ set(h,8,S(a53f8));break;
        case 0x87c74: /* D503201F nop */ break;
        case 0x87c78: /* F8BFC108 ldapr x8, [x8] */ set(h,8,read_word(h,reg(h,8),8));break;
        case 0x87c7c: /* 3700029B tbnz w27, #0, #0x87ccc */ if(reg(h,27)&1)next=S(87ccc);break;
        case 0x87c80: /* 36400548 tbz w8, #8, #0x87d28 */ if(!(reg(h,8)&BIT(8)))next=S(87d28);break;
        case 0x87c84: /* B94A5AC8 ldr w8, [x22, #0xa58] */ set(h,8,read_word(h,reg(h,22)+0xa58,4));break;
        case 0x87c88: /* 34000488 cbz w8, #0x87d18 */ if(!(uint32_t)reg(h,8))next=S(87d18);break;
        case 0x87c8c: /* 100EEEE9 adr x9, #0xa5a68 */ set(h,9,S(a5a68));break;
        case 0x87c90: /* D503201F nop */ break;
        case 0x87c94: /* 14000004 b #0x87ca4 */ next=S(87ca4);break;
        case 0x87c98: /* 91006129 add x9, x9, #0x18 */ set(h,9,reg(h,9)+0x18);break;
        case 0x87c9c: /* F1000508 subs x8, x8, #1 */ set(h,8,sub_flags(h,reg(h,8),1,64));break;
        case 0x87ca0: /* 540003C0 b.eq #0x87d18 */ if(condition(h,0))next=S(87d18);break;
        case 0x87ca4: /* F85F812B ldur x11, [x9, #-8] */ set(h,11,read_word(h,reg(h,9)-8,8));break;
        case 0x87ca8: /* EB0B000A subs x10, x0, x11 */ set(h,10,sub_flags(h,reg(h,0),reg(h,11),64));break;
        case 0x87cac: /* 54FFFF63 b.lo #0x87c98 */ if(condition(h,3))next=S(87c98);break;
        case 0x87cb0: /* B940092C ldr w12, [x9, #8] */ set(h,12,read_word(h,reg(h,9)+8,4));break;
        case 0x87cb4: /* 8B0C396B add x11, x11, x12, lsl #14 */ set(h,11,reg(h,11)+(reg(h,12)<<14));break;
        case 0x87cb8: /* EB00017F cmp x11, x0 */ (void)sub_flags(h,reg(h,11),reg(h,0),64);break;
        case 0x87cbc: /* 54FFFEE9 b.ls #0x87c98 */ if(condition(h,9))next=S(87c98);break;
        case 0x87cc0: /* F9400128 ldr x8, [x9] */ set(h,8,read_word(h,reg(h,9),8));break;
        case 0x87cc4: /* 8B080140 add x0, x10, x8 */ set(h,0,reg(h,10)+reg(h,8));break;
        case 0x87cc8: /* 14000015 b #0x87d1c */ next=S(87d1c);break;
        case 0x87ccc: /* 364003A8 tbz w8, #8, #0x87d40 */ if(!(reg(h,8)&BIT(8)))next=S(87d40);break;
        case 0x87cd0: /* B94A5AC8 ldr w8, [x22, #0xa58] */ set(h,8,read_word(h,reg(h,22)+0xa58,4));break;
        case 0x87cd4: /* 34FFFAA8 cbz w8, #0x87c28 */ if(!(uint32_t)reg(h,8))next=S(87c28);break;
        case 0x87cd8: /* 100EEC89 adr x9, #0xa5a68 */ set(h,9,S(a5a68));break;
        case 0x87cdc: /* D503201F nop */ break;
        case 0x87ce0: /* 14000004 b #0x87cf0 */ next=S(87cf0);break;
        case 0x87ce4: /* 91006129 add x9, x9, #0x18 */ set(h,9,reg(h,9)+0x18);break;
        case 0x87ce8: /* F1000508 subs x8, x8, #1 */ set(h,8,sub_flags(h,reg(h,8),1,64));break;
        case 0x87cec: /* 54FFF9E0 b.eq #0x87c28 */ if(condition(h,0))next=S(87c28);break;
        case 0x87cf0: /* F85F812B ldur x11, [x9, #-8] */ set(h,11,read_word(h,reg(h,9)-8,8));break;
        case 0x87cf4: /* EB0B000A subs x10, x0, x11 */ set(h,10,sub_flags(h,reg(h,0),reg(h,11),64));break;
        case 0x87cf8: /* 54FFFF63 b.lo #0x87ce4 */ if(condition(h,3))next=S(87ce4);break;
        case 0x87cfc: /* B940092C ldr w12, [x9, #8] */ set(h,12,read_word(h,reg(h,9)+8,4));break;
        case 0x87d00: /* 8B0C396B add x11, x11, x12, lsl #14 */ set(h,11,reg(h,11)+(reg(h,12)<<14));break;
        case 0x87d04: /* EB00017F cmp x11, x0 */ (void)sub_flags(h,reg(h,11),reg(h,0),64);break;
        case 0x87d08: /* 54FFFEE9 b.ls #0x87ce4 */ if(condition(h,9))next=S(87ce4);break;
        case 0x87d0c: /* F9400128 ldr x8, [x9] */ set(h,8,read_word(h,reg(h,9),8));break;
        case 0x87d10: /* 8B080140 add x0, x10, x8 */ set(h,0,reg(h,10)+reg(h,8));break;
        case 0x87d14: /* 17FFFFC6 b #0x87c2c */ next=S(87c2c);break;
        case 0x87d18: /* 94001610 bl #0x8d558 */ next=call(h,h->services.physical_record_va,S(8d558),next);break;
        case 0x87d1c: /* AA1503E1 mov x1, x21 */ move(h,1,21);break;
        case 0x87d20: /* 97FFFEA2 bl #0x877a8 */ next=call(h,h->services.permissions,S(877a8),next);break;
        case 0x87d24: /* 17FFFFC4 b #0x87c34 */ next=S(87c34);break;
        case 0x87d28: /* F945A2E8 ldr x8, [x23, #0xb40] */ set(h,8,read_word(h,reg(h,23)+0xb40,8));break;
        case 0x87d2c: /* D503201F nop */ break;
        case 0x87d30: /* 58E8A789 ldr x9, #0x59220 */ set(h,9,read_word(h,S(59220),8));break;
        case 0x87d34: /* CB080008 sub x8, x0, x8 */ set(h,8,reg(h,0)-reg(h,8));break;
        case 0x87d38: /* 8B090100 add x0, x8, x9 */ set(h,0,reg(h,8)+reg(h,9));break;
        case 0x87d3c: /* 17FFFFF8 b #0x87d1c */ next=S(87d1c);break;
        case 0x87d40: /* F945A2E8 ldr x8, [x23, #0xb40] */ set(h,8,read_word(h,reg(h,23)+0xb40,8));break;
        case 0x87d44: /* D503201F nop */ break;
        case 0x87d48: /* 58E8A6C9 ldr x9, #0x59220 */ set(h,9,read_word(h,S(59220),8));break;
        case 0x87d4c: /* CB080008 sub x8, x0, x8 */ set(h,8,reg(h,0)-reg(h,8));break;
        case 0x87d50: /* 8B090100 add x0, x8, x9 */ set(h,0,reg(h,8)+reg(h,9));break;
        case 0x87d54: /* 17FFFFB6 b #0x87c2c */ next=S(87c2c);break;
        case 0x87d58: /* A9477BFD ldp x29, x30, [sp, #0x70] */ restore(h,reg(h,31)+0x70,29,30,h->tags.retype_known_mask);break;
        case 0x87d5c: /* A9464FF4 ldp x20, x19, [sp, #0x60] */ restore(h,reg(h,31)+0x60,20,19,h->tags.retype_known_mask);break;
        case 0x87d60: /* A94557F6 ldp x22, x21, [sp, #0x50] */ restore(h,reg(h,31)+0x50,22,21,h->tags.retype_known_mask);break;
        case 0x87d64: /* A9445FF8 ldp x24, x23, [sp, #0x40] */ restore(h,reg(h,31)+0x40,24,23,h->tags.retype_known_mask);break;
        case 0x87d68: /* A94367FA ldp x26, x25, [sp, #0x30] */ restore(h,reg(h,31)+0x30,26,25,h->tags.retype_known_mask);break;
        case 0x87d6c: /* A9426FFC ldp x28, x27, [sp, #0x20] */ restore(h,reg(h,31)+0x20,28,27,h->tags.retype_known_mask);break;
        case 0x87d70: /* 910203FF add sp, sp, #0x80 */ set(h,31,reg(h,31)+0x80);break;
        case 0x87d74: /* D65F0FFF retab */ next=return_to(h,S(72a1c));break;
        case 0x72a1c: /* D0FFFF28 adrp x8, #0x58000 */ set(h,8,S(58000));break;
        case 0x72a20: /* 39604108 ldrb w8, [x8, #0x810] */ set(h,8,read_word(h,reg(h,8)+0x810,1));break;
        case 0x72a24: /* 350003A8 cbnz w8, #0x72a98 */ if((uint32_t)reg(h,8))next=S(72a98);break;
        case 0x72a28: /* D53EF808 mrs x8, s3_6_c15_c8_0 */ set(h,8,action(h,12,UINT64_C(0xd53ef808),UINT64_C(0xd53ef808),0));break;
        case 0x72a2c: /* B4000968 cbz x8, #0x72b58 */ if(!reg(h,8))next=S(72b58);break;
        case 0x72a30: /* D53EFB28 mrs x8, s3_6_c15_c11_1 */ set(h,8,action(h,12,UINT64_C(0xd53efb28),UINT64_C(0xd53efb28),0));break;
        case 0x72a34: /* 795B9108 ldrh w8, [x8, #0xdc8] */ set(h,8,read_word(h,reg(h,8)+0xdc8,2));break;
        case 0x72a38: /* 350001E8 cbnz w8, #0x72a74 */ if((uint32_t)reg(h,8))next=S(72a74);break;
        case 0x72a3c: /* D538B188 mrs x8, s3_0_c11_c1_4 */ set(h,8,action(h,12,UINT64_C(0xd538b188),UINT64_C(0xd538b188),0));break;
        case 0x72a40: /* B7F80948 tbnz x8, #0x3f, #0x72b68 */ if(reg(h,8)&BIT(63))next=S(72b68);break;
        case 0x72a44: /* D538B1A8 mrs x8, s3_0_c11_c1_5 */ set(h,8,action(h,12,UINT64_C(0xd538b1a8),UINT64_C(0xd538b1a8),0));break;
        case 0x72a48: /* B7F809E8 tbnz x8, #0x3f, #0x72b84 */ if(reg(h,8)&BIT(63))next=S(72b84);break;
        case 0x72a4c: /* 9400179A bl #0x788b4 */ next=call(h,h->services.ctrr_setup,S(788b4),next);break;
        case 0x72a50: /* 52800040 mov w0, #2 */ set(h,0,2);break;
        case 0x72a54: /* 94001995 bl #0x790a8 */ next=call(h,h->services.ctrr_region,S(790a8),next);break;
        case 0x72a58: /* 52800060 mov w0, #3 */ set(h,0,3);break;
        case 0x72a5c: /* 94001993 bl #0x790a8 */ next=call(h,h->services.ctrr_region,S(790a8),next);break;
        case 0x72a60: /* D503201F nop */ break;
        case 0x72a64: /* 18193F48 ldr w8, #0xa524c */ set(h,8,read_word(h,S(a524c),4));break;
        case 0x72a68: /* 34000288 cbz w8, #0x72ab8 */ if(!(uint32_t)reg(h,8))next=S(72ab8);break;
        case 0x72a6c: /* 52800040 mov w0, #2 */ set(h,0,2);break;
        case 0x72a70: /* 940019D9 bl #0x791d4 */ next=call(h,h->services.ctrr_finish,S(791d4),next);break;
        case 0x72a74: /* 52800028 mov w8, #1 */ set(h,8,1);break;
        case 0x72a78: /* D518B188 msr s3_0_c11_c1_4, x8 */ (void)action(h,13,UINT64_C(0xd518b188),reg(h,8),0);break;
        case 0x72a7c: /* D5033FDF isb */ (void)action(h,11,UINT64_C(0xd5033fdf),UINT64_C(0xd5033fdf),0);break;
        case 0x72a80: /* D508871F tlbi vmalle1 */ (void)action(h,14,UINT64_C(0xd508871f),UINT64_C(0xd508871f),0);break;
        case 0x72a84: /* D503363F dsb nshnxs */ (void)action(h,11,UINT64_C(0xd503363f),UINT64_C(0xd503363f),0);break;
        case 0x72a88: /* D5033FDF isb */ (void)action(h,11,UINT64_C(0xd5033fdf),UINT64_C(0xd5033fdf),0);break;
        case 0x72a8c: /* B24107E8 mov x8, #-0x7fffffffffffffff */ set(h,8,UINT64_C(0x8000000000000001));break;
        case 0x72a90: /* D518B188 msr s3_0_c11_c1_4, x8 */ (void)action(h,13,UINT64_C(0xd518b188),reg(h,8),0);break;
        case 0x72a94: /* D5033FDF isb */ (void)action(h,11,UINT64_C(0xd5033fdf),UINT64_C(0xd5033fdf),0);break;
        case 0x72a98: /* 10194B08 adr x8, #0xa53f8 */ set(h,8,S(a53f8));break;
        case 0x72a9c: /* D503201F nop */ break;
        case 0x72aa0: /* 52840009 mov w9, #0x2000 */ set(h,9,0x2000);break;
        case 0x72aa4: /* F8693108 ldsetl x9, x8, [x8] */ {
            U address=reg(h,8),value=reg(h,9),old=read_word(h,address,8);
            write_word(h,address,8,old|value);set(h,8,old);
            (void)action(h,11,UINT64_C(0xf8693108),UINT64_C(0xf8693108),0);break;
        }
        case 0x72aa8: /* 37680488 tbnz w8, #0xd, #0x72b38 */ if(reg(h,8)&BIT(13))next=S(72b38);break;
        case 0x72aac: /* A9427BFD ldp x29, x30, [sp, #0x20] */ restore(h,reg(h,31)+0x20,29,30,h->tags.helper_known_mask);break;
        case 0x72ab0: /* 9100C3FF add sp, sp, #0x30 */ set(h,31,reg(h,31)+0x30);break;
        case 0x72ab4: /* D65F0FFF retab */ {
            next=return_to(h,h->tags.helper_return_pc);
            h->r->stop=next;h->r->returned=1;return;
        }
        case 0x72ab8: /* D503201F nop */ break;
        case 0x72abc: /* 181937E8 ldr w8, #0xa51b8 */ set(h,8,read_word(h,S(a51b8),4));break;
        case 0x72ac0: /* 34FFFD68 cbz w8, #0x72a6c */ if(!(uint32_t)reg(h,8))next=S(72a6c);break;
        case 0x72ac4: /* D2800009 mov x9, #0 */ set(h,9,0);break;
        case 0x72ac8: /* 101937CD adr x13, #0xa51c0 */ set(h,13,S(a51c0));break;
        case 0x72acc: /* D503201F nop */ break;
        case 0x72ad0: /* 29402DAA ldp w10, w11, [x13] */ {
            U address=reg(h,13);set(h,10,read_word(h,address,4));
            set(h,11,read_word(h,address+4,4));break;
        }
        case 0x72ad4: /* B94089AC ldr w12, [x13, #0x88] */ set(h,12,read_word(h,reg(h,13)+0x88,4));break;
        case 0x72ad8: /* B94091AD ldr w13, [x13, #0x90] */ set(h,13,read_word(h,reg(h,13)+0x90,4));break;
        case 0x72adc: /* 1019442E adr x14, #0xa5360 */ set(h,14,S(a5360));break;
        case 0x72ae0: /* D503201F nop */ break;
        case 0x72ae4: /* 14000004 b #0x72af4 */ next=S(72af4);break;
        case 0x72ae8: /* 91000529 add x9, x9, #1 */ set(h,9,reg(h,9)+1);break;
        case 0x72aec: /* EB08013F cmp x9, x8 */ (void)sub_flags(h,reg(h,9),reg(h,8),64);break;
        case 0x72af0: /* 54FFFBE0 b.eq #0x72a6c */ if(condition(h,0))next=S(72a6c);break;
        case 0x72af4: /* 34FFFFAA cbz w10, #0x72ae8 */ if(!(uint32_t)reg(h,10))next=S(72ae8);break;
        case 0x72af8: /* 5280000F mov w15, #0 */ set(h,15,0);break;
        case 0x72afc: /* F86979D0 ldr x16, [x14, x9, lsl #3] */ set(h,16,read_word(h,reg(h,14)+(reg(h,9)<<3),8));break;
        case 0x72b00: /* AA0A03F1 mov x17, x10 */ move(h,17,10);break;
        case 0x72b04: /* 8B2F4200 add x0, x16, w15, uxtw */ set(h,0,reg(h,16)+(uint32_t)reg(h,15));break;
        case 0x72b08: /* B86C681F ldr wzr, [x0, x12] */ (void)read_word(h,reg(h,0)+reg(h,12),4);break;
        case 0x72b0c: /* 350000AD cbnz w13, #0x72b20 */ if((uint32_t)reg(h,13))next=S(72b20);break;
        case 0x72b10: /* 0B0B01EF add w15, w15, w11 */ set(h,15,(uint32_t)((uint32_t)reg(h,15)+(uint32_t)reg(h,11)));break;
        case 0x72b14: /* F1000631 subs x17, x17, #1 */ set(h,17,sub_flags(h,reg(h,17),1,64));break;
        case 0x72b18: /* 54FFFF61 b.ne #0x72b04 */ if(condition(h,1))next=S(72b04);break;
        case 0x72b1c: /* 17FFFFF3 b #0x72ae8 */ next=S(72ae8);break;
        case 0x72b20: /* 50CA76C8 adr x8, #0x79fa */ set(h,8,S(79fa));break;
        case 0x72b24: /* D503201F nop */ break;
        case 0x72b28: /* F90003E8 str x8, [sp] */ write_word(h,reg(h,31),8,reg(h,8));break;
        case 0x72b2c: /* 30CA7740 adr x0, #0x7a15 */ set(h,0,S(7a15));break;
        case 0x72b30: /* D503201F nop */ break;
        case 0x72b34: /* 940087D4 bl #0x94a84 */ set(h,30,next);pending(h,S(94a84),next);break;
        case 0x72b38: /* 52840009 mov w9, #0x2000 */ set(h,9,0x2000);break;
        case 0x72b3c: /* 30CD02AA adr x10, #0xcb91 */ set(h,10,S(cb91));break;
        case 0x72b40: /* D503201F nop */ break;
        case 0x72b44: /* A900A7E8 stp x8, x9, [sp, #8] */ pair(h,reg(h,31)+8,8,9);break;
        case 0x72b48: /* F90003EA str x10, [sp] */ write_word(h,reg(h,31),8,reg(h,10));break;
        case 0x72b4c: /* 70CCFFA0 adr x0, #0xcb43 */ set(h,0,S(cb43));break;
        case 0x72b50: /* D503201F nop */ break;
        case 0x72b54: /* 940087CC bl #0x94a84 */ set(h,30,next);pending(h,S(94a84),next);break;
        case 0x72b58: /* D53CD048 mrs x8, tpidr_el2 */ set(h,8,action(h,12,UINT64_C(0xd53cd048),UINT64_C(0xd53cd048),0));break;
        case 0x72b5c: /* 795B9108 ldrh w8, [x8, #0xdc8] */ set(h,8,read_word(h,reg(h,8)+0xdc8,2));break;
        case 0x72b60: /* 35FFF8A8 cbnz w8, #0x72a74 */ if((uint32_t)reg(h,8))next=S(72a74);break;
        case 0x72b64: /* 17FFFFB6 b #0x72a3c */ next=S(72a3c);break;
        case 0x72b68: /* D538B188 mrs x8, s3_0_c11_c1_4 */ set(h,8,action(h,12,UINT64_C(0xd538b188),UINT64_C(0xd538b188),0));break;
        case 0x72b6c: /* 70CA25C9 adr x9, #0x7027 */ set(h,9,S(7027));break;
        case 0x72b70: /* D503201F nop */ break;
        case 0x72b74: /* A90023E9 stp x9, x8, [sp] */ pair(h,reg(h,31),9,8);break;
        case 0x72b78: /* 50CA2460 adr x0, #0x7006 */ set(h,0,S(7006));break;
        case 0x72b7c: /* D503201F nop */ break;
        case 0x72b80: /* 940087C1 bl #0x94a84 */ set(h,30,next);pending(h,S(94a84),next);break;
        case 0x72b84: /* D538B1A8 mrs x8, s3_0_c11_c1_5 */ set(h,8,action(h,12,UINT64_C(0xd538b1a8),UINT64_C(0xd538b1a8),0));break;
        case 0x72b88: /* 70CA24E9 adr x9, #0x7027 */ set(h,9,S(7027));break;
        case 0x72b8c: /* D503201F nop */ break;
        case 0x72b90: /* A90023E9 stp x9, x8, [sp] */ pair(h,reg(h,31),9,8);break;
        case 0x72b94: /* 50CA2500 adr x0, #0x7036 */ set(h,0,S(7036));break;
        case 0x72b98: /* D503201F nop */ break;
        case 0x72b9c: /* 940087BA bl #0x94a84 */ set(h,30,next);pending(h,S(94a84),next);break;
        default:halt(h,4,h->pc,h->pc,0);
        }
        h->pc=next;
    }
}
int vm_sptm_boot_region_finish_reference(const mapper_bus *bus,U base,U entry,
    const sptm_boot_allocate_state *input,const sptm_boot_region_finish_tags *tags,
    const sptm_boot_region_finish_services *services,sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out) {
    if(!result||!out)return 4;
    memset(result,0,sizeof(*result));Context h={.bus=bus,.base=base,.pc=entry,.r=result};
    if(input)h.s=*input;
    if(tags)h.tags=*tags;
    if(services)h.services=*services;
    if(!bus||!input||!tags||(entry!=base+UINT64_C(0x87840)&&
        entry!=base+UINT64_C(0x87d24)&&entry!=base+UINT64_C(0x72a1c))){
        result->status=4;result->stop=result->missing=entry;
    }else execute(&h);
    result->value=h.s.x[0];*out=h.s;return(int)result->status;
}
int vm_sptm_boot_region_writer_return_reference(const mapper_bus *bus,U base,U entry,
    const sptm_boot_allocate_state *input,U writer_caller_known_mask,
    sptm_io_ranges_result *result,sptm_boot_allocate_state *out) {
    if(!result||!out)return 4;
    memset(result,0,sizeof(*result));
    Context h={.bus=bus,.base=base,.pc=entry,.r=result,.writer_return_only=1};
    if(input)h.s=*input;
    h.tags.writer_known_mask=writer_caller_known_mask;
    if(!bus||!input||entry!=base+UINT64_C(0x87840)){
        result->status=4;result->stop=result->missing=entry;
    }else execute(&h);
    result->value=h.s.x[0];*out=h.s;return(int)result->status;
}
