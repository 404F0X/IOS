/* Fixed T8132 AMCC DT register parsers, fileoff=instruction offset-4000.
 * Source names, property bytes, stack guards and records use the own Bus. */
#include "sptm_amcc_register_records.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
typedef struct {
    U address;
    unsigned known;
} Slot;
typedef struct {
    const mapper_bus *bus;
    sptm_boot_allocate_state s;
    sptm_io_ranges_result *r;
    sptm_amcc_register_services services;
    U base,pc,entry,return_pc,entry_sp,format_return,format_sp;
    Slot slots[32];
    unsigned slot_count,q0_zero,format_saved;
    jmp_buf fault;
} Context;
#define S(off) (h->base+UINT64_C(0x##off))
#define BIT(n) (UINT64_C(1)<<(n))
static void halt(Context *h,unsigned status,U pc,U missing,U width) {
    h->r->status=status;h->r->stop=pc;h->r->missing=missing;
    h->r->width=width;longjmp(h->fault,1);
}
static U reg(Context *h,unsigned n) {
    if(n==32)return 0;
    if(n==31){if(!h->s.sp_known)halt(h,5,h->pc,31,8);return h->s.sp;}
    if(!(h->s.known_mask&BIT(n)))halt(h,5,h->pc,n,8);
    return h->s.x[n];
}
static void set(Context *h,unsigned n,U value) {
    if(n==31){h->s.sp=value;h->s.sp_known=1;}
    else if(n<31){h->s.x[n]=value;h->s.known_mask|=BIT(n);}
}
static void move(Context *h,unsigned dest,unsigned source,unsigned bits) {
    if(source==32){set(h,dest,0);return;}
    unsigned known=source==31?1:(unsigned)((h->s.known_mask>>source)&1);
    U value=source==31?reg(h,31):h->s.x[source];
    set(h,dest,bits==32?(uint32_t)value:value);
    if(!known&&dest<31)h->s.known_mask&=~BIT(dest);
}
static U read_word(Context *h,U address,unsigned width) {
    U value=0;
    if(!h->bus->read||!h->bus->read(h->bus->opaque,h->pc,address,width,&value))
        halt(h,1,h->pc,address,width);
    h->r->reads++;return width==4?(uint32_t)value:value;
}
static void write_word(Context *h,U address,unsigned width,U value) {
    if(!h->bus->write||!h->bus->write(h->bus->opaque,h->pc,address,width,
        width==4?(uint32_t)value:value))halt(h,2,h->pc,address,width);
    h->r->writes++;
}
static void spill(Context *h,U address,unsigned n) {
    U value=n==32?0:h->s.x[n];
    unsigned known=n==32?1:(unsigned)((h->s.known_mask>>n)&1);
    write_word(h,address,8,value);
    unsigned i=0;for(;i<h->slot_count;i++)if(h->slots[i].address==address)break;
    if(i==h->slot_count){
        if(i==32)halt(h,4,h->pc,address,8);
        h->slot_count++;
    }
    h->slots[i]=(Slot){address,known};
}
static void restore(Context *h,U address,unsigned n) {
    unsigned i=0;for(;i<h->slot_count;i++)if(h->slots[i].address==address)break;
    if(i==h->slot_count)halt(h,5,h->pc,n,8);
    set(h,n,read_word(h,address,8));
    if(!h->slots[i].known)h->s.known_mask&=~BIT(n);
}
static U action(Context *h,unsigned kind,U word,U operand,U initial) {
    U value=initial;h->r->actions++;
    if(!h->bus->action||!h->bus->action(h->bus->opaque,kind,h->pc,operand,&value))
        halt(h,3,h->pc,word,0);
    return value;
}
static void compare(Context *h,U a,U b,unsigned bits) {
    U mask=bits==32?UINT64_C(0xffffffff):UINT64_MAX;
    a&=mask;b&=mask;U value=(a-b)&mask;
    h->s.nzcv=(((value>>(bits-1))&1)<<3)|(!value?4:0)|(a>=b?2:0)|
        ((((a^b)&(a^value))>>(bits-1))&1);h->s.nzcv_known=1;
}
static unsigned not_equal(Context *h) {
    if(!h->s.nzcv_known)halt(h,5,h->pc,32,4);
    return !(h->s.nzcv&4);
}
static void pending(Context *h,U target,U ret) {
    h->r->pending=(service_table_call){.pc=h->pc,.target=target,.return_pc=ret,
        .defined_argument_mask=h->s.known_mask&255};
    memcpy(h->r->pending.arguments,h->s.x,sizeof(h->r->pending.arguments));
    halt(h,4,target,target,0);
}
static U service(Context *h,sptm_boot_region_service_fn fn,U target,U ret) {
    if(!fn)pending(h,target,ret);
    U sp=reg(h,31);
    sptm_boot_allocate_state out=h->s;sptm_io_ranges_result child={0};
    int status=fn(h->bus,h->base,&h->s,&child,&out);
    h->s=out;h->r->reads+=child.reads;h->r->writes+=child.writes;
    h->r->actions+=child.actions;
    if(child.status||status||!child.returned||child.stop!=ret){
        h->r->pending=child.pending;
        halt(h,child.status?child.status:status?(unsigned)status:4,
            child.stop,child.missing,child.width);
    }
    if(!h->s.sp_known)halt(h,5,ret,31,8);
    if(h->s.sp!=sp)halt(h,4,ret,h->s.sp,8);
    return ret;
}
/* All modified state is owned by the outer API, outside setjmp's function. */
static void execute(Context *h) {
    if(setjmp(h->fault))return;
    for(;;){
        U next=h->pc+4;
        switch(h->pc-h->base){
/* BEGIN FIXED WORDS */
        case 0x78ce4: /* D503237F pacibsp  */ set(h,30,action(h,17,UINT64_C(0xd503237f),reg(h,30),reg(h,31)));break;
        case 0x78ce8: /* D10283FF sub sp, sp, #0xa0 */ set(h,31,reg(h,31)-UINT64_C(0xa0));break;
        case 0x78cec: /* A9065FF8 stp x24, x23, [sp, #0x60] */ spill(h,reg(h,31)+UINT64_C(0x60),24);spill(h,reg(h,31)+UINT64_C(0x60)+8,23);break;
        case 0x78cf0: /* A90757F6 stp x22, x21, [sp, #0x70] */ spill(h,reg(h,31)+UINT64_C(0x70),22);spill(h,reg(h,31)+UINT64_C(0x70)+8,21);break;
        case 0x78cf4: /* A9084FF4 stp x20, x19, [sp, #0x80] */ spill(h,reg(h,31)+UINT64_C(0x80),20);spill(h,reg(h,31)+UINT64_C(0x80)+8,19);break;
        case 0x78cf8: /* A9097BFD stp x29, x30, [sp, #0x90] */ spill(h,reg(h,31)+UINT64_C(0x90),29);spill(h,reg(h,31)+UINT64_C(0x90)+8,30);break;
        case 0x78cfc: /* 910243FD add x29, sp, #0x90 */ set(h,29,reg(h,31)+UINT64_C(0x90));break;
        case 0x78d00: /* AA0403F6 mov x22, x4 */ move(h,22,4,64);break;
        case 0x78d04: /* AA0303F7 mov x23, x3 */ move(h,23,3,64);break;
        case 0x78d08: /* AA0203F5 mov x21, x2 */ move(h,21,2,64);break;
        case 0x78d0c: /* AA0103F3 mov x19, x1 */ move(h,19,1,64);break;
        case 0x78d10: /* AA0003F4 mov x20, x0 */ move(h,20,0,64);break;
        case 0x78d14: /* D503201F nop  */ break;
        case 0x78d18: /* D503201F nop  */ break;
        case 0x78d1c: /* 58CB7128 ldr x8, #0xfb40 */ set(h,8,read_word(h,S(fb40),8));break;
        case 0x78d20: /* F81C83A8 stur x8, [x29, #-0x38] */ write_word(h,reg(h,29)-UINT64_C(0x38),8,reg(h,8));break;
        case 0x78d24: /* 6F00E400 movi v0.2d, #0000000000000000 */ h->q0_zero=1;break;
        case 0x78d28: /* AD0183E0 stp q0, q0, [sp, #0x30] */ if(!h->q0_zero)halt(h,5,h->pc,64,16);write_word(h,reg(h,31)+0x30,8,0);write_word(h,reg(h,31)+0x38,8,0);write_word(h,reg(h,31)+0x40,8,0);write_word(h,reg(h,31)+0x48,8,0);break;
        case 0x78d2c: /* F90003E2 str x2, [sp] */ write_word(h,reg(h,31)+UINT64_C(0x0),8,reg(h,2));break;
        case 0x78d30: /* 10C78303 adr x3, #0x7d90 */ set(h,3,S(7d90));break;
        case 0x78d34: /* D503201F nop  */ break;
        case 0x78d38: /* 9100C3E0 add x0, sp, #0x30 */ set(h,0,reg(h,31)+UINT64_C(0x30));break;
        case 0x78d3c: /* 940000CC bl #0x7906c */ set(h,30,next);next=S(7906c);break;
        case 0x78d40: /* F90017FF str xzr, [sp, #0x28] */ write_word(h,reg(h,31)+UINT64_C(0x28),8,reg(h,32));break;
        case 0x78d44: /* B90027FF str wzr, [sp, #0x24] */ write_word(h,reg(h,31)+UINT64_C(0x24),4,reg(h,32));break;
        case 0x78d48: /* 90FFFF18 adrp x24, #0x58000 */ set(h,24,S(58000));break;
        case 0x78d4c: /* F944D308 ldr x8, [x24, #0x9a0] */ set(h,8,read_word(h,reg(h,24)+UINT64_C(0x9a0),8));break;
        case 0x78d50: /* A9401504 ldp x4, x5, [x8] */ set(h,4,read_word(h,reg(h,8)+UINT64_C(0x0),8));set(h,5,read_word(h,reg(h,8)+UINT64_C(0x0)+8,8));break;
        case 0x78d54: /* 9100C3E1 add x1, sp, #0x30 */ set(h,1,reg(h,31)+UINT64_C(0x30));break;
        case 0x78d58: /* 9100A3E2 add x2, sp, #0x28 */ set(h,2,reg(h,31)+UINT64_C(0x28));break;
        case 0x78d5c: /* 910093E3 add x3, sp, #0x24 */ set(h,3,reg(h,31)+UINT64_C(0x24));break;
        case 0x78d60: /* AA1403E0 mov x0, x20 */ move(h,0,20,64);break;
        case 0x78d64: /* 97FFE64F bl #0x726a0 */ set(h,30,next);next=service(h,h->services.property,S(726a0),next);break;
        case 0x78d68: /* 7100041F cmp w0, #1 */ compare(h,reg(h,0),UINT64_C(0x1),32);break;
        case 0x78d6c: /* 540006E1 b.ne #0x78e48 */ if(not_equal(h))next=S(78e48);break;
        case 0x78d70: /* B94027E8 ldr w8, [sp, #0x24] */ set(h,8,read_word(h,reg(h,31)+UINT64_C(0x24),4));break;
        case 0x78d74: /* 7100111F cmp w8, #4 */ compare(h,reg(h,8),UINT64_C(0x4),32);break;
        case 0x78d78: /* 54000821 b.ne #0x78e7c */ if(not_equal(h))next=S(78e7c);break;
        case 0x78d7c: /* F94017E8 ldr x8, [sp, #0x28] */ set(h,8,read_word(h,reg(h,31)+UINT64_C(0x28),8));break;
        case 0x78d80: /* B9400108 ldr w8, [x8] */ set(h,8,read_word(h,reg(h,8)+UINT64_C(0x0),4));break;
        case 0x78d84: /* B9000268 str w8, [x19] */ write_word(h,reg(h,19)+UINT64_C(0x0),4,reg(h,8));break;
        case 0x78d88: /* F90003F5 str x21, [sp] */ write_word(h,reg(h,31)+UINT64_C(0x0),8,reg(h,21));break;
        case 0x78d8c: /* 50C78083 adr x3, #0x7d9e */ set(h,3,S(7d9e));break;
        case 0x78d90: /* D503201F nop  */ break;
        case 0x78d94: /* 9100C3F7 add x23, sp, #0x30 */ set(h,23,reg(h,31)+UINT64_C(0x30));break;
        case 0x78d98: /* 9100C3E0 add x0, sp, #0x30 */ set(h,0,reg(h,31)+UINT64_C(0x30));break;
        case 0x78d9c: /* 940000B4 bl #0x7906c */ set(h,30,next);next=S(7906c);break;
        case 0x78da0: /* F90017FF str xzr, [sp, #0x28] */ write_word(h,reg(h,31)+UINT64_C(0x28),8,reg(h,32));break;
        case 0x78da4: /* B90027FF str wzr, [sp, #0x24] */ write_word(h,reg(h,31)+UINT64_C(0x24),4,reg(h,32));break;
        case 0x78da8: /* F944D308 ldr x8, [x24, #0x9a0] */ set(h,8,read_word(h,reg(h,24)+UINT64_C(0x9a0),8));break;
        case 0x78dac: /* A9401504 ldp x4, x5, [x8] */ set(h,4,read_word(h,reg(h,8)+UINT64_C(0x0),8));set(h,5,read_word(h,reg(h,8)+UINT64_C(0x0)+8,8));break;
        case 0x78db0: /* 9100C3E1 add x1, sp, #0x30 */ set(h,1,reg(h,31)+UINT64_C(0x30));break;
        case 0x78db4: /* 9100A3E2 add x2, sp, #0x28 */ set(h,2,reg(h,31)+UINT64_C(0x28));break;
        case 0x78db8: /* 910093E3 add x3, sp, #0x24 */ set(h,3,reg(h,31)+UINT64_C(0x24));break;
        case 0x78dbc: /* AA1403E0 mov x0, x20 */ move(h,0,20,64);break;
        case 0x78dc0: /* 97FFE638 bl #0x726a0 */ set(h,30,next);next=service(h,h->services.property,S(726a0),next);break;
        case 0x78dc4: /* 7100041F cmp w0, #1 */ compare(h,reg(h,0),UINT64_C(0x1),32);break;
        case 0x78dc8: /* 540006C1 b.ne #0x78ea0 */ if(not_equal(h))next=S(78ea0);break;
        case 0x78dcc: /* B94027E8 ldr w8, [sp, #0x24] */ set(h,8,read_word(h,reg(h,31)+UINT64_C(0x24),4));break;
        case 0x78dd0: /* 7100111F cmp w8, #4 */ compare(h,reg(h,8),UINT64_C(0x4),32);break;
        case 0x78dd4: /* 54000541 b.ne #0x78e7c */ if(not_equal(h))next=S(78e7c);break;
        case 0x78dd8: /* F94017E8 ldr x8, [sp, #0x28] */ set(h,8,read_word(h,reg(h,31)+UINT64_C(0x28),8));break;
        case 0x78ddc: /* B9400108 ldr w8, [x8] */ set(h,8,read_word(h,reg(h,8)+UINT64_C(0x0),4));break;
        case 0x78de0: /* B9000668 str w8, [x19, #4] */ write_word(h,reg(h,19)+UINT64_C(0x4),4,reg(h,8));break;
        case 0x78de4: /* 34000356 cbz w22, #0x78e4c */ if((uint32_t)reg(h,22)==0)next=S(78e4c);break;
        case 0x78de8: /* F90003F5 str x21, [sp] */ write_word(h,reg(h,31)+UINT64_C(0x0),8,reg(h,21));break;
        case 0x78dec: /* 50C77DE3 adr x3, #0x7daa */ set(h,3,S(7daa));break;
        case 0x78df0: /* D503201F nop  */ break;
        case 0x78df4: /* 9100C3F5 add x21, sp, #0x30 */ set(h,21,reg(h,31)+UINT64_C(0x30));break;
        case 0x78df8: /* 9100C3E0 add x0, sp, #0x30 */ set(h,0,reg(h,31)+UINT64_C(0x30));break;
        case 0x78dfc: /* 9400009C bl #0x7906c */ set(h,30,next);next=S(7906c);break;
        case 0x78e00: /* F90017FF str xzr, [sp, #0x28] */ write_word(h,reg(h,31)+UINT64_C(0x28),8,reg(h,32));break;
        case 0x78e04: /* B90027FF str wzr, [sp, #0x24] */ write_word(h,reg(h,31)+UINT64_C(0x24),4,reg(h,32));break;
        case 0x78e08: /* F944D308 ldr x8, [x24, #0x9a0] */ set(h,8,read_word(h,reg(h,24)+UINT64_C(0x9a0),8));break;
        case 0x78e0c: /* A9401504 ldp x4, x5, [x8] */ set(h,4,read_word(h,reg(h,8)+UINT64_C(0x0),8));set(h,5,read_word(h,reg(h,8)+UINT64_C(0x0)+8,8));break;
        case 0x78e10: /* 9100C3E1 add x1, sp, #0x30 */ set(h,1,reg(h,31)+UINT64_C(0x30));break;
        case 0x78e14: /* 9100A3E2 add x2, sp, #0x28 */ set(h,2,reg(h,31)+UINT64_C(0x28));break;
        case 0x78e18: /* 910093E3 add x3, sp, #0x24 */ set(h,3,reg(h,31)+UINT64_C(0x24));break;
        case 0x78e1c: /* AA1403E0 mov x0, x20 */ move(h,0,20,64);break;
        case 0x78e20: /* 97FFE620 bl #0x726a0 */ set(h,30,next);next=service(h,h->services.property,S(726a0),next);break;
        case 0x78e24: /* 7100041F cmp w0, #1 */ compare(h,reg(h,0),UINT64_C(0x1),32);break;
        case 0x78e28: /* 540004E1 b.ne #0x78ec4 */ if(not_equal(h))next=S(78ec4);break;
        case 0x78e2c: /* B94027E8 ldr w8, [sp, #0x24] */ set(h,8,read_word(h,reg(h,31)+UINT64_C(0x24),4));break;
        case 0x78e30: /* 7100111F cmp w8, #4 */ compare(h,reg(h,8),UINT64_C(0x4),32);break;
        case 0x78e34: /* 54000241 b.ne #0x78e7c */ if(not_equal(h))next=S(78e7c);break;
        case 0x78e38: /* F94017E8 ldr x8, [sp, #0x28] */ set(h,8,read_word(h,reg(h,31)+UINT64_C(0x28),8));break;
        case 0x78e3c: /* B9400108 ldr w8, [x8] */ set(h,8,read_word(h,reg(h,8)+UINT64_C(0x0),4));break;
        case 0x78e40: /* B9000A68 str w8, [x19, #8] */ write_word(h,reg(h,19)+UINT64_C(0x8),4,reg(h,8));break;
        case 0x78e44: /* 14000002 b #0x78e4c */ next=S(78e4c);break;
        case 0x78e48: /* 35000357 cbnz w23, #0x78eb0 */ if((uint32_t)reg(h,23)!=0)next=S(78eb0);break;
        case 0x78e4c: /* F85C83A8 ldur x8, [x29, #-0x38] */ set(h,8,read_word(h,reg(h,29)-UINT64_C(0x38),8));break;
        case 0x78e50: /* D503201F nop  */ break;
        case 0x78e54: /* D503201F nop  */ break;
        case 0x78e58: /* 58CB6749 ldr x9, #0xfb40 */ set(h,9,read_word(h,S(fb40),8));break;
        case 0x78e5c: /* EB08013F cmp x9, x8 */ compare(h,reg(h,9),reg(h,8),64);break;
        case 0x78e60: /* 540001E1 b.ne #0x78e9c */ if(not_equal(h))next=S(78e9c);break;
        case 0x78e64: /* A9497BFD ldp x29, x30, [sp, #0x90] */ restore(h,reg(h,31)+UINT64_C(0x90),29);restore(h,reg(h,31)+UINT64_C(0x90)+8,30);break;
        case 0x78e68: /* A9484FF4 ldp x20, x19, [sp, #0x80] */ restore(h,reg(h,31)+UINT64_C(0x80),20);restore(h,reg(h,31)+UINT64_C(0x80)+8,19);break;
        case 0x78e6c: /* A94757F6 ldp x22, x21, [sp, #0x70] */ restore(h,reg(h,31)+UINT64_C(0x70),22);restore(h,reg(h,31)+UINT64_C(0x70)+8,21);break;
        case 0x78e70: /* A9465FF8 ldp x24, x23, [sp, #0x60] */ restore(h,reg(h,31)+UINT64_C(0x60),24);restore(h,reg(h,31)+UINT64_C(0x60)+8,23);break;
        case 0x78e74: /* 910283FF add sp, sp, #0xa0 */ set(h,31,reg(h,31)+UINT64_C(0xa0));break;
        case 0x78e78: /* D65F0FFF retab  */ next=action(h,18,UINT64_C(0xd65f0fff),reg(h,30),reg(h,31));if(reg(h,31)!=h->entry_sp||next!=h->return_pc)halt(h,4,next,next,0);h->r->stop=next;h->r->returned=1;return;
        case 0x78e7c: /* F9000BE8 str x8, [sp, #0x10] */ write_word(h,reg(h,31)+UINT64_C(0x10),8,reg(h,8));break;
        case 0x78e80: /* 10C77688 adr x8, #0x7d50 */ set(h,8,S(7d50));break;
        case 0x78e84: /* D503201F nop  */ break;
        case 0x78e88: /* 9100C3E9 add x9, sp, #0x30 */ set(h,9,reg(h,31)+UINT64_C(0x30));break;
        case 0x78e8c: /* A90027E8 stp x8, x9, [sp] */ spill(h,reg(h,31)+UINT64_C(0x0),8);spill(h,reg(h,31)+UINT64_C(0x0)+8,9);break;
        case 0x78e90: /* 70C77680 adr x0, #0x7d63 */ set(h,0,S(7d63));break;
        case 0x78e94: /* D503201F nop  */ break;
        case 0x78e98: /* 94006EEB bl #0x94a44 */ set(h,30,next);pending(h,S(94a44),next);break;
        case 0x78e9c: /* 97FFD39F bl #0x6dd18 */ set(h,30,next);pending(h,S(6dd18),next);break;
        case 0x78ea0: /* 10C77588 adr x8, #0x7d50 */ set(h,8,S(7d50));break;
        case 0x78ea4: /* D503201F nop  */ break;
        case 0x78ea8: /* F90007F7 str x23, [sp, #8] */ write_word(h,reg(h,31)+UINT64_C(0x8),8,reg(h,23));break;
        case 0x78eac: /* 14000009 b #0x78ed0 */ next=S(78ed0);break;
        case 0x78eb0: /* 10C77508 adr x8, #0x7d50 */ set(h,8,S(7d50));break;
        case 0x78eb4: /* D503201F nop  */ break;
        case 0x78eb8: /* 9100C3E9 add x9, sp, #0x30 */ set(h,9,reg(h,31)+UINT64_C(0x30));break;
        case 0x78ebc: /* F90007E9 str x9, [sp, #8] */ write_word(h,reg(h,31)+UINT64_C(0x8),8,reg(h,9));break;
        case 0x78ec0: /* 14000004 b #0x78ed0 */ next=S(78ed0);break;
        case 0x78ec4: /* 10C77468 adr x8, #0x7d50 */ set(h,8,S(7d50));break;
        case 0x78ec8: /* D503201F nop  */ break;
        case 0x78ecc: /* F90007F5 str x21, [sp, #8] */ write_word(h,reg(h,31)+UINT64_C(0x8),8,reg(h,21));break;
        case 0x78ed0: /* F90003E8 str x8, [sp] */ write_word(h,reg(h,31)+UINT64_C(0x0),8,reg(h,8));break;
        case 0x78ed4: /* 50C77280 adr x0, #0x7d26 */ set(h,0,S(7d26));break;
        case 0x78ed8: /* D503201F nop  */ break;
        case 0x78edc: /* 94006EDA bl #0x94a44 */ set(h,30,next);pending(h,S(94a44),next);break;
        case 0x78ee0: /* D503237F pacibsp  */ set(h,30,action(h,17,UINT64_C(0xd503237f),reg(h,30),reg(h,31)));break;
        case 0x78ee4: /* D10183FF sub sp, sp, #0x60 */ set(h,31,reg(h,31)-UINT64_C(0x60));break;
        case 0x78ee8: /* A90357F6 stp x22, x21, [sp, #0x30] */ spill(h,reg(h,31)+UINT64_C(0x30),22);spill(h,reg(h,31)+UINT64_C(0x30)+8,21);break;
        case 0x78eec: /* A9044FF4 stp x20, x19, [sp, #0x40] */ spill(h,reg(h,31)+UINT64_C(0x40),20);spill(h,reg(h,31)+UINT64_C(0x40)+8,19);break;
        case 0x78ef0: /* A9057BFD stp x29, x30, [sp, #0x50] */ spill(h,reg(h,31)+UINT64_C(0x50),29);spill(h,reg(h,31)+UINT64_C(0x50)+8,30);break;
        case 0x78ef4: /* 910143FD add x29, sp, #0x50 */ set(h,29,reg(h,31)+UINT64_C(0x50));break;
        case 0x78ef8: /* AA0203F4 mov x20, x2 */ move(h,20,2,64);break;
        case 0x78efc: /* AA0103F3 mov x19, x1 */ move(h,19,1,64);break;
        case 0x78f00: /* AA0003E1 mov x1, x0 */ move(h,1,0,64);break;
        case 0x78f04: /* F9000FFF str xzr, [sp, #0x18] */ write_word(h,reg(h,31)+UINT64_C(0x18),8,reg(h,32));break;
        case 0x78f08: /* 90FFFF15 adrp x21, #0x58000 */ set(h,21,S(58000));break;
        case 0x78f0c: /* F944D2A0 ldr x0, [x21, #0x9a0] */ set(h,0,read_word(h,reg(h,21)+UINT64_C(0x9a0),8));break;
        case 0x78f10: /* 910063E3 add x3, sp, #0x18 */ set(h,3,reg(h,31)+UINT64_C(0x18));break;
        case 0x78f14: /* 97FFE54B bl #0x72440 */ set(h,30,next);next=service(h,h->services.lookup,S(72440),next);break;
        case 0x78f18: /* 7100041F cmp w0, #1 */ compare(h,reg(h,0),UINT64_C(0x1),32);break;
        case 0x78f1c: /* 540007C1 b.ne #0x79014 */ if(not_equal(h))next=S(79014);break;
        case 0x78f20: /* F9400FF4 ldr x20, [sp, #0x18] */ set(h,20,read_word(h,reg(h,31)+UINT64_C(0x18),8));break;
        case 0x78f24: /* F90017FF str xzr, [sp, #0x28] */ write_word(h,reg(h,31)+UINT64_C(0x28),8,reg(h,32));break;
        case 0x78f28: /* B90027FF str wzr, [sp, #0x24] */ write_word(h,reg(h,31)+UINT64_C(0x24),4,reg(h,32));break;
        case 0x78f2c: /* F944D2A8 ldr x8, [x21, #0x9a0] */ set(h,8,read_word(h,reg(h,21)+UINT64_C(0x9a0),8));break;
        case 0x78f30: /* A9401504 ldp x4, x5, [x8] */ set(h,4,read_word(h,reg(h,8)+UINT64_C(0x0),8));set(h,5,read_word(h,reg(h,8)+UINT64_C(0x0)+8,8));break;
        case 0x78f34: /* 70C775F5 adr x21, #0x7df3 */ set(h,21,S(7df3));break;
        case 0x78f38: /* D503201F nop  */ break;
        case 0x78f3c: /* 9100A3E2 add x2, sp, #0x28 */ set(h,2,reg(h,31)+UINT64_C(0x28));break;
        case 0x78f40: /* 910093E3 add x3, sp, #0x24 */ set(h,3,reg(h,31)+UINT64_C(0x24));break;
        case 0x78f44: /* AA1403E0 mov x0, x20 */ move(h,0,20,64);break;
        case 0x78f48: /* AA1503E1 mov x1, x21 */ move(h,1,21,64);break;
        case 0x78f4c: /* 97FFE5D5 bl #0x726a0 */ set(h,30,next);next=service(h,h->services.property,S(726a0),next);break;
        case 0x78f50: /* 7100041F cmp w0, #1 */ compare(h,reg(h,0),UINT64_C(0x1),32);break;
        case 0x78f54: /* 54000721 b.ne #0x79038 */ if(not_equal(h))next=S(79038);break;
        case 0x78f58: /* B94027E8 ldr w8, [sp, #0x24] */ set(h,8,read_word(h,reg(h,31)+UINT64_C(0x24),4));break;
        case 0x78f5c: /* 7100111F cmp w8, #4 */ compare(h,reg(h,8),UINT64_C(0x4),32);break;
        case 0x78f60: /* 54000781 b.ne #0x79050 */ if(not_equal(h))next=S(79050);break;
        case 0x78f64: /* F94017E8 ldr x8, [sp, #0x28] */ set(h,8,read_word(h,reg(h,31)+UINT64_C(0x28),8));break;
        case 0x78f68: /* B9400108 ldr w8, [x8] */ set(h,8,read_word(h,reg(h,8)+UINT64_C(0x0),4));break;
        case 0x78f6c: /* AA1303F5 mov x21, x19 */ move(h,21,19,64);break;
        case 0x78f70: /* B80286A8 str w8, [x21], #0x28 */ write_word(h,reg(h,21)+UINT64_C(0x0),4,reg(h,8));set(h,21,reg(h,21)+UINT64_C(0x28));break;
        case 0x78f74: /* 91001261 add x1, x19, #4 */ set(h,1,reg(h,19)+UINT64_C(0x4));break;
        case 0x78f78: /* 70C77442 adr x2, #0x7e03 */ set(h,2,S(7e03));break;
        case 0x78f7c: /* D503201F nop  */ break;
        case 0x78f80: /* AA1403E0 mov x0, x20 */ move(h,0,20,64);break;
        case 0x78f84: /* 52800023 mov w3, #1 */ set(h,3,UINT64_C(0x1));break;
        case 0x78f88: /* 52800004 mov w4, #0 */ set(h,4,UINT64_C(0x0));break;
        case 0x78f8c: /* 97FFFF56 bl #0x78ce4 */ set(h,30,next);next=service(h,h->services.register_record,S(78ce4),next);break;
        case 0x78f90: /* 91004261 add x1, x19, #0x10 */ set(h,1,reg(h,19)+UINT64_C(0x10));break;
        case 0x78f94: /* 70C773C2 adr x2, #0x7e0f */ set(h,2,S(7e0f));break;
        case 0x78f98: /* D503201F nop  */ break;
        case 0x78f9c: /* AA1403E0 mov x0, x20 */ move(h,0,20,64);break;
        case 0x78fa0: /* 52800023 mov w3, #1 */ set(h,3,UINT64_C(0x1));break;
        case 0x78fa4: /* 52800004 mov w4, #0 */ set(h,4,UINT64_C(0x0));break;
        case 0x78fa8: /* 97FFFF4F bl #0x78ce4 */ set(h,30,next);next=service(h,h->services.register_record,S(78ce4),next);break;
        case 0x78fac: /* 9100D261 add x1, x19, #0x34 */ set(h,1,reg(h,19)+UINT64_C(0x34));break;
        case 0x78fb0: /* 70C77342 adr x2, #0x7e1b */ set(h,2,S(7e1b));break;
        case 0x78fb4: /* D503201F nop  */ break;
        case 0x78fb8: /* AA1403E0 mov x0, x20 */ move(h,0,20,64);break;
        case 0x78fbc: /* 52800023 mov w3, #1 */ set(h,3,UINT64_C(0x1));break;
        case 0x78fc0: /* 52800024 mov w4, #1 */ set(h,4,UINT64_C(0x1));break;
        case 0x78fc4: /* 97FFFF48 bl #0x78ce4 */ set(h,30,next);next=service(h,h->services.register_record,S(78ce4),next);break;
        case 0x78fc8: /* 91007261 add x1, x19, #0x1c */ set(h,1,reg(h,19)+UINT64_C(0x1c));break;
        case 0x78fcc: /* 10C772A2 adr x2, #0x7e20 */ set(h,2,S(7e20));break;
        case 0x78fd0: /* D503201F nop  */ break;
        case 0x78fd4: /* AA1403E0 mov x0, x20 */ move(h,0,20,64);break;
        case 0x78fd8: /* 52800003 mov w3, #0 */ set(h,3,UINT64_C(0x0));break;
        case 0x78fdc: /* 52800024 mov w4, #1 */ set(h,4,UINT64_C(0x1));break;
        case 0x78fe0: /* 97FFFF41 bl #0x78ce4 */ set(h,30,next);next=service(h,h->services.register_record,S(78ce4),next);break;
        case 0x78fe4: /* 70C77202 adr x2, #0x7e27 */ set(h,2,S(7e27));break;
        case 0x78fe8: /* D503201F nop  */ break;
        case 0x78fec: /* AA1403E0 mov x0, x20 */ move(h,0,20,64);break;
        case 0x78ff0: /* AA1503E1 mov x1, x21 */ move(h,1,21,64);break;
        case 0x78ff4: /* 52800003 mov w3, #0 */ set(h,3,UINT64_C(0x0));break;
        case 0x78ff8: /* 52800024 mov w4, #1 */ set(h,4,UINT64_C(0x1));break;
        case 0x78ffc: /* A9457BFD ldp x29, x30, [sp, #0x50] */ restore(h,reg(h,31)+UINT64_C(0x50),29);restore(h,reg(h,31)+UINT64_C(0x50)+8,30);break;
        case 0x79000: /* A9444FF4 ldp x20, x19, [sp, #0x40] */ restore(h,reg(h,31)+UINT64_C(0x40),20);restore(h,reg(h,31)+UINT64_C(0x40)+8,19);break;
        case 0x79004: /* A94357F6 ldp x22, x21, [sp, #0x30] */ restore(h,reg(h,31)+UINT64_C(0x30),22);restore(h,reg(h,31)+UINT64_C(0x30)+8,21);break;
        case 0x79008: /* 910183FF add sp, sp, #0x60 */ set(h,31,reg(h,31)+UINT64_C(0x60));break;
        case 0x7900c: /* D50323FF autibsp  */ set(h,30,action(h,22,UINT64_C(0xd50323ff),reg(h,30),reg(h,31)));if(reg(h,31)!=h->entry_sp||reg(h,30)!=h->return_pc)halt(h,4,h->pc,reg(h,30),0);break;
        case 0x79010: /* 17FFFF35 b #0x78ce4 */ next=service(h,h->services.register_record,S(78ce4),reg(h,30));if(next!=h->return_pc||reg(h,31)!=h->entry_sp)halt(h,4,next,next,0);h->r->stop=next;h->r->returned=1;return;
        case 0x79014: /* 10C74C88 adr x8, #0x79a4 */ set(h,8,S(79a4));break;
        case 0x79018: /* D503201F nop  */ break;
        case 0x7901c: /* 30C76E09 adr x9, #0x7ddd */ set(h,9,S(7ddd));break;
        case 0x79020: /* D503201F nop  */ break;
        case 0x79024: /* A900D3E8 stp x8, x20, [sp, #8] */ spill(h,reg(h,31)+UINT64_C(0x8),8);spill(h,reg(h,31)+UINT64_C(0x8)+8,20);break;
        case 0x79028: /* F90003E9 str x9, [sp] */ write_word(h,reg(h,31)+UINT64_C(0x0),8,reg(h,9));break;
        case 0x7902c: /* 70C76C40 adr x0, #0x7db7 */ set(h,0,S(7db7));break;
        case 0x79030: /* D503201F nop  */ break;
        case 0x79034: /* 94006E84 bl #0x94a44 */ set(h,30,next);pending(h,S(94a44),next);break;
        case 0x79038: /* 10C768C8 adr x8, #0x7d50 */ set(h,8,S(7d50));break;
        case 0x7903c: /* D503201F nop  */ break;
        case 0x79040: /* A90057E8 stp x8, x21, [sp] */ spill(h,reg(h,31)+UINT64_C(0x0),8);spill(h,reg(h,31)+UINT64_C(0x0)+8,21);break;
        case 0x79044: /* 50C76700 adr x0, #0x7d26 */ set(h,0,S(7d26));break;
        case 0x79048: /* D503201F nop  */ break;
        case 0x7904c: /* 94006E7E bl #0x94a44 */ set(h,30,next);pending(h,S(94a44),next);break;
        case 0x79050: /* 10C76809 adr x9, #0x7d50 */ set(h,9,S(7d50));break;
        case 0x79054: /* D503201F nop  */ break;
        case 0x79058: /* A900A3F5 stp x21, x8, [sp, #8] */ spill(h,reg(h,31)+UINT64_C(0x8),21);spill(h,reg(h,31)+UINT64_C(0x8)+8,8);break;
        case 0x7905c: /* F90003E9 str x9, [sp] */ write_word(h,reg(h,31)+UINT64_C(0x0),8,reg(h,9));break;
        case 0x79060: /* 70C76800 adr x0, #0x7d63 */ set(h,0,S(7d63));break;
        case 0x79064: /* D503201F nop  */ break;
        case 0x79068: /* 94006E77 bl #0x94a44 */ set(h,30,next);pending(h,S(94a44),next);break;
        case 0x7906c: /* D503237F pacibsp  */ h->format_return=reg(h,30);h->format_sp=reg(h,31);h->format_saved=1;set(h,30,action(h,17,UINT64_C(0xd503237f),reg(h,30),reg(h,31)));break;
        case 0x79070: /* D10083FF sub sp, sp, #0x20 */ set(h,31,reg(h,31)-UINT64_C(0x20));break;
        case 0x79074: /* A9017BFD stp x29, x30, [sp, #0x10] */ spill(h,reg(h,31)+UINT64_C(0x10),29);spill(h,reg(h,31)+UINT64_C(0x10)+8,30);break;
        case 0x79078: /* 910043FD add x29, sp, #0x10 */ set(h,29,reg(h,31)+UINT64_C(0x10));break;
        case 0x7907c: /* AA0303E4 mov x4, x3 */ move(h,4,3,64);break;
        case 0x79080: /* 910043A8 add x8, x29, #0x10 */ set(h,8,reg(h,29)+UINT64_C(0x10));break;
        case 0x79084: /* F90007E8 str x8, [sp, #8] */ write_word(h,reg(h,31)+UINT64_C(0x8),8,reg(h,8));break;
        case 0x79088: /* 910043A5 add x5, x29, #0x10 */ set(h,5,reg(h,29)+UINT64_C(0x10));break;
        case 0x7908c: /* 52800401 mov w1, #0x20 */ set(h,1,UINT64_C(0x20));break;
        case 0x79090: /* 52800002 mov w2, #0 */ set(h,2,UINT64_C(0x0));break;
        case 0x79094: /* 52800403 mov w3, #0x20 */ set(h,3,UINT64_C(0x20));break;
        case 0x79098: /* 97FFCF96 bl #0x6cef0 */ set(h,30,next);next=service(h,h->services.format,S(6cef0),next);break;
        case 0x7909c: /* A9417BFD ldp x29, x30, [sp, #0x10] */ restore(h,reg(h,31)+UINT64_C(0x10),29);restore(h,reg(h,31)+UINT64_C(0x10)+8,30);break;
        case 0x790a0: /* 910083FF add sp, sp, #0x20 */ set(h,31,reg(h,31)+UINT64_C(0x20));break;
        case 0x790a4: /* D65F0FFF retab  */ next=action(h,18,UINT64_C(0xd65f0fff),reg(h,30),reg(h,31));if(!h->format_saved||reg(h,31)!=h->format_sp||next!=h->format_return)halt(h,4,next,next,0);break;
/* END FIXED WORDS */
        default:halt(h,4,h->pc,h->pc,0);
        }
        h->pc=next;
    }
}
static int reference(const mapper_bus *bus,U base,U entry,
    const sptm_boot_allocate_state *input,const sptm_amcc_register_services *services,
    sptm_io_ranges_result *result,sptm_boot_allocate_state *out) {
    if(!result||!out)return 4;
    memset(result,0,sizeof(*result));
    Context h={.bus=bus,.r=result,.base=base,.pc=entry,.entry=entry};
    if(input){h.s=*input;h.return_pc=input->x[30];h.entry_sp=input->sp;}
    if(services)h.services=*services;
    if(!bus||!input){result->status=4;result->stop=result->missing=entry;}
    else execute(&h);
    result->value=h.s.x[0];*out=h.s;return(int)result->status;
}
int vm_sptm_register_record_with_services_reference(const mapper_bus *bus,U base,
    const sptm_boot_allocate_state *input,const sptm_amcc_register_services *services,
    sptm_io_ranges_result *result,sptm_boot_allocate_state *out) {
    return reference(bus,base,base+UINT64_C(0x78ce4),input,services,result,out);
}
int vm_sptm_register_record_reference(const mapper_bus *bus,U base,
    const sptm_boot_allocate_state *input,sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out) {
    return vm_sptm_register_record_with_services_reference(bus,base,input,NULL,result,out);
}
int vm_sptm_amcc_ctrr_record_with_services_reference(const mapper_bus *bus,U base,
    const sptm_boot_allocate_state *input,const sptm_amcc_register_services *services,
    sptm_io_ranges_result *result,sptm_boot_allocate_state *out) {
    return reference(bus,base,base+UINT64_C(0x78ee0),input,services,result,out);
}
int vm_sptm_amcc_ctrr_record_reference(const mapper_bus *bus,U base,
    const sptm_boot_allocate_state *input,sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out) {
    return vm_sptm_amcc_ctrr_record_with_services_reference(bus,base,input,NULL,result,out);
}
