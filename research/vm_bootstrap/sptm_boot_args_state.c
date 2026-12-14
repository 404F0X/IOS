/* The complete fixed75E14 constructor; same-domain fields are Bus inputs. */
#include "sptm_boot_args_state.h"
#include "sptm_shared_export_relocated.h"
#include "sptm_physical_record_va.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    sptm_boot_allocate_state s;
    sptm_io_ranges_result *r;
    U base,pc,boundary;
    struct { U address; unsigned known; } slots[32];
    unsigned count;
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
    h->s.x[n]=value;h->s.known_mask|=BIT(n);
}
static void move(Context*h,unsigned to,unsigned from,unsigned bits) {
    U value=from==31?reg(h,31):from==32?0:h->s.x[from];
    unsigned known=from>=31?1:(unsigned)(h->s.known_mask>>from&1);
    set(h,to,bits==32?(uint32_t)value:value);
    if(!known&&to<31)h->s.known_mask&=~BIT(to);
}
static U read_word(Context*h,U address,unsigned width) {
    U value=0;
    if(!h->bus->read||!h->bus->read(h->bus->opaque,h->pc,address,width,&value))
        halt(h,1,h->pc,address,width);
    h->r->reads++;return width<8?value&(BIT(width*8)-1):value;
}
static void write_word(Context*h,U address,unsigned width,U value) {
    if(width<8)value&=BIT(width*8)-1;
    if(!h->bus->write||!h->bus->write(h->bus->opaque,h->pc,address,width,value))
        halt(h,2,h->pc,address,width);
    h->r->writes++;
}
static void spill(Context*h,U address,unsigned a,unsigned b) {
    unsigned registers[2]={a,b};
    for(unsigned j=0;j<2;j++){
        unsigned n=registers[j];U at=address+j*8;
        write_word(h,at,8,n==32?0:h->s.x[n]);
        unsigned i=0;while(i<h->count&&h->slots[i].address!=at)i++;
        if(i==h->count){if(i==32)halt(h,4,h->pc,at,8);h->count++;}
        h->slots[i].address=at;
        h->slots[i].known=n==32?1:(unsigned)(h->s.known_mask>>n&1);
    }
}
static void pair_load(Context*h,U address,unsigned a,unsigned b) {
    U first=read_word(h,address,8),second=read_word(h,address+8,8);
    set(h,a,first);set(h,b,second);
    for(unsigned i=0;i<h->count;i++){
        if(h->slots[i].address==address&&!h->slots[i].known)h->s.known_mask&=~BIT(a);
        if(h->slots[i].address==address+8&&!h->slots[i].known)h->s.known_mask&=~BIT(b);
    }
}
static U sub_flags(Context*h,U a,U b,unsigned bits) {
    U mask=bits==32?UINT64_C(0xffffffff):UINT64_MAX;a&=mask;b&=mask;
    U value=(a-b)&mask;
    h->s.nzcv=((value>>(bits-1))<<3)|(!value?4:0)|(a>=b?2:0)|
        (((a^b)&(a^value))>>(bits-1)&1);
    h->s.nzcv_known=1;return value;
}
static unsigned cond(Context*h,unsigned condition) {
    if(!h->s.nzcv_known)halt(h,5,h->pc,32,0);
    unsigned flags=(unsigned)h->s.nzcv;
    switch(condition){case 0:return!!(flags&4);case 1:return!(flags&4);
    case 2:return!!(flags&2);case 3:return!(flags&2);case 8:return(flags&6)==2;
    case 9:return(flags&6)!=2;default:halt(h,4,h->pc,condition,0);return 0;}
}
static U action(Context*h,unsigned kind,U word,U operand,U modifier) {
    U value=modifier;h->r->actions++;
    if(!h->bus->action||!h->bus->action(h->bus->opaque,kind,h->pc,operand,&value))
        halt(h,3,h->pc,word,0);
    return value;
}
static void pending(Context*h,U target) {
    h->r->pending=(service_table_call){.pc=h->pc,.target=target,
        .return_pc=h->pc+4,.defined_argument_mask=h->s.known_mask&255};
    memcpy(h->r->pending.arguments,h->s.x,sizeof(h->r->pending.arguments));
    set(h,30,h->pc+4);h->r->value=h->s.x[0];halt(h,4,target,target,0);
}
static void property(Context*h) {
    sptm_boot_allocate_state state;sptm_io_ranges_result child;
    U expected=h->pc+4;set(h,30,expected);
    vm_sptm_io_property_state_reference(h->bus,h->base,&h->s,&child,&state);
    h->s=state;h->r->reads+=child.reads;h->r->writes+=child.writes;
    h->r->actions+=child.actions;
    if(child.status||!child.returned||child.stop!=expected){h->r->pending=child.pending;
        halt(h,child.status?child.status:4,child.stop,child.missing,child.width);}
}
static void physical_record(Context*h) {
    sptm_boot_allocate_state state;sptm_io_ranges_result child;
    U expected=h->pc+4;set(h,30,expected);
    vm_sptm_physical_record_va_reference(h->bus,h->base,&h->s,&child,&state);
    h->s=state;h->r->reads+=child.reads;h->r->writes+=child.writes;
    h->r->actions+=child.actions;
    if(child.status||!child.returned||child.stop!=expected){h->r->pending=child.pending;
        halt(h,child.status?child.status:4,child.stop,child.missing,child.width);}
}
static void shared(Context*h) {
    sptm_boot_allocate_state state;sptm_shared_export_result child;
    vm_sptm_shared_export_state_at_reference(h->bus,h->base,h->pc,&h->s,8,&child,&state);
    h->s=state;h->r->reads+=child.reads;h->r->writes+=child.writes;
    h->r->actions+=child.actions;
    if(child.status){h->r->pending=child.pending;halt(h,child.status,child.stop,child.missing,child.width);}
    h->pc=child.stop;
}
static void execute(Context*h) {
    if(setjmp(h->fault))return;
    for(;;){
        if(h->pc==h->boundary){h->r->stop=h->pc;h->r->value=h->s.x[0];return;}
        if(h->pc==S(76024)){shared(h);continue;}
        U next=h->pc+4;
        switch(h->pc-h->base){
/* BEGIN FIXED WORDS */
        case 0x75d50: /* 94000031 bl #0x75e14 */ set(h,30,next);next=S(75e14); break;
        case 0x75e14: /* D503245F bti c */  break;
        case 0x75e18: /* D53EF808 mrs x8, s3_6_c15_c8_0 */ set(h,8,action(h,12,UINT64_C(0xd53ef808),UINT64_C(0xd53ef808),0)); break;
        case 0x75e1c: /* B4001788 cbz x8, #0x7610c */ if(reg(h,8)==0)next=S(7610c); break;
        case 0x75e20: /* D53EFB28 mrs x8, s3_6_c15_c11_1 */ set(h,8,action(h,12,UINT64_C(0xd53efb28),UINT64_C(0xd53efb28),0)); break;
        case 0x75e24: /* D503237F pacibsp  */ set(h,30,action(h,17,UINT64_C(0xd503237f),reg(h,30),reg(h,31))); break;
        case 0x75e28: /* A9BC5FF8 stp x24, x23, [sp, #-0x40]! */ set(h,31,reg(h,31)-64);spill(h,reg(h,31),24,23); break;
        case 0x75e2c: /* A90157F6 stp x22, x21, [sp, #0x10] */ spill(h,reg(h,31)+16,22,21); break;
        case 0x75e30: /* A9024FF4 stp x20, x19, [sp, #0x20] */ spill(h,reg(h,31)+32,20,19); break;
        case 0x75e34: /* A9037BFD stp x29, x30, [sp, #0x30] */ spill(h,reg(h,31)+48,29,30); break;
        case 0x75e38: /* 9100C3FD add x29, sp, #0x30 */ set(h,29,reg(h,31)+UINT64_C(0x30)); break;
        case 0x75e3c: /* F9471D08 ldr x8, [x8, #0xe38] */ set(h,8,read_word(h,reg(h,8)+3640,8)); break;
        case 0x75e40: /* 10178EC9 adr x9, #0xa5018 */ set(h,9,S(a5018)); break;
        case 0x75e44: /* D503201F nop  */  break;
        case 0x75e48: /* 90FFFF33 adrp x19, #0x59000 */ set(h,19,S(59000)); break;
        case 0x75e4c: /* F941166A ldr x10, [x19, #0x228] */ set(h,10,read_word(h,reg(h,19)+552,8)); break;
        case 0x75e50: /* A9002928 stp x8, x10, [x9] */ spill(h,reg(h,9)+0,8,10); break;
        case 0x75e54: /* D503201F nop  */  break;
        case 0x75e58: /* 5817AD88 ldr x8, #0xa5408 */ set(h,8,read_word(h,S(a5408),8)); break;
        case 0x75e5c: /* 91658108 add x8, x8, #0x960, lsl #12 */ set(h,8,reg(h,8)+(UINT64_C(0x960)<<12)); break;
        case 0x75e60: /* D503201F nop  */  break;
        case 0x75e64: /* 58179A2A ldr x10, #0xa51a8 */ set(h,10,read_word(h,S(a51a8),8)); break;
        case 0x75e68: /* A9012928 stp x8, x10, [x9, #0x10] */ spill(h,reg(h,9)+16,8,10); break;
        case 0x75e6c: /* 10F78CA8 adr x8, #0x65000 */ set(h,8,S(65000)); break;
        case 0x75e70: /* D503201F nop  */  break;
        case 0x75e74: /* F9003128 str x8, [x9, #0x60] */ write_word(h,reg(h,9)+96,8,reg(h,8)); break;
        case 0x75e78: /* F0FFFF17 adrp x23, #0x58000 */ set(h,23,S(58000)); break;
        case 0x75e7c: /* F94136E0 ldr x0, [x23, #0x268] */ set(h,0,read_word(h,reg(h,23)+616,8)); break;
        case 0x75e80: /* 1017ABD6 adr x22, #0xa53f8 */ set(h,22,S(a53f8)); break;
        case 0x75e84: /* D503201F nop  */  break;
        case 0x75e88: /* F8BFC2C8 ldapr x8, [x22] */ set(h,8,read_word(h,reg(h,22)+0,8)); break;
        case 0x75e8c: /* 90000195 adrp x21, #0xa5000 */ set(h,21,S(a5000)); break;
        case 0x75e90: /* D0FFFF34 adrp x20, #0x5b000 */ set(h,20,S(5b000)); break;
        case 0x75e94: /* 36401408 tbz w8, #8, #0x76114 */ if(!((uint32_t)reg(h,8)&BIT(8)))next=S(76114); break;
        case 0x75e98: /* B94A5AA8 ldr w8, [x21, #0xa58] */ set(h,8,(uint32_t)(read_word(h,reg(h,21)+2648,4))); break;
        case 0x75e9c: /* 34000228 cbz w8, #0x75ee0 */ if((uint32_t)reg(h,8)==0)next=S(75ee0); break;
        case 0x75ea0: /* 1017DE49 adr x9, #0xa5a68 */ set(h,9,S(a5a68)); break;
        case 0x75ea4: /* D503201F nop  */  break;
        case 0x75ea8: /* 14000004 b #0x75eb8 */ next=S(75eb8); break;
        case 0x75eac: /* 91006129 add x9, x9, #0x18 */ set(h,9,reg(h,9)+UINT64_C(0x18)); break;
        case 0x75eb0: /* F1000508 subs x8, x8, #1 */ set(h,8,sub_flags(h,reg(h,8),UINT64_C(0x1),64)); break;
        case 0x75eb4: /* 54000160 b.eq #0x75ee0 */ if(cond(h,0))next=S(75ee0); break;
        case 0x75eb8: /* F85F812B ldur x11, [x9, #-8] */ set(h,11,read_word(h,reg(h,9)-8,8)); break;
        case 0x75ebc: /* EB0B000A subs x10, x0, x11 */ set(h,10,sub_flags(h,reg(h,0),reg(h,11),64)); break;
        case 0x75ec0: /* 54FFFF63 b.lo #0x75eac */ if(cond(h,3))next=S(75eac); break;
        case 0x75ec4: /* B940092C ldr w12, [x9, #8] */ set(h,12,(uint32_t)(read_word(h,reg(h,9)+8,4))); break;
        case 0x75ec8: /* 8B0C396B add x11, x11, x12, lsl #14 */ set(h,11,reg(h,11)+(reg(h,12)<<14)); break;
        case 0x75ecc: /* EB00017F cmp x11, x0 */ (void)sub_flags(h,reg(h,11),reg(h,0),64); break;
        case 0x75ed0: /* 54FFFEE9 b.ls #0x75eac */ if(cond(h,9))next=S(75eac); break;
        case 0x75ed4: /* F9400128 ldr x8, [x9] */ set(h,8,read_word(h,reg(h,9)+0,8)); break;
        case 0x75ed8: /* 8B080140 add x0, x10, x8 */ set(h,0,reg(h,10)+reg(h,8)); break;
        case 0x75edc: /* 14000002 b #0x75ee4 */ next=S(75ee4); break;
        case 0x75ee0: /* 94005D9E bl #0x8d558 */ physical_record(h); break;
        case 0x75ee4: /* 10178AB8 adr x24, #0xa5038 */ set(h,24,S(a5038)); break;
        case 0x75ee8: /* D503201F nop  */  break;
        case 0x75eec: /* F9000300 str x0, [x24] */ write_word(h,reg(h,24)+0,8,reg(h,0)); break;
        case 0x75ef0: /* 50C84060 adr x0, #0x66fe */ set(h,0,S(66fe)); break;
        case 0x75ef4: /* D503201F nop  */  break;
        case 0x75ef8: /* 52800021 mov w1, #1 */ set(h,1,(uint32_t)(UINT64_C(0x1))); break;
        case 0x75efc: /* 97FFF257 bl #0x72858 */ set(h,30,next);next=S(72858); break;
        case 0x75f00: /* F9400008 ldr x8, [x0] */ set(h,8,read_word(h,reg(h,0)+0,8)); break;
        case 0x75f04: /* F94136E9 ldr x9, [x23, #0x268] */ set(h,9,read_word(h,reg(h,23)+616,8)); break;
        case 0x75f08: /* 5287FFEA mov w10, #0x3fff */ set(h,10,(uint32_t)(UINT64_C(0x3fff))); break;
        case 0x75f0c: /* CB090108 sub x8, x8, x9 */ set(h,8,reg(h,8)-reg(h,9)); break;
        case 0x75f10: /* 8B0A0108 add x8, x8, x10 */ set(h,8,reg(h,8)+reg(h,10)); break;
        case 0x75f14: /* 9272C508 and x8, x8, #0xffffffffffffc000 */ set(h,8,reg(h,8)&UINT64_C(0xffffffffffffc000)); break;
        case 0x75f18: /* 10F19E09 adr x9, #0x592d8 */ set(h,9,S(592d8)); break;
        case 0x75f1c: /* D503201F nop  */  break;
        case 0x75f20: /* A900A708 stp x8, x9, [x24, #8] */ spill(h,reg(h,24)+8,8,9); break;
        case 0x75f24: /* 52800148 mov w8, #0xa */ set(h,8,(uint32_t)(UINT64_C(0xa))); break;
        case 0x75f28: /* B9001B08 str w8, [x24, #0x18] */ write_word(h,reg(h,24)+24,4,(uint32_t)reg(h,8)); break;
        case 0x75f2c: /* D503201F nop  */  break;
        case 0x75f30: /* 58F19A48 ldr x8, #0x59278 */ set(h,8,read_word(h,S(59278),8)); break;
        case 0x75f34: /* D503201F nop  */  break;
        case 0x75f38: /* 58F19CC9 ldr x9, #0x592d0 */ set(h,9,read_word(h,S(592d0),8)); break;
        case 0x75f3c: /* A9022708 stp x8, x9, [x24, #0x20] */ spill(h,reg(h,24)+32,8,9); break;
        case 0x75f40: /* 10C83DA0 adr x0, #0x66f4 */ set(h,0,S(66f4)); break;
        case 0x75f44: /* D503201F nop  */  break;
        case 0x75f48: /* 52800021 mov w1, #1 */ set(h,1,(uint32_t)(UINT64_C(0x1))); break;
        case 0x75f4c: /* 97FFF243 bl #0x72858 */ set(h,30,next);next=S(72858); break;
        case 0x75f50: /* F9400000 ldr x0, [x0] */ set(h,0,read_word(h,reg(h,0)+0,8)); break;
        case 0x75f54: /* F8BFC2C8 ldapr x8, [x22] */ set(h,8,read_word(h,reg(h,22)+0,8)); break;
        case 0x75f58: /* 36400EA8 tbz w8, #8, #0x7612c */ if(!((uint32_t)reg(h,8)&BIT(8)))next=S(7612c); break;
        case 0x75f5c: /* B94A5AA8 ldr w8, [x21, #0xa58] */ set(h,8,(uint32_t)(read_word(h,reg(h,21)+2648,4))); break;
        case 0x75f60: /* 34000228 cbz w8, #0x75fa4 */ if((uint32_t)reg(h,8)==0)next=S(75fa4); break;
        case 0x75f64: /* 1017D829 adr x9, #0xa5a68 */ set(h,9,S(a5a68)); break;
        case 0x75f68: /* D503201F nop  */  break;
        case 0x75f6c: /* 14000004 b #0x75f7c */ next=S(75f7c); break;
        case 0x75f70: /* 91006129 add x9, x9, #0x18 */ set(h,9,reg(h,9)+UINT64_C(0x18)); break;
        case 0x75f74: /* F1000508 subs x8, x8, #1 */ set(h,8,sub_flags(h,reg(h,8),UINT64_C(0x1),64)); break;
        case 0x75f78: /* 54000160 b.eq #0x75fa4 */ if(cond(h,0))next=S(75fa4); break;
        case 0x75f7c: /* F85F812B ldur x11, [x9, #-8] */ set(h,11,read_word(h,reg(h,9)-8,8)); break;
        case 0x75f80: /* EB0B000A subs x10, x0, x11 */ set(h,10,sub_flags(h,reg(h,0),reg(h,11),64)); break;
        case 0x75f84: /* 54FFFF63 b.lo #0x75f70 */ if(cond(h,3))next=S(75f70); break;
        case 0x75f88: /* B940092C ldr w12, [x9, #8] */ set(h,12,(uint32_t)(read_word(h,reg(h,9)+8,4))); break;
        case 0x75f8c: /* 8B0C396B add x11, x11, x12, lsl #14 */ set(h,11,reg(h,11)+(reg(h,12)<<14)); break;
        case 0x75f90: /* EB00017F cmp x11, x0 */ (void)sub_flags(h,reg(h,11),reg(h,0),64); break;
        case 0x75f94: /* 54FFFEE9 b.ls #0x75f70 */ if(cond(h,9))next=S(75f70); break;
        case 0x75f98: /* F9400128 ldr x8, [x9] */ set(h,8,read_word(h,reg(h,9)+0,8)); break;
        case 0x75f9c: /* 8B080140 add x0, x10, x8 */ set(h,0,reg(h,10)+reg(h,8)); break;
        case 0x75fa0: /* 14000002 b #0x75fa8 */ next=S(75fa8); break;
        case 0x75fa4: /* 94005D6D bl #0x8d558 */ physical_record(h); break;
        case 0x75fa8: /* 90000188 adrp x8, #0xa5000 */ set(h,8,S(a5000)); break;
        case 0x75fac: /* F9003500 str x0, [x8, #0x68] */ write_word(h,reg(h,8)+104,8,reg(h,0)); break;
        case 0x75fb0: /* 70C84FC0 adr x0, #0x69ab */ set(h,0,S(69ab)); break;
        case 0x75fb4: /* D503201F nop  */  break;
        case 0x75fb8: /* 52800021 mov w1, #1 */ set(h,1,(uint32_t)(UINT64_C(0x1))); break;
        case 0x75fbc: /* 97FFF227 bl #0x72858 */ set(h,30,next);next=S(72858); break;
        case 0x75fc0: /* F9400000 ldr x0, [x0] */ set(h,0,read_word(h,reg(h,0)+0,8)); break;
        case 0x75fc4: /* F8BFC2C8 ldapr x8, [x22] */ set(h,8,read_word(h,reg(h,22)+0,8)); break;
        case 0x75fc8: /* 36400BE8 tbz w8, #8, #0x76144 */ if(!((uint32_t)reg(h,8)&BIT(8)))next=S(76144); break;
        case 0x75fcc: /* B94A5AA8 ldr w8, [x21, #0xa58] */ set(h,8,(uint32_t)(read_word(h,reg(h,21)+2648,4))); break;
        case 0x75fd0: /* 34000228 cbz w8, #0x76014 */ if((uint32_t)reg(h,8)==0)next=S(76014); break;
        case 0x75fd4: /* 1017D4A9 adr x9, #0xa5a68 */ set(h,9,S(a5a68)); break;
        case 0x75fd8: /* D503201F nop  */  break;
        case 0x75fdc: /* 14000004 b #0x75fec */ next=S(75fec); break;
        case 0x75fe0: /* 91006129 add x9, x9, #0x18 */ set(h,9,reg(h,9)+UINT64_C(0x18)); break;
        case 0x75fe4: /* F1000508 subs x8, x8, #1 */ set(h,8,sub_flags(h,reg(h,8),UINT64_C(0x1),64)); break;
        case 0x75fe8: /* 54000160 b.eq #0x76014 */ if(cond(h,0))next=S(76014); break;
        case 0x75fec: /* F85F812B ldur x11, [x9, #-8] */ set(h,11,read_word(h,reg(h,9)-8,8)); break;
        case 0x75ff0: /* EB0B000A subs x10, x0, x11 */ set(h,10,sub_flags(h,reg(h,0),reg(h,11),64)); break;
        case 0x75ff4: /* 54FFFF63 b.lo #0x75fe0 */ if(cond(h,3))next=S(75fe0); break;
        case 0x75ff8: /* B940092C ldr w12, [x9, #8] */ set(h,12,(uint32_t)(read_word(h,reg(h,9)+8,4))); break;
        case 0x75ffc: /* 8B0C396B add x11, x11, x12, lsl #14 */ set(h,11,reg(h,11)+(reg(h,12)<<14)); break;
        case 0x76000: /* EB00017F cmp x11, x0 */ (void)sub_flags(h,reg(h,11),reg(h,0),64); break;
        case 0x76004: /* 54FFFEE9 b.ls #0x75fe0 */ if(cond(h,9))next=S(75fe0); break;
        case 0x76008: /* F9400128 ldr x8, [x9] */ set(h,8,read_word(h,reg(h,9)+0,8)); break;
        case 0x7600c: /* 8B080140 add x0, x10, x8 */ set(h,0,reg(h,10)+reg(h,8)); break;
        case 0x76010: /* 14000002 b #0x76018 */ next=S(76018); break;
        case 0x76014: /* 94005D51 bl #0x8d558 */ physical_record(h); break;
        case 0x76018: /* 101782C8 adr x8, #0xa5070 */ set(h,8,S(a5070)); break;
        case 0x7601c: /* D503201F nop  */  break;
        case 0x76020: /* F9000100 str x0, [x8] */ write_word(h,reg(h,8)+0,8,reg(h,0)); break;
        case 0x760f0: /* D53BE0C9 mrs x9, cntvctss_el0 */ set(h,9,action(h,12,UINT64_C(0xd53be0c9),UINT64_C(0xd53be0c9),0)); break;
        case 0x760f4: /* F9009509 str x9, [x8, #0x128] */ write_word(h,reg(h,8)+296,8,reg(h,9)); break;
        case 0x760f8: /* A9437BFD ldp x29, x30, [sp, #0x30] */ pair_load(h,reg(h,31)+48,29,30); break;
        case 0x760fc: /* A9424FF4 ldp x20, x19, [sp, #0x20] */ pair_load(h,reg(h,31)+32,20,19); break;
        case 0x76100: /* A94157F6 ldp x22, x21, [sp, #0x10] */ pair_load(h,reg(h,31)+16,22,21); break;
        case 0x76104: /* A8C45FF8 ldp x24, x23, [sp], #0x40 */ pair_load(h,reg(h,31)+0,24,23);set(h,31,reg(h,31)+64); break;
        case 0x76108: /* D65F0FFF retab  */ next=action(h,18,UINT64_C(0xd65f0fff),reg(h,30),reg(h,31));h->r->returned=1; break;
        case 0x7610c: /* D53CD048 mrs x8, tpidr_el2 */ set(h,8,action(h,12,UINT64_C(0xd53cd048),UINT64_C(0xd53cd048),0)); break;
        case 0x76110: /* 17FFFF45 b #0x75e24 */ next=S(75e24); break;
        case 0x76114: /* F945A288 ldr x8, [x20, #0xb40] */ set(h,8,read_word(h,reg(h,20)+2880,8)); break;
        case 0x76118: /* D503201F nop  */  break;
        case 0x7611c: /* 58F18829 ldr x9, #0x59220 */ set(h,9,read_word(h,S(59220),8)); break;
        case 0x76120: /* CB080008 sub x8, x0, x8 */ set(h,8,reg(h,0)-reg(h,8)); break;
        case 0x76124: /* 8B090100 add x0, x8, x9 */ set(h,0,reg(h,8)+reg(h,9)); break;
        case 0x76128: /* 17FFFF6F b #0x75ee4 */ next=S(75ee4); break;
        case 0x7612c: /* F945A288 ldr x8, [x20, #0xb40] */ set(h,8,read_word(h,reg(h,20)+2880,8)); break;
        case 0x76130: /* D503201F nop  */  break;
        case 0x76134: /* 58F18769 ldr x9, #0x59220 */ set(h,9,read_word(h,S(59220),8)); break;
        case 0x76138: /* CB080008 sub x8, x0, x8 */ set(h,8,reg(h,0)-reg(h,8)); break;
        case 0x7613c: /* 8B090100 add x0, x8, x9 */ set(h,0,reg(h,8)+reg(h,9)); break;
        case 0x76140: /* 17FFFF9A b #0x75fa8 */ next=S(75fa8); break;
        case 0x76144: /* F945A288 ldr x8, [x20, #0xb40] */ set(h,8,read_word(h,reg(h,20)+2880,8)); break;
        case 0x76148: /* D503201F nop  */  break;
        case 0x7614c: /* 58F186A9 ldr x9, #0x59220 */ set(h,9,read_word(h,S(59220),8)); break;
        case 0x76150: /* CB080008 sub x8, x0, x8 */ set(h,8,reg(h,0)-reg(h,8)); break;
        case 0x76154: /* 8B090100 add x0, x8, x9 */ set(h,0,reg(h,8)+reg(h,9)); break;
        case 0x76158: /* 17FFFFB0 b #0x76018 */ next=S(76018); break;
        case 0x72858: /* D503237F pacibsp  */ set(h,30,action(h,17,UINT64_C(0xd503237f),reg(h,30),reg(h,31))); break;
        case 0x7285c: /* D10143FF sub sp, sp, #0x50 */ set(h,31,reg(h,31)-UINT64_C(0x50)); break;
        case 0x72860: /* A9034FF4 stp x20, x19, [sp, #0x30] */ spill(h,reg(h,31)+48,20,19); break;
        case 0x72864: /* A9047BFD stp x29, x30, [sp, #0x40] */ spill(h,reg(h,31)+64,29,30); break;
        case 0x72868: /* 910103FD add x29, sp, #0x40 */ set(h,29,reg(h,31)+UINT64_C(0x40)); break;
        case 0x7286c: /* AA0003F3 mov x19, x0 */ move(h,19,0,64); break;
        case 0x72870: /* D503201F nop  */  break;
        case 0x72874: /* 58F2F420 ldr x0, #0x586f8 */ set(h,0,read_word(h,S(586f8),8)); break;
        case 0x72878: /* B4000340 cbz x0, #0x728e0 */ if(reg(h,0)==0)next=S(728e0); break;
        case 0x7287c: /* AA0103F4 mov x20, x1 */ move(h,20,1,64); break;
        case 0x72880: /* F81E83BF stur xzr, [x29, #-0x18] */ write_word(h,reg(h,29)-24,8,reg(h,32)); break;
        case 0x72884: /* B81E43BF stur wzr, [x29, #-0x1c] */ write_word(h,reg(h,29)-28,4,(uint32_t)reg(h,32)); break;
        case 0x72888: /* D503201F nop  */  break;
        case 0x7288c: /* 58F308A8 ldr x8, #0x589a0 */ set(h,8,read_word(h,S(589a0),8)); break;
        case 0x72890: /* A9401504 ldp x4, x5, [x8] */ pair_load(h,reg(h,8)+0,4,5); break;
        case 0x72894: /* D10063A2 sub x2, x29, #0x18 */ set(h,2,reg(h,29)-UINT64_C(0x18)); break;
        case 0x72898: /* D10073A3 sub x3, x29, #0x1c */ set(h,3,reg(h,29)-UINT64_C(0x1c)); break;
        case 0x7289c: /* AA1303E1 mov x1, x19 */ move(h,1,19,64); break;
        case 0x728a0: /* 97FFFF80 bl #0x726a0 */ property(h); break;
        case 0x728a4: /* 7100041F cmp w0, #1 */ (void)sub_flags(h,(uint32_t)reg(h,0),UINT64_C(0x1),32); break;
        case 0x728a8: /* 7A401A84 ccmp w20, #0, #4, ne */ if(cond(h,1))(void)sub_flags(h,(uint32_t)reg(h,20),UINT64_C(0x0),32);else{h->s.nzcv=4;h->s.nzcv_known=1;} break;
        case 0x728ac: /* 54000201 b.ne #0x728ec */ if(cond(h,1))next=S(728ec); break;
        case 0x728b0: /* 7100041F cmp w0, #1 */ (void)sub_flags(h,(uint32_t)reg(h,0),UINT64_C(0x1),32); break;
        case 0x728b4: /* 54000060 b.eq #0x728c0 */ if(cond(h,0))next=S(728c0); break;
        case 0x728b8: /* D2800000 mov x0, #0 */ set(h,0,UINT64_C(0x0)); break;
        case 0x728bc: /* 14000005 b #0x728d0 */ next=S(728d0); break;
        case 0x728c0: /* B85E43A8 ldur w8, [x29, #-0x1c] */ set(h,8,(uint32_t)(read_word(h,reg(h,29)-28,4))); break;
        case 0x728c4: /* 7100411F cmp w8, #0x10 */ (void)sub_flags(h,(uint32_t)reg(h,8),UINT64_C(0x10),32); break;
        case 0x728c8: /* 54000201 b.ne #0x72908 */ if(cond(h,1))next=S(72908); break;
        case 0x728cc: /* F85E83A0 ldur x0, [x29, #-0x18] */ set(h,0,read_word(h,reg(h,29)-24,8)); break;
        case 0x728d0: /* A9447BFD ldp x29, x30, [sp, #0x40] */ pair_load(h,reg(h,31)+64,29,30); break;
        case 0x728d4: /* A9434FF4 ldp x20, x19, [sp, #0x30] */ pair_load(h,reg(h,31)+48,20,19); break;
        case 0x728d8: /* 910143FF add sp, sp, #0x50 */ set(h,31,reg(h,31)+UINT64_C(0x50)); break;
        case 0x728dc: /* D65F0FFF retab  */ next=action(h,18,UINT64_C(0xd65f0fff),reg(h,30),reg(h,31)); break;
        case 0x728e0: /* 50CA11E0 adr x0, #0x6b1e */ set(h,0,S(6b1e)); break;
        case 0x728e4: /* D503201F nop  */  break;
        case 0x728e8: /* 94008867 bl #0x94a84 */ pending(h,S(94a84)); break;
        case 0x728ec: /* 50CA1388 adr x8, #0x6b5e */ set(h,8,S(6b5e)); break;
        case 0x728f0: /* D503201F nop  */  break;
        case 0x728f4: /* A900CFE0 stp x0, x19, [sp, #8] */ spill(h,reg(h,31)+8,0,19); break;
        case 0x728f8: /* F90003E8 str x8, [sp] */ write_word(h,reg(h,31)+0,8,reg(h,8)); break;
        case 0x728fc: /* 10CA11C0 adr x0, #0x6b34 */ set(h,0,S(6b34)); break;
        case 0x72900: /* D503201F nop  */  break;
        case 0x72904: /* 94008850 bl #0x94a44 */ pending(h,S(94a44)); break;
        case 0x72908: /* 50CA12A9 adr x9, #0x6b5e */ set(h,9,S(6b5e)); break;
        case 0x7290c: /* D503201F nop  */  break;
        case 0x72910: /* A900A3F3 stp x19, x8, [sp, #8] */ spill(h,reg(h,31)+8,19,8); break;
        case 0x72914: /* F90003E9 str x9, [sp] */ write_word(h,reg(h,31)+0,8,reg(h,9)); break;
        case 0x72918: /* 50CAC160 adr x0, #0x8146 */ set(h,0,S(8146)); break;
        case 0x7291c: /* D503201F nop  */  break;
        case 0x72920: /* 94008859 bl #0x94a84 */ pending(h,S(94a84)); break;
/* END FIXED WORDS */
        default:halt(h,4,h->pc,h->pc,0);
        }
        h->pc=next;
    }
}
int vm_sptm_boot_args_state_reference(const mapper_bus*bus,U base,U entry,
    const sptm_boot_allocate_state*input,U boundary,sptm_io_ranges_result*r,
    sptm_boot_allocate_state*out) {
    if(!r||!out)return 4;
    memset(r,0,sizeof(*r));Context h={.bus=bus,.base=base,.pc=entry,.boundary=boundary,.r=r};
    if(input)h.s=*input;
    if(!bus||!input){r->status=4;r->stop=r->missing=entry;}
    else execute(&h);
    *out=h.s;return(int)r->status;
}

int vm_sptm_boot_args_tail_reference(const mapper_bus*bus,U base,
    const sptm_boot_allocate_state*input,const sptm_boot_args_entry_tags*tags,
    sptm_io_ranges_result*r,sptm_boot_allocate_state*out) {
    static const unsigned saved_registers[8]={24,23,22,21,20,19,29,30};
    if(!r||!out)return 4;
    memset(r,0,sizeof(*r));
    Context h={.bus=bus,.base=base,.pc=base+UINT64_C(0x760f0),
        .boundary=base+UINT64_C(0x75d54),.r=r};
    if(input)h.s=*input;
    if(!bus||!input||!tags){r->status=4;r->stop=r->missing=h.pc;}
    else if(!input->sp_known||!tags->entry_sp_known||
        input->sp+64!=tags->entry_sp){
        r->status=5;r->stop=h.pc;r->missing=31;r->width=8;
    } else {
        for(unsigned i=0;i<8;i++){
            unsigned n=saved_registers[i];
            h.slots[i].address=input->sp+8*i;
            h.slots[i].known=n==30?1:(unsigned)(tags->entry_known_mask>>n&1);
        }
        h.count=8;
        execute(&h);
    }
    *out=h.s;return(int)r->status;
}
