/* Fixed T8132 payload: fileoff=PC offset-4000. Bounded/full788B4 APIs. */
#include "sptm_ctrr_finalize_setup.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    sptm_boot_allocate_state s;
    sptm_io_ranges_result *r;
    sptm_boot_region_service_fn lookup;
    sptm_ctrr_finalize_setup_services services;
    U base,pc,saved_mask,return_pc;
    unsigned full_body;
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
static void move(Context *h,unsigned dest,unsigned source,unsigned bits) {
    h->s.x[dest]=bits==32?(uint32_t)h->s.x[source]:h->s.x[source];
    h->s.known_mask=(h->s.known_mask&~BIT(dest))|
        ((h->s.known_mask&BIT(source))?BIT(dest):0);
}
static U read_word(Context *h,U address,unsigned width) {
    U value=0;
    if(!h->bus->read||!h->bus->read(h->bus->opaque,h->pc,address,width,&value))
        halt(h,1,h->pc,address,width);
    h->r->reads++;return width==1?(uint8_t)value:width==4?(uint32_t)value:value;
}
static void write_n(Context *h,U address,unsigned width,U value) {
    if(!h->bus->write||!h->bus->write(h->bus->opaque,h->pc,address,width,value))
        halt(h,2,h->pc,address,width);
    h->r->writes++;
}
static void write_word(Context *h,U address,U value) {write_n(h,address,8,value);}
static void spill(Context *h,U address,unsigned a,unsigned b) {
    write_word(h,address,h->s.x[a]);write_word(h,address+8,h->s.x[b]);
}
static void restore(Context *h,U address,unsigned a,unsigned b) {
    h->s.x[a]=read_word(h,address,8);
    h->s.known_mask=(h->s.known_mask&~BIT(a))|(h->saved_mask&BIT(a));
    h->s.x[b]=read_word(h,address+8,8);
    h->s.known_mask=(h->s.known_mask&~BIT(b))|(h->saved_mask&BIT(b));
}
static U action(Context *h,unsigned kind,U word,U operand,U carrier) {
    U value=carrier;h->r->actions++;
    if(!h->bus->action||!h->bus->action(h->bus->opaque,kind,h->pc,operand,&value))
        halt(h,3,h->pc,word,0);
    return value;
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
static U lookup(Context *h,U ret) {return call(h,h->lookup,S(72440),ret);}
static void compare(Context *h,U a,U b,unsigned bits) {
    U mask=bits==32?UINT64_C(0xffffffff):UINT64_MAX;
    a&=mask;b&=mask;U value=(a-b)&mask;
    h->s.nzcv=(((value>>(bits-1))&1)<<3)|(!value?4:0)|(a>=b?2:0)|
        ((((a^b)&(a^value))>>(bits-1))&1);
    h->s.nzcv_known=1;
}
static unsigned condition(Context *h,unsigned code) {
    if(!h->s.nzcv_known)halt(h,5,h->pc,32,4);
    if(code==0)return !!(h->s.nzcv&4);
    if(code==1)return !(h->s.nzcv&4);
    if(code==2)return !!(h->s.nzcv&2);
    if(code==8)return(h->s.nzcv&6)==2;
    if(code==9)return!(h->s.nzcv&2)||!!(h->s.nzcv&4);
    halt(h,4,h->pc,h->pc,0);return 0;
}
static void execute(Context *h) {
    if(setjmp(h->fault))return;
    for(;;){
        if(!h->full_body&&h->pc==S(78904))halt(h,4,h->pc,h->pc,0);
        U next=h->pc+4;
        switch(h->pc-h->base){
        case 0x788b4: /* D503237F pacibsp */ {
            U lr=reg(h,30),sp=reg(h,31);
            set(h,30,action(h,17,UINT64_C(0xd503237f),lr,sp));
            h->saved_mask=h->s.known_mask;h->return_pc=lr;break;
        }
        case 0x788b8: /* D10243FF sub sp, sp, #0x90 */ set(h,31,reg(h,31)-0x90);break;
        case 0x788bc: /* A9055FF8 stp x24, x23, [sp, #0x50] */ spill(h,reg(h,31)+0x50,24,23);break;
        case 0x788c0: /* A90657F6 stp x22, x21, [sp, #0x60] */ spill(h,reg(h,31)+0x60,22,21);break;
        case 0x788c4: /* A9074FF4 stp x20, x19, [sp, #0x70] */ spill(h,reg(h,31)+0x70,20,19);break;
        case 0x788c8: /* A9087BFD stp x29, x30, [sp, #0x80] */ spill(h,reg(h,31)+0x80,29,30);break;
        case 0x788cc: /* 910203FD add x29, sp, #0x80 */ set(h,29,reg(h,31)+0x80);break;
        case 0x788d0: /* B0000176 adrp x22, #0xa5000 */ set(h,22,S(a5000));break;
        case 0x788d4: /* 394D62C8 ldrb w8, [x22, #0x358] */ set(h,8,read_word(h,reg(h,22)+0x358,1));break;
        case 0x788d8: /* 370017A8 tbnz w8, #0, #0x78bcc */ if(reg(h,8)&1)next=S(78bcc);break;
        case 0x788dc: /* F9001BFF str xzr, [sp, #0x30] */ write_word(h,reg(h,31)+0x30,0);break;
        case 0x788e0: /* 90FFFF17 adrp x23, #0x58000 */ set(h,23,S(58000));break;
        case 0x788e4: /* F944D2E0 ldr x0, [x23, #0x9a0] */ set(h,0,read_word(h,reg(h,23)+0x9a0,8));break;
        case 0x788e8: /* 70C78342 adr x2, #0x7953 */ set(h,2,S(7953));break;
        case 0x788ec: /* D503201F nop */ break;
        case 0x788f0: /* 9100C3E3 add x3, sp, #0x30 */ set(h,3,reg(h,31)+0x30);break;
        case 0x788f4: /* D2800001 mov x1, #0 */ set(h,1,0);break;
        case 0x788f8: /* 97FFE6D2 bl #0x72440 */ next=lookup(h,next);break;
        case 0x788fc: /* 7100041F cmp w0, #1 */ {
            U a=(uint32_t)reg(h,0),value=(uint32_t)(a-1);
            h->s.nzcv=(((value>>31)&1)<<3)|(!value?4:0)|(a>=1?2:0)|
                ((((a^1)&(a^value))>>31)&1);
            h->s.nzcv_known=1;break;
        }
        case 0x78900: /* 540019E1 b.ne #0x78c3c */
            if(!h->s.nzcv_known)halt(h,5,h->pc,32,4);
            if(!(h->s.nzcv&4))next=S(78c3c);
            break;
        case 0x78bcc: /* A9487BFD ldp x29, x30, [sp, #0x80] */ restore(h,reg(h,31)+0x80,29,30);break;
        case 0x78bd0: /* A9474FF4 ldp x20, x19, [sp, #0x70] */ restore(h,reg(h,31)+0x70,20,19);break;
        case 0x78bd4: /* A94657F6 ldp x22, x21, [sp, #0x60] */ restore(h,reg(h,31)+0x60,22,21);break;
        case 0x78bd8: /* A9455FF8 ldp x24, x23, [sp, #0x50] */ restore(h,reg(h,31)+0x50,24,23);break;
        case 0x78bdc: /* 910243FF add sp, sp, #0x90 */ set(h,31,reg(h,31)+0x90);break;
        case 0x78be0: /* D65F0FFF retab */
            next=action(h,18,UINT64_C(0xd65f0fff),reg(h,30),reg(h,31));
            if(next!=h->return_pc)halt(h,4,next,next,0);
            h->r->stop=next;h->r->returned=1;return;
        case 0x78c3c: /* 30C76A48 adr x8, #0x7985 */ set(h,8,S(7985));break;
        case 0x78c40: /* D503201F nop */ break;
        case 0x78c44: /* F90003E8 str x8, [sp] */ write_word(h,reg(h,31),reg(h,8));break;
        case 0x78c48: /* 30C768E0 adr x0, #0x7965 */ set(h,0,S(7965));break;
        case 0x78c4c: /* D503201F nop */ break;
        case 0x78c50: /* 94006F7D bl #0x94a44 */ set(h,30,next);pending(h,S(94a44),next);break;
        case 0x78904: /* F9401BE1 ldr x1, [sp, #0x30] */ set(h,1,read_word(h,reg(h,31)+0x30,8));break;
        case 0x78908: /* F9001FFF str xzr, [sp, #0x38] */ write_n(h,reg(h,31)+0x38,8,0);break;
        case 0x7890c: /* F944D2E0 ldr x0, [x23, #0x9a0] */ set(h,0,read_word(h,reg(h,23)+0x9a0,8));break;
        case 0x78910: /* 10C784B3 adr x19, #0x79a4 */ set(h,19,S(79a4));break;
        case 0x78914: /* D503201F nop  */ break;
        case 0x78918: /* 9100E3E3 add x3, sp, #0x38 */ set(h,3,reg(h,31)+UINT64_C(0x38));break;
        case 0x7891c: /* AA1303E2 mov x2, x19 */ move(h,2,19,64);break;
        case 0x78920: /* 97FFE6C8 bl #0x72440 */ next=call(h,h->services.lookup,S(72440),next);break;
        case 0x78924: /* 7100041F cmp w0, #1 */ compare(h,(uint32_t)reg(h,0),UINT64_C(0x1),32);break;
        case 0x78928: /* 54001961 b.ne #0x78c54 */ if(condition(h,1))next=S(78c54);break;
        case 0x7892c: /* F9401FF4 ldr x20, [sp, #0x38] */ set(h,20,read_word(h,reg(h,31)+0x38,8));break;
        case 0x78930: /* F81C83BF stur xzr, [x29, #-0x38] */ write_n(h,reg(h,29)-0x38,8,0);break;
        case 0x78934: /* B81C43BF stur wzr, [x29, #-0x3c] */ write_n(h,reg(h,29)-0x3c,4,0);break;
        case 0x78938: /* F944D2E8 ldr x8, [x23, #0x9a0] */ set(h,8,read_word(h,reg(h,23)+0x9a0,8));break;
        case 0x7893c: /* A9401504 ldp x4, x5, [x8] */ {U address=reg(h,8);set(h,4,read_word(h,address,8));set(h,5,read_word(h,address+8,8));}break;
        case 0x78940: /* 70C79095 adr x21, #0x7b53 */ set(h,21,S(7b53));break;
        case 0x78944: /* D503201F nop  */ break;
        case 0x78948: /* D100E3A2 sub x2, x29, #0x38 */ set(h,2,reg(h,29)-UINT64_C(0x38));break;
        case 0x7894c: /* D100F3A3 sub x3, x29, #0x3c */ set(h,3,reg(h,29)-UINT64_C(0x3c));break;
        case 0x78950: /* AA1403E0 mov x0, x20 */ move(h,0,20,64);break;
        case 0x78954: /* AA1503E1 mov x1, x21 */ move(h,1,21,64);break;
        case 0x78958: /* 97FFE752 bl #0x726a0 */ next=call(h,h->services.property,S(726a0),next);break;
        case 0x7895c: /* 7100041F cmp w0, #1 */ compare(h,(uint32_t)reg(h,0),UINT64_C(0x1),32);break;
        case 0x78960: /* 54001501 b.ne #0x78c00 */ if(condition(h,1))next=S(78c00);break;
        case 0x78964: /* B85C43A8 ldur w8, [x29, #-0x3c] */ set(h,8,read_word(h,reg(h,29)-0x3c,4));break;
        case 0x78968: /* 7100111F cmp w8, #4 */ compare(h,(uint32_t)reg(h,8),UINT64_C(0x4),32);break;
        case 0x7896c: /* 540013C1 b.ne #0x78be4 */ if(condition(h,1))next=S(78be4);break;
        case 0x78970: /* F85C83A8 ldur x8, [x29, #-0x38] */ set(h,8,read_word(h,reg(h,29)-0x38,8));break;
        case 0x78974: /* B9400108 ldr w8, [x8] */ set(h,8,read_word(h,reg(h,8),4));break;
        case 0x78978: /* B0000178 adrp x24, #0xa5000 */ set(h,24,S(a5000));break;
        case 0x7897c: /* B901BB08 str w8, [x24, #0x1b8] */ write_n(h,reg(h,24)+0x1b8,4,(uint32_t)reg(h,8));break;
        case 0x78980: /* 7100451F cmp w8, #0x11 */ compare(h,(uint32_t)reg(h,8),UINT64_C(0x11),32);break;
        case 0x78984: /* 540014A2 b.hs #0x78c18 */ if(condition(h,2))next=S(78c18);break;
        case 0x78988: /* F81C83BF stur xzr, [x29, #-0x38] */ write_n(h,reg(h,29)-0x38,8,0);break;
        case 0x7898c: /* B81C43BF stur wzr, [x29, #-0x3c] */ write_n(h,reg(h,29)-0x3c,4,0);break;
        case 0x78990: /* F944D2E8 ldr x8, [x23, #0x9a0] */ set(h,8,read_word(h,reg(h,23)+0x9a0,8));break;
        case 0x78994: /* A9401504 ldp x4, x5, [x8] */ {U address=reg(h,8);set(h,4,read_word(h,address,8));set(h,5,read_word(h,address+8,8));}break;
        case 0x78998: /* 50C78F55 adr x21, #0x7b82 */ set(h,21,S(7b82));break;
        case 0x7899c: /* D503201F nop  */ break;
        case 0x789a0: /* D100E3A2 sub x2, x29, #0x38 */ set(h,2,reg(h,29)-UINT64_C(0x38));break;
        case 0x789a4: /* D100F3A3 sub x3, x29, #0x3c */ set(h,3,reg(h,29)-UINT64_C(0x3c));break;
        case 0x789a8: /* AA1403E0 mov x0, x20 */ move(h,0,20,64);break;
        case 0x789ac: /* AA1503E1 mov x1, x21 */ move(h,1,21,64);break;
        case 0x789b0: /* 97FFE73C bl #0x726a0 */ next=call(h,h->services.property,S(726a0),next);break;
        case 0x789b4: /* 7100041F cmp w0, #1 */ compare(h,(uint32_t)reg(h,0),UINT64_C(0x1),32);break;
        case 0x789b8: /* 54001241 b.ne #0x78c00 */ if(condition(h,1))next=S(78c00);break;
        case 0x789bc: /* B85C43A8 ldur w8, [x29, #-0x3c] */ set(h,8,read_word(h,reg(h,29)-0x3c,4));break;
        case 0x789c0: /* 7100111F cmp w8, #4 */ compare(h,(uint32_t)reg(h,8),UINT64_C(0x4),32);break;
        case 0x789c4: /* 54001101 b.ne #0x78be4 */ if(condition(h,1))next=S(78be4);break;
        case 0x789c8: /* F85C83A8 ldur x8, [x29, #-0x38] */ set(h,8,read_word(h,reg(h,29)-0x38,8));break;
        case 0x789cc: /* B9400109 ldr w9, [x8] */ set(h,9,read_word(h,reg(h,8),4));break;
        case 0x789d0: /* 10163F48 adr x8, #0xa51b8 */ set(h,8,S(a51b8));break;
        case 0x789d4: /* D503201F nop  */ break;
        case 0x789d8: /* B9000509 str w9, [x8, #4] */ write_n(h,reg(h,8)+0x4,4,(uint32_t)reg(h,9));break;
        case 0x789dc: /* B9400108 ldr w8, [x8] */ set(h,8,read_word(h,reg(h,8),4));break;
        case 0x789e0: /* 34000048 cbz w8, #0x789e8 */ if(!((uint32_t)reg(h,8)))next=S(789e8);break;
        case 0x789e4: /* 34001449 cbz w9, #0x78c6c */ if(!((uint32_t)reg(h,9)))next=S(78c6c);break;
        case 0x789e8: /* F81C83BF stur xzr, [x29, #-0x38] */ write_n(h,reg(h,29)-0x38,8,0);break;
        case 0x789ec: /* B81C43BF stur wzr, [x29, #-0x3c] */ write_n(h,reg(h,29)-0x3c,4,0);break;
        case 0x789f0: /* F944D2E8 ldr x8, [x23, #0x9a0] */ set(h,8,read_word(h,reg(h,23)+0x9a0,8));break;
        case 0x789f4: /* A9401504 ldp x4, x5, [x8] */ {U address=reg(h,8);set(h,4,read_word(h,address,8));set(h,5,read_word(h,address+8,8));}break;
        case 0x789f8: /* 30C78DF5 adr x21, #0x7bb5 */ set(h,21,S(7bb5));break;
        case 0x789fc: /* D503201F nop  */ break;
        case 0x78a00: /* D100E3A2 sub x2, x29, #0x38 */ set(h,2,reg(h,29)-UINT64_C(0x38));break;
        case 0x78a04: /* D100F3A3 sub x3, x29, #0x3c */ set(h,3,reg(h,29)-UINT64_C(0x3c));break;
        case 0x78a08: /* AA1403E0 mov x0, x20 */ move(h,0,20,64);break;
        case 0x78a0c: /* AA1503E1 mov x1, x21 */ move(h,1,21,64);break;
        case 0x78a10: /* 97FFE724 bl #0x726a0 */ next=call(h,h->services.property,S(726a0),next);break;
        case 0x78a14: /* 7100041F cmp w0, #1 */ compare(h,(uint32_t)reg(h,0),UINT64_C(0x1),32);break;
        case 0x78a18: /* 54000F41 b.ne #0x78c00 */ if(condition(h,1))next=S(78c00);break;
        case 0x78a1c: /* B85C43A8 ldur w8, [x29, #-0x3c] */ set(h,8,read_word(h,reg(h,29)-0x3c,4));break;
        case 0x78a20: /* 7100111F cmp w8, #4 */ compare(h,(uint32_t)reg(h,8),UINT64_C(0x4),32);break;
        case 0x78a24: /* 54000E01 b.ne #0x78be4 */ if(condition(h,1))next=S(78be4);break;
        case 0x78a28: /* F85C83A8 ldur x8, [x29, #-0x38] */ set(h,8,read_word(h,reg(h,29)-0x38,8));break;
        case 0x78a2c: /* B9400108 ldr w8, [x8] */ set(h,8,read_word(h,reg(h,8),4));break;
        case 0x78a30: /* B0000169 adrp x9, #0xa5000 */ set(h,9,S(a5000));break;
        case 0x78a34: /* B901C128 str w8, [x9, #0x1c0] */ write_n(h,reg(h,9)+0x1c0,4,(uint32_t)reg(h,8));break;
        case 0x78a38: /* 7100451F cmp w8, #0x11 */ compare(h,(uint32_t)reg(h,8),UINT64_C(0x11),32);break;
        case 0x78a3c: /* 54000EE2 b.hs #0x78c18 */ if(condition(h,2))next=S(78c18);break;
        case 0x78a40: /* F81C83BF stur xzr, [x29, #-0x38] */ write_n(h,reg(h,29)-0x38,8,0);break;
        case 0x78a44: /* B81C43BF stur wzr, [x29, #-0x3c] */ write_n(h,reg(h,29)-0x3c,4,0);break;
        case 0x78a48: /* F944D2E8 ldr x8, [x23, #0x9a0] */ set(h,8,read_word(h,reg(h,23)+0x9a0,8));break;
        case 0x78a4c: /* A9401504 ldp x4, x5, [x8] */ {U address=reg(h,8);set(h,4,read_word(h,address,8));set(h,5,read_word(h,address+8,8));}break;
        case 0x78a50: /* 30C78B95 adr x21, #0x7bc1 */ set(h,21,S(7bc1));break;
        case 0x78a54: /* D503201F nop  */ break;
        case 0x78a58: /* D100E3A2 sub x2, x29, #0x38 */ set(h,2,reg(h,29)-UINT64_C(0x38));break;
        case 0x78a5c: /* D100F3A3 sub x3, x29, #0x3c */ set(h,3,reg(h,29)-UINT64_C(0x3c));break;
        case 0x78a60: /* AA1403E0 mov x0, x20 */ move(h,0,20,64);break;
        case 0x78a64: /* AA1503E1 mov x1, x21 */ move(h,1,21,64);break;
        case 0x78a68: /* 97FFE70E bl #0x726a0 */ next=call(h,h->services.property,S(726a0),next);break;
        case 0x78a6c: /* 7100041F cmp w0, #1 */ compare(h,(uint32_t)reg(h,0),UINT64_C(0x1),32);break;
        case 0x78a70: /* 54000381 b.ne #0x78ae0 */ if(condition(h,1))next=S(78ae0);break;
        case 0x78a74: /* B85C43A8 ldur w8, [x29, #-0x3c] */ set(h,8,read_word(h,reg(h,29)-0x3c,4));break;
        case 0x78a78: /* 7100111F cmp w8, #4 */ compare(h,(uint32_t)reg(h,8),UINT64_C(0x4),32);break;
        case 0x78a7c: /* 54000B41 b.ne #0x78be4 */ if(condition(h,1))next=S(78be4);break;
        case 0x78a80: /* F85C83A8 ldur x8, [x29, #-0x38] */ set(h,8,read_word(h,reg(h,29)-0x38,8));break;
        case 0x78a84: /* B9400109 ldr w9, [x8] */ set(h,9,read_word(h,reg(h,8),4));break;
        case 0x78a88: /* 101639C8 adr x8, #0xa51c0 */ set(h,8,S(a51c0));break;
        case 0x78a8c: /* D503201F nop  */ break;
        case 0x78a90: /* B9000509 str w9, [x8, #4] */ write_n(h,reg(h,8)+0x4,4,(uint32_t)reg(h,9));break;
        case 0x78a94: /* B9400108 ldr w8, [x8] */ set(h,8,read_word(h,reg(h,8),4));break;
        case 0x78a98: /* 7100051F cmp w8, #1 */ compare(h,(uint32_t)reg(h,8),UINT64_C(0x1),32);break;
        case 0x78a9c: /* 540002E9 b.ls #0x78af8 */ if(condition(h,9))next=S(78af8);break;
        case 0x78aa0: /* 34001149 cbz w9, #0x78cc8 */ if(!((uint32_t)reg(h,9)))next=S(78cc8);break;
        case 0x78aa4: /* 9BA97D0B umull x11, w8, w9 */ set(h,11,(U)(uint32_t)reg(h,8)*(uint32_t)reg(h,9));break;
        case 0x78aa8: /* D503201F nop  */ break;
        case 0x78aac: /* 1816388A ldr w10, #0xa51bc */ set(h,10,read_word(h,S(a51bc),4));break;
        case 0x78ab0: /* F2607D7F tst x11, #-0x100000000 */ {U value=reg(h,11)&UINT64_C(0xffffffff00000000);h->s.nzcv=((value>>63)<<3)|(!value?4:0);h->s.nzcv_known=1;}break;
        case 0x78ab4: /* 54000061 b.ne #0x78ac0 */ if(condition(h,1))next=S(78ac0);break;
        case 0x78ab8: /* 6B0A017F cmp w11, w10 */ compare(h,(uint32_t)reg(h,11),(uint32_t)reg(h,10),32);break;
        case 0x78abc: /* 540001E9 b.ls #0x78af8 */ if(condition(h,9))next=S(78af8);break;
        case 0x78ac0: /* A901A7E8 stp x8, x9, [sp, #0x18] */ spill(h,reg(h,31)+0x18,8,9);break;
        case 0x78ac4: /* 10C783C9 adr x9, #0x7b3c */ set(h,9,S(7b3c));break;
        case 0x78ac8: /* D503201F nop  */ break;
        case 0x78acc: /* A900ABF3 stp x19, x10, [sp, #8] */ spill(h,reg(h,31)+0x8,19,10);break;
        case 0x78ad0: /* F90003E9 str x9, [sp] */ write_n(h,reg(h,31),8,reg(h,9));break;
        case 0x78ad4: /* 70C78960 adr x0, #0x7c03 */ set(h,0,S(7c03));break;
        case 0x78ad8: /* D503201F nop  */ break;
        case 0x78adc: /* 94006FDA bl #0x94a44 */ set(h,30,next);pending(h,S(94a44),next);break;
        case 0x78ae0: /* 10163708 adr x8, #0xa51c0 */ set(h,8,S(a51c0));break;
        case 0x78ae4: /* D503201F nop  */ break;
        case 0x78ae8: /* B900051F str wzr, [x8, #4] */ write_n(h,reg(h,8)+0x4,4,0);break;
        case 0x78aec: /* B9400108 ldr w8, [x8] */ set(h,8,read_word(h,reg(h,8),4));break;
        case 0x78af0: /* 7100051F cmp w8, #1 */ compare(h,(uint32_t)reg(h,8),UINT64_C(0x1),32);break;
        case 0x78af4: /* 54000EA8 b.hi #0x78cc8 */ if(condition(h,8))next=S(78cc8);break;
        case 0x78af8: /* F81C83BF stur xzr, [x29, #-0x38] */ write_n(h,reg(h,29)-0x38,8,0);break;
        case 0x78afc: /* B81C43BF stur wzr, [x29, #-0x3c] */ write_n(h,reg(h,29)-0x3c,4,0);break;
        case 0x78b00: /* F944D2E8 ldr x8, [x23, #0x9a0] */ set(h,8,read_word(h,reg(h,23)+0x9a0,8));break;
        case 0x78b04: /* A9401504 ldp x4, x5, [x8] */ {U address=reg(h,8);set(h,4,read_word(h,address,8));set(h,5,read_word(h,address+8,8));}break;
        case 0x78b08: /* 10C78AF5 adr x21, #0x7c64 */ set(h,21,S(7c64));break;
        case 0x78b0c: /* D503201F nop  */ break;
        case 0x78b10: /* D100E3A2 sub x2, x29, #0x38 */ set(h,2,reg(h,29)-UINT64_C(0x38));break;
        case 0x78b14: /* D100F3A3 sub x3, x29, #0x3c */ set(h,3,reg(h,29)-UINT64_C(0x3c));break;
        case 0x78b18: /* AA1403E0 mov x0, x20 */ move(h,0,20,64);break;
        case 0x78b1c: /* AA1503E1 mov x1, x21 */ move(h,1,21,64);break;
        case 0x78b20: /* 97FFE6E0 bl #0x726a0 */ next=call(h,h->services.property,S(726a0),next);break;
        case 0x78b24: /* 7100041F cmp w0, #1 */ compare(h,(uint32_t)reg(h,0),UINT64_C(0x1),32);break;
        case 0x78b28: /* 54000B01 b.ne #0x78c88 */ if(condition(h,1))next=S(78c88);break;
        case 0x78b2c: /* B85C43A2 ldur w2, [x29, #-0x3c] */ set(h,2,read_word(h,reg(h,29)-0x3c,4));break;
        case 0x78b30: /* B941BB08 ldr w8, [x24, #0x1b8] */ set(h,8,read_word(h,reg(h,24)+0x1b8,4));break;
        case 0x78b34: /* D37DF109 lsl x9, x8, #3 */ set(h,9,reg(h,8)<<3);break;
        case 0x78b38: /* EB02013F cmp x9, x2 */ compare(h,reg(h,9),reg(h,2),64);break;
        case 0x78b3c: /* 54000B41 b.ne #0x78ca4 */ if(condition(h,1))next=S(78ca4);break;
        case 0x78b40: /* F85C83A1 ldur x1, [x29, #-0x38] */ set(h,1,read_word(h,reg(h,29)-0x38,8));break;
        case 0x78b44: /* 10163433 adr x19, #0xa51c8 */ set(h,19,S(a51c8));break;
        case 0x78b48: /* D503201F nop  */ break;
        case 0x78b4c: /* AA1303E0 mov x0, x19 */ move(h,0,19,64);break;
        case 0x78b50: /* 52801003 mov w3, #0x80 */ set(h,3,(uint32_t)(UINT64_C(0x80)));break;
        case 0x78b54: /* 97FFD437 bl #0x6dc30 */ next=call(h,h->services.copy,S(6dc30),next);break;
        case 0x78b58: /* 91020261 add x1, x19, #0x80 */ set(h,1,reg(h,19)+UINT64_C(0x80));break;
        case 0x78b5c: /* 30C78C62 adr x2, #0x7ce9 */ set(h,2,S(7ce9));break;
        case 0x78b60: /* D503201F nop  */ break;
        case 0x78b64: /* 52800035 mov w21, #1 */ set(h,21,(uint32_t)(UINT64_C(0x1)));break;
        case 0x78b68: /* AA1403E0 mov x0, x20 */ move(h,0,20,64);break;
        case 0x78b6c: /* 52800023 mov w3, #1 */ set(h,3,(uint32_t)(UINT64_C(0x1)));break;
        case 0x78b70: /* 52800024 mov w4, #1 */ set(h,4,(uint32_t)(UINT64_C(0x1)));break;
        case 0x78b74: /* 9400005C bl #0x78ce4 */ next=call(h,h->services.register_record,S(78ce4),next);break;
        case 0x78b78: /* 91023261 add x1, x19, #0x8c */ set(h,1,reg(h,19)+UINT64_C(0x8c));break;
        case 0x78b7c: /* 50C78BC2 adr x2, #0x7cf6 */ set(h,2,S(7cf6));break;
        case 0x78b80: /* D503201F nop  */ break;
        case 0x78b84: /* AA1403E0 mov x0, x20 */ move(h,0,20,64);break;
        case 0x78b88: /* 940000D6 bl #0x78ee0 */ next=call(h,h->services.ctrr_record,S(78ee0),next);break;
        case 0x78b8c: /* 91033261 add x1, x19, #0xcc */ set(h,1,reg(h,19)+UINT64_C(0xcc));break;
        case 0x78b90: /* 50C78B82 adr x2, #0x7d02 */ set(h,2,S(7d02));break;
        case 0x78b94: /* D503201F nop  */ break;
        case 0x78b98: /* AA1403E0 mov x0, x20 */ move(h,0,20,64);break;
        case 0x78b9c: /* 940000D1 bl #0x78ee0 */ next=call(h,h->services.ctrr_record,S(78ee0),next);break;
        case 0x78ba0: /* 91043261 add x1, x19, #0x10c */ set(h,1,reg(h,19)+UINT64_C(0x10c));break;
        case 0x78ba4: /* 50C78B42 adr x2, #0x7d0e */ set(h,2,S(7d0e));break;
        case 0x78ba8: /* D503201F nop  */ break;
        case 0x78bac: /* AA1403E0 mov x0, x20 */ move(h,0,20,64);break;
        case 0x78bb0: /* 940000CC bl #0x78ee0 */ next=call(h,h->services.ctrr_record,S(78ee0),next);break;
        case 0x78bb4: /* 91053261 add x1, x19, #0x14c */ set(h,1,reg(h,19)+UINT64_C(0x14c));break;
        case 0x78bb8: /* 50C78B02 adr x2, #0x7d1a */ set(h,2,S(7d1a));break;
        case 0x78bbc: /* D503201F nop  */ break;
        case 0x78bc0: /* AA1403E0 mov x0, x20 */ move(h,0,20,64);break;
        case 0x78bc4: /* 940000C7 bl #0x78ee0 */ next=call(h,h->services.ctrr_record,S(78ee0),next);break;
        case 0x78bc8: /* 390D62D5 strb w21, [x22, #0x358] */ write_n(h,reg(h,22)+0x358,1,(uint32_t)reg(h,21));break;
        case 0x78be4: /* 10C78B69 adr x9, #0x7d50 */ set(h,9,S(7d50));break;
        case 0x78be8: /* D503201F nop  */ break;
        case 0x78bec: /* A900A3F5 stp x21, x8, [sp, #8] */ spill(h,reg(h,31)+0x8,21,8);break;
        case 0x78bf0: /* F90003E9 str x9, [sp] */ write_n(h,reg(h,31),8,reg(h,9));break;
        case 0x78bf4: /* 70C78B60 adr x0, #0x7d63 */ set(h,0,S(7d63));break;
        case 0x78bf8: /* D503201F nop  */ break;
        case 0x78bfc: /* 94006F92 bl #0x94a44 */ set(h,30,next);pending(h,S(94a44),next);break;
        case 0x78c00: /* 10C78A88 adr x8, #0x7d50 */ set(h,8,S(7d50));break;
        case 0x78c04: /* D503201F nop  */ break;
        case 0x78c08: /* A90057E8 stp x8, x21, [sp] */ spill(h,reg(h,31),8,21);break;
        case 0x78c0c: /* 50C788C0 adr x0, #0x7d26 */ set(h,0,S(7d26));break;
        case 0x78c10: /* D503201F nop  */ break;
        case 0x78c14: /* 94006F8C bl #0x94a44 */ set(h,30,next);pending(h,S(94a44),next);break;
        case 0x78c18: /* 52800209 mov w9, #0x10 */ set(h,9,(uint32_t)(UINT64_C(0x10)));break;
        case 0x78c1c: /* A901A7E8 stp x8, x9, [sp, #0x18] */ spill(h,reg(h,31)+0x18,8,9);break;
        case 0x78c20: /* 10C778E9 adr x9, #0x7b3c */ set(h,9,S(7b3c));break;
        case 0x78c24: /* D503201F nop  */ break;
        case 0x78c28: /* A900D7F3 stp x19, x21, [sp, #8] */ spill(h,reg(h,31)+0x8,19,21);break;
        case 0x78c2c: /* F90003E9 str x9, [sp] */ write_n(h,reg(h,31),8,reg(h,9));break;
        case 0x78c30: /* 50C77980 adr x0, #0x7b62 */ set(h,0,S(7b62));break;
        case 0x78c34: /* D503201F nop  */ break;
        case 0x78c38: /* 94006F83 bl #0x94a44 */ set(h,30,next);pending(h,S(94a44),next);break;
        case 0x78c54: /* 10C77748 adr x8, #0x7b3c */ set(h,8,S(7b3c));break;
        case 0x78c58: /* D503201F nop  */ break;
        case 0x78c5c: /* A9004FE8 stp x8, x19, [sp] */ spill(h,reg(h,31),8,19);break;
        case 0x78c60: /* 30C775C0 adr x0, #0x7b19 */ set(h,0,S(7b19));break;
        case 0x78c64: /* D503201F nop  */ break;
        case 0x78c68: /* 94006F77 bl #0x94a44 */ set(h,30,next);pending(h,S(94a44),next);break;
        case 0x78c6c: /* 10C77689 adr x9, #0x7b3c */ set(h,9,S(7b3c));break;
        case 0x78c70: /* D503201F nop  */ break;
        case 0x78c74: /* A900A3F3 stp x19, x8, [sp, #8] */ spill(h,reg(h,31)+0x8,19,8);break;
        case 0x78c78: /* F90003E9 str x9, [sp] */ write_n(h,reg(h,31),8,reg(h,9));break;
        case 0x78c7c: /* 10C778A0 adr x0, #0x7b90 */ set(h,0,S(7b90));break;
        case 0x78c80: /* D503201F nop  */ break;
        case 0x78c84: /* 94006F70 bl #0x94a44 */ set(h,30,next);pending(h,S(94a44),next);break;
        case 0x78c88: /* 10C775A8 adr x8, #0x7b3c */ set(h,8,S(7b3c));break;
        case 0x78c8c: /* D503201F nop  */ break;
        case 0x78c90: /* A900D7F3 stp x19, x21, [sp, #8] */ spill(h,reg(h,31)+0x8,19,21);break;
        case 0x78c94: /* F90003E8 str x8, [sp] */ write_n(h,reg(h,31),8,reg(h,8));break;
        case 0x78c98: /* 70C77EE0 adr x0, #0x7c77 */ set(h,0,S(7c77));break;
        case 0x78c9c: /* D503201F nop  */ break;
        case 0x78ca0: /* 94006F69 bl #0x94a44 */ set(h,30,next);pending(h,S(94a44),next);break;
        case 0x78ca4: /* 5280010A mov w10, #8 */ set(h,10,(uint32_t)(UINT64_C(0x8)));break;
        case 0x78ca8: /* A90227EA stp x10, x9, [sp, #0x20] */ spill(h,reg(h,31)+0x20,10,9);break;
        case 0x78cac: /* 10C77489 adr x9, #0x7b3c */ set(h,9,S(7b3c));break;
        case 0x78cb0: /* D503201F nop  */ break;
        case 0x78cb4: /* A90123E2 stp x2, x8, [sp, #0x10] */ spill(h,reg(h,31)+0x10,2,8);break;
        case 0x78cb8: /* A9004FE9 stp x9, x19, [sp] */ spill(h,reg(h,31),9,19);break;
        case 0x78cbc: /* 50C77EA0 adr x0, #0x7c92 */ set(h,0,S(7c92));break;
        case 0x78cc0: /* D503201F nop  */ break;
        case 0x78cc4: /* 94006F60 bl #0x94a44 */ set(h,30,next);pending(h,S(94a44),next);break;
        case 0x78cc8: /* 10C773A9 adr x9, #0x7b3c */ set(h,9,S(7b3c));break;
        case 0x78ccc: /* D503201F nop  */ break;
        case 0x78cd0: /* A900A3F3 stp x19, x8, [sp, #8] */ spill(h,reg(h,31)+0x8,19,8);break;
        case 0x78cd4: /* F90003E9 str x9, [sp] */ write_n(h,reg(h,31),8,reg(h,9));break;
        case 0x78cd8: /* 50C777A0 adr x0, #0x7bce */ set(h,0,S(7bce));break;
        case 0x78cdc: /* D503201F nop  */ break;
        case 0x78ce0: /* 94006F59 bl #0x94a44 */ set(h,30,next);pending(h,S(94a44),next);break;
        default:halt(h,4,h->pc,h->pc,0);
        }
        h->pc=next;
    }
}
int vm_sptm_ctrr_finalize_setup_with_services_reference(const mapper_bus *bus,U base,
    const sptm_boot_allocate_state *input,sptm_boot_region_service_fn lookup_service,
    sptm_io_ranges_result *result,sptm_boot_allocate_state *out) {
    if(!result||!out)return 4;
    memset(result,0,sizeof(*result));
    Context h={.bus=bus,.base=base,.pc=base+UINT64_C(0x788b4),.r=result,
        .lookup=lookup_service};
    if(input)h.s=*input;
    if(!bus||!input){result->status=4;result->stop=result->missing=h.pc;}
    else execute(&h);
    result->value=h.s.x[0];*out=h.s;return(int)result->status;
}
int vm_sptm_ctrr_finalize_setup_reference(const mapper_bus *bus,U base,
    const sptm_boot_allocate_state *input,sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out) {
    return vm_sptm_ctrr_finalize_setup_with_services_reference(bus,base,input,
        NULL,result,out);
}
int vm_sptm_ctrr_finalize_setup_all_services_reference(const mapper_bus *bus,U base,
    const sptm_boot_allocate_state *input,const sptm_ctrr_finalize_setup_services *services,
    sptm_io_ranges_result *result,sptm_boot_allocate_state *out) {
    if(!result||!out)return 4;
    memset(result,0,sizeof(*result));
    Context h={.bus=bus,.base=base,.pc=base+UINT64_C(0x788b4),.r=result,.full_body=1};
    if(input)h.s=*input;
    if(services){h.services=*services;h.lookup=services->lookup;}
    if(!bus||!input){result->status=4;result->stop=result->missing=h.pc;}
    else execute(&h);
    result->value=h.s.x[0];*out=h.s;return(int)result->status;
}
