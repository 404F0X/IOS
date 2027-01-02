/* Finite actual6CEF0 decimal/string formatter, preserving source word PCs. */
#include "sptm_format_decimal.h"
#include "sptm_main_bootargs.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    sptm_boot_allocate_state s;
    sptm_io_ranges_result *r;
    U base,pc,ret,q0[2],q1[2],q2[2];
    unsigned q0_known,q1_known,q2_known,slots;
    struct { U address; unsigned known; } saved[64];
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
static void move(Context*h,unsigned to,unsigned from) {
    if(to>=31||from>=31){set(h,to,reg(h,from));return;}
    h->s.x[to]=h->s.x[from];
    h->s.known_mask=(h->s.known_mask&~BIT(to))|((h->s.known_mask>>from&1)<<to);
}
static void move32(Context*h,unsigned to,unsigned from) {
    move(h,to,from);
    if(to<31)h->s.x[to]=(uint32_t)h->s.x[to];
}
static U read_word(Context*h,U address,unsigned n) {
    U value=0;
    if(!h->bus->read||!h->bus->read(h->bus->opaque,h->pc,address,n,&value))halt(h,1,h->pc,address,n);
    h->r->reads++;return n<8?value&(BIT(n*8)-1):value;
}
static void write_word(Context*h,U address,unsigned n,U value) {
    if(n<8)value&=BIT(n*8)-1;
    if(!h->bus->write||!h->bus->write(h->bus->opaque,h->pc,address,n,value))halt(h,2,h->pc,address,n);
    h->r->writes++;
}
static void spill(Context*h,U address,unsigned a,unsigned b) {
    unsigned regs[2]={a,b};
    for(unsigned j=0;j<2;j++){
        unsigned n=regs[j];U at=address+j*8;
        write_word(h,at,8,n==32?0:h->s.x[n]);
        unsigned i=0;while(i<h->slots&&h->saved[i].address!=at)i++;
        if(i==h->slots){if(h->slots==64)halt(h,4,h->pc,at,8);h->slots++;}
        h->saved[i].address=at;h->saved[i].known=n==32?1:(unsigned)(h->s.known_mask>>n&1);
    }
}
static void pair_load(Context*h,U address,unsigned a,unsigned b) {
    U first=read_word(h,address,8),second=read_word(h,address+8,8);
    set(h,a,first);set(h,b,second);
    for(unsigned i=0;i<h->slots;i++){
        if(h->saved[i].address==address&&!h->saved[i].known)h->s.known_mask&=~BIT(a);
        if(h->saved[i].address==address+8&&!h->saved[i].known)h->s.known_mask&=~BIT(b);
    }
}
static void load_q0(Context*h,U address) {
    U a=read_word(h,address,8),b=read_word(h,address+8,8);
    h->q0[0]=a;h->q0[1]=b;h->q0_known=1;
}
static void store_q0(Context*h,U address) {
    if(!h->q0_known)halt(h,5,h->pc,33,16);
    write_word(h,address,8,h->q0[0]);write_word(h,address+8,8,h->q0[1]);
}
static U *vector(Context*h,unsigned n) {
    unsigned known=n==0?h->q0_known:n==1?h->q1_known:h->q2_known;
    if(!known)halt(h,5,h->pc,33+n,16);
    return n==0?h->q0:n==1?h->q1:h->q2;
}
static void load_vector(Context*h,unsigned n,U address) {
    U a=read_word(h,address,8),b=read_word(h,address+8,8);
    U *q=n==1?h->q1:h->q2;q[0]=a;q[1]=b;
    if(n==1)h->q1_known=1;else h->q2_known=1;
}
static U vector_low(Context*h,unsigned n) { return vector(h,n)[0]; }
static void vector_or(Context*h,unsigned source) {
    U *a=vector(h,0),*b=vector(h,source);a[0]|=b[0];a[1]|=b[1];
}
static void vector_min(Context*h) {
    U *q=vector(h,0);unsigned minimum=255;
    for(unsigned i=0;i<16;i++){
        unsigned byte=(unsigned)(q[i/8]>>((i%8)*8))&255;
        if(byte<minimum)minimum=byte;
    }
    h->q1[0]=minimum;h->q1[1]=0;h->q1_known=1;
}
static void vector_cmhi(Context*h) {
    U *a=vector(h,0),*b=vector(h,1),out[2]={0};
    for(unsigned i=0;i<16;i++){
        unsigned shift=(i%8)*8;
        if(((a[i/8]>>shift)&255)>((b[i/8]>>shift)&255))
            out[i/8]|=UINT64_C(255)<<shift;
    }
    a[0]=out[0];a[1]=out[1];
}
static void flags(Context*h,U value){h->s.nzcv=value;h->s.nzcv_known=1;}
static U sub_flags(Context*h,U a,U b,unsigned bits) {
    U mask=bits==32?UINT64_C(0xffffffff):UINT64_MAX;a&=mask;b&=mask;
    U value=(a-b)&mask;
    flags(h,((value>>(bits-1))<<3)|(!value?4:0)|(a>=b?2:0)|(((a^b)&(a^value))>>(bits-1)&1));
    return value;
}
static U add_flags(Context*h,U a,U b,unsigned bits) {
    U mask=bits==32?UINT64_C(0xffffffff):UINT64_MAX;a&=mask;b&=mask;
    U value=(a+b)&mask;
    flags(h,((value>>(bits-1))<<3)|(!value?4:0)|(value<a?2:0)|((~(a^b)&(a^value))>>(bits-1)&1));
    return value;
}
static void logical(Context*h,U value,unsigned bits) {
    if(bits==32)value&=UINT64_C(0xffffffff);
    flags(h,((value>>(bits-1))<<3)|(!value?4:0));
}
static unsigned cond(Context*h,unsigned condition) {
    if(!h->s.nzcv_known)halt(h,5,h->pc,32,0);
    unsigned n=(unsigned)h->s.nzcv;
    switch(condition){case 0:return!!(n&4);case 1:return!(n&4);case 2:return!!(n&2);
    case 3:return!(n&2);case 4:return!!(n&8);case 8:return(n&6)==2;case 9:return(n&6)!=2;
    default:halt(h,4,h->pc,condition,0);return 0;}
}
static U action(Context*h,unsigned kind,U word,U operand,U modifier) {
    U value=modifier;h->r->actions++;
    if(!h->bus->action||!h->bus->action(h->bus->opaque,kind,h->pc,operand,&value))halt(h,3,h->pc,word,0);
    return value;
}
static int copy_action(void*opaque,unsigned kind,U pc,U operand,U*value) {
    Context*h=opaque;
    return h->bus->action&&h->bus->action(h->bus->opaque,kind==19?18:kind,pc,operand,value);
}
static int copy_read(void*opaque,U pc,U a,unsigned n,U*v) {
    Context*h=opaque;return h->bus->read&&h->bus->read(h->bus->opaque,pc,a,n,v);
}
static int copy_write(void*opaque,U pc,U a,unsigned n,U v) {
    Context*h=opaque;return h->bus->write&&h->bus->write(h->bus->opaque,pc,a,n,v);
}
static void copy_bytes(Context*h) {
    for(unsigned n=0;n<3;n++)(void)reg(h,n);
    U size=h->s.x[2],ret=reg(h,30),q[64]={0};
    if(size>=64)halt(h,4,S(6dc28),S(6dc28),0);
    mapper_bus bus={.opaque=h,.read=copy_read,.write=copy_write,.action=copy_action};
    sptm_main_bootargs_result child;
    vm_sptm_memmove_at_reference(&bus,h->base,S(6dc28),h->s.x,q,reg(h,31),h->s.nzcv,ret,8,NULL,NULL,&child);
    h->r->reads+=child.reads;h->r->writes+=child.writes;h->r->actions+=child.actions;
    memcpy(h->s.x,child.x,sizeof(h->s.x));h->s.sp=child.sp;flags(h,child.nzcv);
    h->s.known_mask|=BIT(3);if(size)h->s.known_mask|=BIT(6);
    if(child.status||!child.returned||child.stop!=ret){h->r->pending=child.pending;
        halt(h,child.status?child.status:4,child.stop,child.missing,child.width);}
}
static void execute(Context*h) {
    if(setjmp(h->fault))return;
    for(;;){
        if(h->pc==h->ret){h->r->value=reg(h,0);h->r->returned=1;h->r->stop=h->pc;return;}
        U next=h->pc+4;
        switch(h->pc-h->base){
/* BEGIN FIXED ORIGINAL WORDS */
        case 0x6c100: /* D503237F pacibsp  */ set(h,30,action(h,17,UINT64_C(0xd503237f),reg(h,30),reg(h,31))); break;
        case 0x6c104: /* 927CEC01 and x1, x0, #0xfffffffffffffff0 */ set(h,1,reg(h,0)&UINT64_C(0xfffffffffffffff0)); break;
        case 0x6c108: /* 3DC00020 ldr q0, [x1] */ load_q0(h,reg(h,1)); break;
        case 0x6c10c: /* 10FFF9A3 adr x3, #0x6c040 */ set(h,3,S(6c040)); break;
        case 0x6c110: /* 3CC10462 ldr q2, [x3], #0x10 */ load_vector(h,2,reg(h,3));set(h,3,reg(h,3)+16); break;
        case 0x6c114: /* 92400C02 and x2, x0, #0xf */ set(h,2,reg(h,0)&UINT64_C(0xf)); break;
        case 0x6c118: /* CB020063 sub x3, x3, x2 */ set(h,3,reg(h,3)-reg(h,2)); break;
        case 0x6c11c: /* 3DC00061 ldr q1, [x3] */ load_vector(h,1,reg(h,3)); break;
        case 0x6c120: /* 4EA11C00 orr v0.16b, v0.16b, v1.16b */ vector_or(h,1); break;
        case 0x6c124: /* 14000004 b #0x6c134 */ next=S(6c134); break;
        case 0x6c128: /* D503201F nop  */  break;
        case 0x6c12c: /* D503201F nop  */  break;
        case 0x6c130: /* 3CC10C20 ldr q0, [x1, #0x10]! */ set(h,1,reg(h,1)+16);load_q0(h,reg(h,1)); break;
        case 0x6c134: /* 6E31A801 uminv b1, v0.16b */ vector_min(h); break;
        case 0x6c138: /* 1E260022 fmov w2, s1 */ set(h,2,(uint32_t)vector_low(h,1)); break;
        case 0x6c13c: /* 35FFFFA2 cbnz w2, #0x6c130 */ if((uint32_t)reg(h,2)!=0)next=S(6c130); break;
        case 0x6c140: /* 6E211C21 eor v1.16b, v1.16b, v1.16b */ h->q1[0]=h->q1[1]=0;h->q1_known=1; break;
        case 0x6c144: /* 6E213400 cmhi v0.16b, v0.16b, v1.16b */ vector_cmhi(h); break;
        case 0x6c148: /* 4EA21C00 orr v0.16b, v0.16b, v2.16b */ vector_or(h,2); break;
        case 0x6c14c: /* 6E31A801 uminv b1, v0.16b */ vector_min(h); break;
        case 0x6c150: /* 1E260022 fmov w2, s1 */ set(h,2,(uint32_t)vector_low(h,1)); break;
        case 0x6c154: /* CB000020 sub x0, x1, x0 */ set(h,0,reg(h,1)-reg(h,0)); break;
        case 0x6c158: /* 8B020000 add x0, x0, x2 */ set(h,0,reg(h,0)+reg(h,2)); break;
        case 0x6c15c: /* D65F0FFF retab  */ next=action(h,18,UINT64_C(0xd65f0fff),reg(h,30),reg(h,31)); break;
        case 0x6c1a4: /* D503237F pacibsp  */ set(h,30,action(h,17,UINT64_C(0xd503237f),reg(h,30),reg(h,31))); break;
        case 0x6c1a8: /* D102C3FF sub sp, sp, #0xb0 */ set(h,31,reg(h,31)-UINT64_C(0xb0)); break;
        case 0x6c1ac: /* A9056FFC stp x28, x27, [sp, #0x50] */ spill(h,reg(h,31)+80,28,27); break;
        case 0x6c1b0: /* A90667FA stp x26, x25, [sp, #0x60] */ spill(h,reg(h,31)+96,26,25); break;
        case 0x6c1b4: /* A9075FF8 stp x24, x23, [sp, #0x70] */ spill(h,reg(h,31)+112,24,23); break;
        case 0x6c1b8: /* A90857F6 stp x22, x21, [sp, #0x80] */ spill(h,reg(h,31)+128,22,21); break;
        case 0x6c1bc: /* A9094FF4 stp x20, x19, [sp, #0x90] */ spill(h,reg(h,31)+144,20,19); break;
        case 0x6c1c0: /* A90A7BFD stp x29, x30, [sp, #0xa0] */ spill(h,reg(h,31)+160,29,30); break;
        case 0x6c1c4: /* 910283FD add x29, sp, #0xa0 */ set(h,29,reg(h,31)+UINT64_C(0xa0)); break;
        case 0x6c1c8: /* D503201F nop  */  break;
        case 0x6c1cc: /* D503201F nop  */  break;
        case 0x6c1d0: /* 58D1CB88 ldr x8, #0xfb40 */ set(h,8,read_word(h,S(fb40),8)); break;
        case 0x6c1d4: /* F90027E8 str x8, [sp, #0x48] */ write_word(h,reg(h,31)+72,8,reg(h,8)); break;
        case 0x6c1d8: /* F90023E4 str x4, [sp, #0x40] */ write_word(h,reg(h,31)+64,8,reg(h,4)); break;
        case 0x6c1dc: /* F90013FF str xzr, [sp, #0x20] */ write_word(h,reg(h,31)+32,8,reg(h,32)); break;
        case 0x6c1e0: /* B9001BFF str wzr, [sp, #0x18] */ write_word(h,reg(h,31)+24,4,(uint32_t)reg(h,32)); break;
        case 0x6c1e4: /* F9000BFF str xzr, [sp, #0x10] */ write_word(h,reg(h,31)+16,8,reg(h,32)); break;
        case 0x6c1e8: /* B40000A0 cbz x0, #0x6c1fc */ if(reg(h,0)==0)next=S(6c1fc); break;
        case 0x6c1ec: /* AA020028 orr x8, x1, x2 */ set(h,8,reg(h,1)|reg(h,2)); break;
        case 0x6c1f0: /* F100011F cmp x8, #0 */ (void)sub_flags(h,reg(h,8),UINT64_C(0x0),64); break;
        case 0x6c1f4: /* 5A9F03E0 csetm w0, ne */ set(h,0,(uint32_t)(0-(U)cond(h,1))); break;
        case 0x6c1f8: /* 14000127 b #0x6c694 */ next=S(6c694); break;
        case 0x6c1fc: /* AA0303F3 mov x19, x3 */ move(h,19,3); break;
        case 0x6c200: /* B5000081 cbnz x1, #0x6c210 */ if(reg(h,1)!=0)next=S(6c210); break;
        case 0x6c204: /* B4000062 cbz x2, #0x6c210 */ if(reg(h,2)==0)next=S(6c210); break;
        case 0x6c208: /* 12800000 mov w0, #-1 */ set(h,0,(uint32_t)(UINT64_C(0xffffffffffffffff))); break;
        case 0x6c20c: /* 14000122 b #0x6c694 */ next=S(6c694); break;
        case 0x6c210: /* 390083FF strb wzr, [sp, #0x20] */ write_word(h,reg(h,31)+32,1,(uint32_t)reg(h,32)); break;
        case 0x6c214: /* 52801015 mov w21, #0x80 */ set(h,21,(uint32_t)(UINT64_C(0x80))); break;
        case 0x6c218: /* 52800836 mov w22, #0x41 */ set(h,22,(uint32_t)(UINT64_C(0x41))); break;
        case 0x6c21c: /* 52800157 mov w23, #0xa */ set(h,23,(uint32_t)(UINT64_C(0xa))); break;
        case 0x6c220: /* 52800218 mov w24, #0x10 */ set(h,24,(uint32_t)(UINT64_C(0x10))); break;
        case 0x6c224: /* 52800039 mov w25, #1 */ set(h,25,(uint32_t)(UINT64_C(0x1))); break;
        case 0x6c228: /* A9028BE1 stp x1, x2, [sp, #0x28] */ spill(h,reg(h,31)+40,1,2); break;
        case 0x6c22c: /* 528D8D9A mov w26, #0x6c6c */ set(h,26,(uint32_t)(UINT64_C(0x6c6c))); break;
        case 0x6c230: /* F9001FFF str xzr, [sp, #0x38] */ write_word(h,reg(h,31)+56,8,reg(h,32)); break;
        case 0x6c234: /* 528000BC mov w28, #5 */ set(h,28,(uint32_t)(UINT64_C(0x5))); break;
        case 0x6c238: /* 30CC8A3B adr x27, #0x537d */ set(h,27,S(537d)); break;
        case 0x6c23c: /* D503201F nop  */  break;
        case 0x6c240: /* 39C0026A ldrsb w10, [x19] */ set(h,10,(uint32_t)((U)(int64_t)(int8_t)read_word(h,reg(h,19),1))); break;
        case 0x6c244: /* 3400208A cbz w10, #0x6c654 */ if((uint32_t)reg(h,10)==0)next=S(6c654); break;
        case 0x6c248: /* 12001D49 and w9, w10, #0xff */ set(h,9,(uint32_t)((uint32_t)reg(h,10)&UINT64_C(0xff))); break;
        case 0x6c24c: /* 39C043E8 ldrsb w8, [sp, #0x10] */ set(h,8,(uint32_t)((U)(int64_t)(int8_t)read_word(h,reg(h,31)+16,1))); break;
        case 0x6c250: /* 37F800E8 tbnz w8, #0x1f, #0x6c26c */ if(((uint32_t)reg(h,8)&BIT(31)))next=S(6c26c); break;
        case 0x6c254: /* 7100953F cmp w9, #0x25 */ (void)sub_flags(h,(uint32_t)reg(h,9),UINT64_C(0x25),32); break;
        case 0x6c258: /* 54000301 b.ne #0x6c2b8 */ if(cond(h,1))next=S(6c2b8); break;
        case 0x6c25c: /* 390043F5 strb w21, [sp, #0x10] */ write_word(h,reg(h,31)+16,1,(uint32_t)reg(h,21)); break;
        case 0x6c260: /* 790027FF strh wzr, [sp, #0x12] */ write_word(h,reg(h,31)+18,2,(uint32_t)reg(h,32)); break;
        case 0x6c264: /* B90017FF str wzr, [sp, #0x14] */ write_word(h,reg(h,31)+20,4,(uint32_t)reg(h,32)); break;
        case 0x6c268: /* 14000018 b #0x6c2c8 */ next=S(6c2c8); break;
        case 0x6c26c: /* 51008150 sub w16, w10, #0x20 */ set(h,16,(uint32_t)((uint32_t)reg(h,10)-UINT64_C(0x20))); break;
        case 0x6c270: /* 71016A1F cmp w16, #0x5a */ (void)sub_flags(h,(uint32_t)reg(h,16),UINT64_C(0x5a),32); break;
        case 0x6c274: /* 54002068 b.hi #0x6c680 */ if(cond(h,8))next=S(6c680); break;
        case 0x6c278: /* 12001D08 and w8, w8, #0xff */ set(h,8,(uint32_t)((uint32_t)reg(h,8)&UINT64_C(0xff))); break;
        case 0x6c27c: /* F1016A1F cmp x16, #0x5a */ (void)sub_flags(h,reg(h,16),UINT64_C(0x5a),64); break;
        case 0x6c280: /* 9A9F9210 csel x16, x16, xzr, ls */ set(h,16,cond(h,9)?reg(h,16):reg(h,32)); break;
        case 0x6c284: /* 10002291 adr x17, #0x6c6d4 */ set(h,17,S(6c6d4)); break;
        case 0x6c288: /* D503201F nop  */  break;
        case 0x6c28c: /* B8B07A30 ldrsw x16, [x17, x16, lsl #2] */ set(h,16,(U)(int64_t)(int32_t)read_word(h,reg(h,17)+(reg(h,16)<<2),4)); break;
        case 0x6c290: /* 10000011 adr x17, #0x6c290 */ set(h,17,S(6c290)); break;
        case 0x6c294: /* 8B100230 add x16, x17, x16 */ set(h,16,reg(h,17)+reg(h,16)); break;
        case 0x6c298: /* D61F0200 br x16 */ next=reg(h,16); break;
        case 0x6c2b8: /* 13001D21 sxtb w1, w9 */ set(h,1,(uint32_t)((U)(int64_t)(int8_t)(uint32_t)reg(h,9))); break;
        case 0x6c2bc: /* 910083E0 add x0, sp, #0x20 */ set(h,0,reg(h,31)+UINT64_C(0x20)); break;
        case 0x6c2c0: /* 94000160 bl #0x6c840 */ set(h,30,next);next=S(6c840); break;
        case 0x6c2c4: /* 36001DE0 tbz w0, #0, #0x6c680 */ if(!((uint32_t)reg(h,0)&BIT(0)))next=S(6c680); break;
        case 0x6c2c8: /* 38401668 ldrb w8, [x19], #1 */ set(h,8,(uint32_t)(read_word(h,reg(h,19),1)));set(h,19,reg(h,19)+1); break;
        case 0x6c2cc: /* 35FFFBA8 cbnz w8, #0x6c240 */ if((uint32_t)reg(h,8)!=0)next=S(6c240); break;
        case 0x6c2d0: /* 140000FF b #0x6c6cc */ next=S(6c6cc); break;
        case 0x6c2f4: /* D503249F bti j */  break;
        case 0x6c2f8: /* 37000088 tbnz w8, #0, #0x6c308 */ if(((uint32_t)reg(h,8)&BIT(0)))next=S(6c308); break;
        case 0x6c2fc: /* 32000108 orr w8, w8, #1 */ set(h,8,(uint32_t)((uint32_t)reg(h,8)|UINT64_C(0x1))); break;
        case 0x6c300: /* 390043E8 strb w8, [sp, #0x10] */ write_word(h,reg(h,31)+16,1,(uint32_t)reg(h,8)); break;
        case 0x6c304: /* B9001BF9 str w25, [sp, #0x18] */ write_word(h,reg(h,31)+24,4,(uint32_t)reg(h,25)); break;
        case 0x6c308: /* 794027E8 ldrh w8, [sp, #0x12] */ set(h,8,(uint32_t)(read_word(h,reg(h,31)+18,2))); break;
        case 0x6c30c: /* 6B1A011F cmp w8, w26 */ (void)sub_flags(h,(uint32_t)reg(h,8),(uint32_t)reg(h,26),32); break;
        case 0x6c310: /* 540002E0 b.eq #0x6c36c */ if(cond(h,0))next=S(6c36c); break;
        case 0x6c314: /* 7101A11F cmp w8, #0x68 */ (void)sub_flags(h,(uint32_t)reg(h,8),UINT64_C(0x68),32); break;
        case 0x6c318: /* 540018E0 b.eq #0x6c634 */ if(cond(h,0))next=S(6c634); break;
        case 0x6c31c: /* 7101A91F cmp w8, #0x6a */ (void)sub_flags(h,(uint32_t)reg(h,8),UINT64_C(0x6a),32); break;
        case 0x6c320: /* 54000260 b.eq #0x6c36c */ if(cond(h,0))next=S(6c36c); break;
        case 0x6c324: /* 7101B11F cmp w8, #0x6c */ (void)sub_flags(h,(uint32_t)reg(h,8),UINT64_C(0x6c),32); break;
        case 0x6c328: /* 54000220 b.eq #0x6c36c */ if(cond(h,0))next=S(6c36c); break;
        case 0x6c32c: /* 7101D11F cmp w8, #0x74 */ (void)sub_flags(h,(uint32_t)reg(h,8),UINT64_C(0x74),32); break;
        case 0x6c330: /* 540001E0 b.eq #0x6c36c */ if(cond(h,0))next=S(6c36c); break;
        case 0x6c334: /* 7101E91F cmp w8, #0x7a */ (void)sub_flags(h,(uint32_t)reg(h,8),UINT64_C(0x7a),32); break;
        case 0x6c338: /* 540001A0 b.eq #0x6c36c */ if(cond(h,0))next=S(6c36c); break;
        case 0x6c33c: /* 528D0D09 mov w9, #0x6868 */ set(h,9,(uint32_t)(UINT64_C(0x6868))); break;
        case 0x6c340: /* 6B09011F cmp w8, w9 */ (void)sub_flags(h,(uint32_t)reg(h,8),(uint32_t)reg(h,9),32); break;
        case 0x6c344: /* 540017E0 b.eq #0x6c640 */ if(cond(h,0))next=S(6c640); break;
        case 0x6c348: /* 350019C8 cbnz w8, #0x6c680 */ if((uint32_t)reg(h,8)!=0)next=S(6c680); break;
        case 0x6c34c: /* 940002B4 bl #0x6ce1c */ set(h,30,next);next=S(6ce1c); break;
        case 0x6c350: /* B9800108 ldrsw x8, [x8] */ set(h,8,(U)(int64_t)(int32_t)read_word(h,reg(h,8),4)); break;
        case 0x6c354: /* 14000008 b #0x6c374 */ next=S(6c374); break;
        case 0x6c36c: /* 940002AC bl #0x6ce1c */ set(h,30,next);next=S(6ce1c); break;
        case 0x6c370: /* F9400108 ldr x8, [x8] */ set(h,8,read_word(h,reg(h,8),8)); break;
        case 0x6c374: /* F100011F cmp x8, #0 */ (void)sub_flags(h,reg(h,8),UINT64_C(0x0),64); break;
        case 0x6c378: /* DA885502 cneg x2, x8, mi */ set(h,2,cond(h,4)?0-(reg(h,8)):reg(h,8)); break;
        case 0x6c37c: /* D37FFD04 lsr x4, x8, #0x3f */ set(h,4,reg(h,8)>>63); break;
        case 0x6c380: /* 910083E0 add x0, sp, #0x20 */ set(h,0,reg(h,31)+UINT64_C(0x20)); break;
        case 0x6c384: /* 910043E1 add x1, sp, #0x10 */ set(h,1,reg(h,31)+UINT64_C(0x10)); break;
        case 0x6c388: /* 52800023 mov w3, #1 */ set(h,3,(uint32_t)(UINT64_C(0x1))); break;
        case 0x6c38c: /* 52800145 mov w5, #0xa */ set(h,5,(uint32_t)(UINT64_C(0xa))); break;
        case 0x6c390: /* 14000069 b #0x6c534 */ next=S(6c534); break;
        case 0x6c534: /* 940000E8 bl #0x6c8d4 */ set(h,30,next);next=S(6c8d4); break;
        case 0x6c538: /* 3707EC80 tbnz w0, #0, #0x6c2c8 */ if(((uint32_t)reg(h,0)&BIT(0)))next=S(6c2c8); break;
        case 0x6c53c: /* 14000051 b #0x6c680 */ next=S(6c680); break;
        case 0x6c540: /* D503249F bti j */  break;
        case 0x6c544: /* 721E051F tst w8, #0xc */ logical(h,(uint32_t)reg(h,8)&UINT64_C(0xc),32); break;
        case 0x6c548: /* 540009C1 b.ne #0x6c680 */ if(cond(h,1))next=S(6c680); break;
        case 0x6c54c: /* 794027E9 ldrh w9, [sp, #0x12] */ set(h,9,(uint32_t)(read_word(h,reg(h,31)+18,2))); break;
        case 0x6c550: /* 35000989 cbnz w9, #0x6c680 */ if((uint32_t)reg(h,9)!=0)next=S(6c680); break;
        case 0x6c554: /* 94000244 bl #0x6ce64 */ set(h,30,next);next=S(6ce64); break;
        case 0x6c558: /* F9400134 ldr x20, [x9] */ set(h,20,read_word(h,reg(h,9),8)); break;
        case 0x6c55c: /* B5000114 cbnz x20, #0x6c57c */ if(reg(h,20)!=0)next=S(6c57c); break;
        case 0x6c560: /* AA1B03F4 mov x20, x27 */ move(h,20,27); break;
        case 0x6c564: /* 370000C8 tbnz w8, #0, #0x6c57c */ if(((uint32_t)reg(h,8)&BIT(0)))next=S(6c57c); break;
        case 0x6c568: /* 32000108 orr w8, w8, #1 */ set(h,8,(uint32_t)((uint32_t)reg(h,8)|UINT64_C(0x1))); break;
        case 0x6c56c: /* 390043E8 strb w8, [sp, #0x10] */ write_word(h,reg(h,31)+16,1,(uint32_t)reg(h,8)); break;
        case 0x6c570: /* 528000C9 mov w9, #6 */ set(h,9,(uint32_t)(UINT64_C(0x6))); break;
        case 0x6c574: /* B9001BE9 str w9, [sp, #0x18] */ write_word(h,reg(h,31)+24,4,(uint32_t)reg(h,9)); break;
        case 0x6c578: /* AA1B03F4 mov x20, x27 */ move(h,20,27); break;
        case 0x6c57c: /* 370002E8 tbnz w8, #0, #0x6c5d8 */ if(((uint32_t)reg(h,8)&BIT(0)))next=S(6c5d8); break;
        case 0x6c580: /* AA1403E0 mov x0, x20 */ move(h,0,20); break;
        case 0x6c584: /* 940005C6 bl #0x6dc9c */ set(h,30,next);next=S(6dc9c); break;
        case 0x6c588: /* AA0003E5 mov x5, x0 */ move(h,5,0); break;
        case 0x6c58c: /* 1400001B b #0x6c5f8 */ next=S(6c5f8); break;
        case 0x6c5f8: /* 8B050288 add x8, x20, x5 */ set(h,8,reg(h,20)+reg(h,5)); break;
        case 0x6c5fc: /* EB08029F cmp x20, x8 */ (void)sub_flags(h,reg(h,20),reg(h,8),64); break;
        case 0x6c600: /* 54000668 b.hi #0x6c6cc */ if(cond(h,8))next=S(6c6cc); break;
        case 0x6c604: /* 910083E0 add x0, sp, #0x20 */ set(h,0,reg(h,31)+UINT64_C(0x20)); break;
        case 0x6c608: /* 910043E1 add x1, sp, #0x10 */ set(h,1,reg(h,31)+UINT64_C(0x10)); break;
        case 0x6c60c: /* D2800002 mov x2, #0 */ set(h,2,UINT64_C(0x0)); break;
        case 0x6c610: /* D2800003 mov x3, #0 */ set(h,3,UINT64_C(0x0)); break;
        case 0x6c614: /* AA1403E4 mov x4, x20 */ move(h,4,20); break;
        case 0x6c618: /* 94000166 bl #0x6cbb0 */ set(h,30,next);next=S(6cbb0); break;
        case 0x6c61c: /* 3707E560 tbnz w0, #0, #0x6c2c8 */ if(((uint32_t)reg(h,0)&BIT(0)))next=S(6c2c8); break;
        case 0x6c620: /* 14000018 b #0x6c680 */ next=S(6c680); break;
        case 0x6c654: /* 394083E8 ldrb w8, [sp, #0x20] */ set(h,8,(uint32_t)(read_word(h,reg(h,31)+32,1))); break;
        case 0x6c658: /* 350001A8 cbnz w8, #0x6c68c */ if((uint32_t)reg(h,8)!=0)next=S(6c68c); break;
        case 0x6c65c: /* A94323E9 ldp x9, x8, [sp, #0x30] */ pair_load(h,reg(h,31)+48,9,8); break;
        case 0x6c660: /* EB09011F cmp x8, x9 */ (void)sub_flags(h,reg(h,8),reg(h,9),64); break;
        case 0x6c664: /* 54000142 b.hs #0x6c68c */ if(cond(h,2))next=S(6c68c); break;
        case 0x6c668: /* F94017E9 ldr x9, [sp, #0x28] */ set(h,9,read_word(h,reg(h,31)+40,8)); break;
        case 0x6c66c: /* 8B080128 add x8, x9, x8 */ set(h,8,reg(h,9)+reg(h,8)); break;
        case 0x6c670: /* EB09011F cmp x8, x9 */ (void)sub_flags(h,reg(h,8),reg(h,9),64); break;
        case 0x6c674: /* 540002C3 b.lo #0x6c6cc */ if(cond(h,3))next=S(6c6cc); break;
        case 0x6c678: /* 3900011F strb wzr, [x8] */ write_word(h,reg(h,8),1,(uint32_t)reg(h,32)); break;
        case 0x6c67c: /* 14000004 b #0x6c68c */ next=S(6c68c); break;
        case 0x6c680: /* D503249F bti j */  break;
        case 0x6c684: /* 12800008 mov w8, #-1 */ set(h,8,(uint32_t)(UINT64_C(0xffffffffffffffff))); break;
        case 0x6c688: /* F9001FE8 str x8, [sp, #0x38] */ write_word(h,reg(h,31)+56,8,reg(h,8)); break;
        case 0x6c68c: /* D503249F bti j */  break;
        case 0x6c690: /* B9403BE0 ldr w0, [sp, #0x38] */ set(h,0,(uint32_t)(read_word(h,reg(h,31)+56,4))); break;
        case 0x6c694: /* F94027E8 ldr x8, [sp, #0x48] */ set(h,8,read_word(h,reg(h,31)+72,8)); break;
        case 0x6c698: /* D503201F nop  */  break;
        case 0x6c69c: /* D503201F nop  */  break;
        case 0x6c6a0: /* 58D1A509 ldr x9, #0xfb40 */ set(h,9,read_word(h,S(fb40),8)); break;
        case 0x6c6a4: /* EB08013F cmp x9, x8 */ (void)sub_flags(h,reg(h,9),reg(h,8),64); break;
        case 0x6c6a8: /* 54000141 b.ne #0x6c6d0 */ if(cond(h,1))next=S(6c6d0); break;
        case 0x6c6ac: /* A94A7BFD ldp x29, x30, [sp, #0xa0] */ pair_load(h,reg(h,31)+160,29,30); break;
        case 0x6c6b0: /* A9494FF4 ldp x20, x19, [sp, #0x90] */ pair_load(h,reg(h,31)+144,20,19); break;
        case 0x6c6b4: /* A94857F6 ldp x22, x21, [sp, #0x80] */ pair_load(h,reg(h,31)+128,22,21); break;
        case 0x6c6b8: /* A9475FF8 ldp x24, x23, [sp, #0x70] */ pair_load(h,reg(h,31)+112,24,23); break;
        case 0x6c6bc: /* A94667FA ldp x26, x25, [sp, #0x60] */ pair_load(h,reg(h,31)+96,26,25); break;
        case 0x6c6c0: /* A9456FFC ldp x28, x27, [sp, #0x50] */ pair_load(h,reg(h,31)+80,28,27); break;
        case 0x6c6c4: /* 9102C3FF add sp, sp, #0xb0 */ set(h,31,reg(h,31)+UINT64_C(0xb0)); break;
        case 0x6c6c8: /* D65F0FFF retab  */ next=action(h,18,UINT64_C(0xd65f0fff),reg(h,30),reg(h,31)); break;
        case 0x6c6cc: /* D42AA320 brk #0x5519 */ halt(h,3,h->pc,UINT64_C(0xd42aa320),0); break;
        case 0x6c840: /* D503245F bti c */  break;
        case 0x6c844: /* 39400008 ldrb w8, [x0] */ set(h,8,(uint32_t)(read_word(h,reg(h,0),1))); break;
        case 0x6c848: /* 340000E8 cbz w8, #0x6c864 */ if((uint32_t)reg(h,8)==0)next=S(6c864); break;
        case 0x6c84c: /* F9400C08 ldr x8, [x0, #0x18] */ set(h,8,read_word(h,reg(h,0)+24,8)); break;
        case 0x6c850: /* 91000508 add x8, x8, #1 */ set(h,8,reg(h,8)+UINT64_C(0x1)); break;
        case 0x6c854: /* F9000C08 str x8, [x0, #0x18] */ write_word(h,reg(h,0)+24,8,reg(h,8)); break;
        case 0x6c858: /* 52800028 mov w8, #1 */ set(h,8,(uint32_t)(UINT64_C(0x1))); break;
        case 0x6c85c: /* AA0803E0 mov x0, x8 */ move(h,0,8); break;
        case 0x6c860: /* D65F03C0 ret  */ next=reg(h,30); break;
        case 0x6c864: /* F9400C09 ldr x9, [x0, #0x18] */ set(h,9,read_word(h,reg(h,0)+24,8)); break;
        case 0x6c868: /* B100052A adds x10, x9, #1 */ set(h,10,add_flags(h,reg(h,9),UINT64_C(0x1),64)); break;
        case 0x6c86c: /* 1A9F37EC cset w12, hs */ set(h,12,(uint32_t)((U)cond(h,2))); break;
        case 0x6c870: /* 9340018B sbfx x11, x12, #0, #1 */ set(h,11,0-(reg(h,12)&1)); break;
        case 0x6c874: /* CA0C016C eor x12, x11, x12 */ set(h,12,reg(h,11)^reg(h,12)); break;
        case 0x6c878: /* B5FFFF2C cbnz x12, #0x6c85c */ if(reg(h,12)!=0)next=S(6c85c); break;
        case 0x6c87c: /* B7FFFF0B tbnz x11, #0x3f, #0x6c85c */ if((reg(h,11)&BIT(63)))next=S(6c85c); break;
        case 0x6c880: /* F9400808 ldr x8, [x0, #0x10] */ set(h,8,read_word(h,reg(h,0)+16,8)); break;
        case 0x6c884: /* EB0A011F cmp x8, x10 */ (void)sub_flags(h,reg(h,8),reg(h,10),64); break;
        case 0x6c888: /* 54000129 b.ls #0x6c8ac */ if(cond(h,9))next=S(6c8ac); break;
        case 0x6c88c: /* F940040A ldr x10, [x0, #8] */ set(h,10,read_word(h,reg(h,0)+8,8)); break;
        case 0x6c890: /* 8B08014B add x11, x10, x8 */ set(h,11,reg(h,10)+reg(h,8)); break;
        case 0x6c894: /* 8B090148 add x8, x10, x9 */ set(h,8,reg(h,10)+reg(h,9)); break;
        case 0x6c898: /* EB0B011F cmp x8, x11 */ (void)sub_flags(h,reg(h,8),reg(h,11),64); break;
        case 0x6c89c: /* FA4A3100 ccmp x8, x10, #0, lo */ if(cond(h,3))(void)sub_flags(h,reg(h,8),reg(h,10),64);else flags(h,0); break;
        case 0x6c8a0: /* 54000183 b.lo #0x6c8d0 */ if(cond(h,3))next=S(6c8d0); break;
        case 0x6c8a4: /* 39000101 strb w1, [x8] */ write_word(h,reg(h,8),1,(uint32_t)reg(h,1)); break;
        case 0x6c8a8: /* 17FFFFE9 b #0x6c84c */ next=S(6c84c); break;
        case 0x6c8ac: /* 54FFFD01 b.ne #0x6c84c */ if(cond(h,1))next=S(6c84c); break;
        case 0x6c8b0: /* F940040B ldr x11, [x0, #8] */ set(h,11,read_word(h,reg(h,0)+8,8)); break;
        case 0x6c8b4: /* 8B0A016A add x10, x11, x10 */ set(h,10,reg(h,11)+reg(h,10)); break;
        case 0x6c8b8: /* 8B090168 add x8, x11, x9 */ set(h,8,reg(h,11)+reg(h,9)); break;
        case 0x6c8bc: /* EB0A011F cmp x8, x10 */ (void)sub_flags(h,reg(h,8),reg(h,10),64); break;
        case 0x6c8c0: /* FA4B3100 ccmp x8, x11, #0, lo */ if(cond(h,3))(void)sub_flags(h,reg(h,8),reg(h,11),64);else flags(h,0); break;
        case 0x6c8c4: /* 54000063 b.lo #0x6c8d0 */ if(cond(h,3))next=S(6c8d0); break;
        case 0x6c8c8: /* 3900011F strb wzr, [x8] */ write_word(h,reg(h,8),1,(uint32_t)reg(h,32)); break;
        case 0x6c8cc: /* 17FFFFE0 b #0x6c84c */ next=S(6c84c); break;
        case 0x6c8d0: /* D42AA320 brk #0x5519 */ halt(h,3,h->pc,UINT64_C(0xd42aa320),0); break;
        case 0x6c8d4: /* D503237F pacibsp  */ set(h,30,action(h,17,UINT64_C(0xd503237f),reg(h,30),reg(h,31))); break;
        case 0x6c8d8: /* D101C3FF sub sp, sp, #0x70 */ set(h,31,reg(h,31)-UINT64_C(0x70)); break;
        case 0x6c8dc: /* A9067BFD stp x29, x30, [sp, #0x60] */ spill(h,reg(h,31)+96,29,30); break;
        case 0x6c8e0: /* 910183FD add x29, sp, #0x60 */ set(h,29,reg(h,31)+UINT64_C(0x60)); break;
        case 0x6c8e4: /* D503201F nop  */  break;
        case 0x6c8e8: /* D503201F nop  */  break;
        case 0x6c8ec: /* 58D192A8 ldr x8, #0xfb40 */ set(h,8,read_word(h,S(fb40),8)); break;
        case 0x6c8f0: /* F81F83A8 stur x8, [x29, #-8] */ write_word(h,reg(h,29)-8,8,reg(h,8)); break;
        case 0x6c8f4: /* 39400029 ldrb w9, [x1] */ set(h,9,(uint32_t)(read_word(h,reg(h,1),1))); break;
        case 0x6c8f8: /* 36000E69 tbz w9, #0, #0x6cac4 */ if(!((uint32_t)reg(h,9)&BIT(0)))next=S(6cac4); break;
        case 0x6c8fc: /* D280000A mov x10, #0 */ set(h,10,UINT64_C(0x0)); break;
        case 0x6c900: /* A900FFFF stp xzr, xzr, [sp, #8] */ spill(h,reg(h,31)+8,32,32); break;
        case 0x6c904: /* F9000FFF str xzr, [sp, #0x18] */ write_word(h,reg(h,31)+24,8,reg(h,32)); break;
        case 0x6c908: /* 910023EB add x11, sp, #8 */ set(h,11,reg(h,31)+UINT64_C(0x8)); break;
        case 0x6c90c: /* 91006168 add x8, x11, #0x18 */ set(h,8,reg(h,11)+UINT64_C(0x18)); break;
        case 0x6c910: /* 50CC55CC adr x12, #0x53ca */ set(h,12,S(53ca)); break;
        case 0x6c914: /* D503201F nop  */  break;
        case 0x6c918: /* 3DC00180 ldr q0, [x12] */ load_q0(h,reg(h,12)); break;
        case 0x6c91c: /* 3C9E03A0 stur q0, [x29, #-0x20] */ store_q0(h,reg(h,29)-32); break;
        case 0x6c920: /* 381F03BF sturb wzr, [x29, #-0x10] */ write_word(h,reg(h,29)-16,1,(uint32_t)reg(h,32)); break;
        case 0x6c924: /* 70CC55AC adr x12, #0x53db */ set(h,12,S(53db)); break;
        case 0x6c928: /* D503201F nop  */  break;
        case 0x6c92c: /* 3DC00180 ldr q0, [x12] */ load_q0(h,reg(h,12)); break;
        case 0x6c930: /* 3D800BE0 str q0, [sp, #0x20] */ store_q0(h,reg(h,31)+32); break;
        case 0x6c934: /* 3900C3FF strb wzr, [sp, #0x30] */ write_word(h,reg(h,31)+48,1,(uint32_t)reg(h,32)); break;
        case 0x6c938: /* 721F013F tst w9, #2 */ logical(h,(uint32_t)reg(h,9)&UINT64_C(0x2),32); break;
        case 0x6c93c: /* 910083EC add x12, sp, #0x20 */ set(h,12,reg(h,31)+UINT64_C(0x20)); break;
        case 0x6c940: /* D10083AD sub x13, x29, #0x20 */ set(h,13,reg(h,29)-UINT64_C(0x20)); break;
        case 0x6c944: /* 9A8C01AC csel x12, x13, x12, eq */ set(h,12,cond(h,0)?reg(h,13):reg(h,12)); break;
        case 0x6c948: /* 9100458D add x13, x12, #0x11 */ set(h,13,reg(h,12)+UINT64_C(0x11)); break;
        case 0x6c94c: /* 2A0503EE mov w14, w5 */ move32(h,14,5); break;
        case 0x6c950: /* AA0203F0 mov x16, x2 */ move(h,16,2); break;
        case 0x6c954: /* B4000270 cbz x16, #0x6c9a0 */ if(reg(h,16)==0)next=S(6c9a0); break;
        case 0x6c958: /* 9ACE0A0F udiv x15, x16, x14 */ set(h,15,reg(h,14)?reg(h,16)/reg(h,14):0); break;
        case 0x6c95c: /* 9B0EC1F0 msub x16, x15, x14, x16 */ set(h,16,reg(h,16)-reg(h,15)*reg(h,14)); break;
        case 0x6c960: /* 8B100190 add x16, x12, x16 */ set(h,16,reg(h,12)+reg(h,16)); break;
        case 0x6c964: /* EB0D021F cmp x16, x13 */ (void)sub_flags(h,reg(h,16),reg(h,13),64); break;
        case 0x6c968: /* FA4C3200 ccmp x16, x12, #0, lo */ if(cond(h,3))(void)sub_flags(h,reg(h,16),reg(h,12),64);else flags(h,0); break;
        case 0x6c96c: /* 54000BC3 b.lo #0x6cae4 */ if(cond(h,3))next=S(6cae4); break;
        case 0x6c970: /* 8B0A0171 add x17, x11, x10 */ set(h,17,reg(h,11)+reg(h,10)); break;
        case 0x6c974: /* 91005E31 add x17, x17, #0x17 */ set(h,17,reg(h,17)+UINT64_C(0x17)); break;
        case 0x6c978: /* EB0B023F cmp x17, x11 */ (void)sub_flags(h,reg(h,17),reg(h,11),64); break;
        case 0x6c97c: /* 1A9F37E6 cset w6, hs */ set(h,6,(uint32_t)((U)cond(h,2))); break;
        case 0x6c980: /* EB08023F cmp x17, x8 */ (void)sub_flags(h,reg(h,17),reg(h,8),64); break;
        case 0x6c984: /* 54000B02 b.hs #0x6cae4 */ if(cond(h,2))next=S(6cae4); break;
        case 0x6c988: /* 34000AE6 cbz w6, #0x6cae4 */ if((uint32_t)reg(h,6)==0)next=S(6cae4); break;
        case 0x6c98c: /* 39400210 ldrb w16, [x16] */ set(h,16,(uint32_t)(read_word(h,reg(h,16),1))); break;
        case 0x6c990: /* 39000230 strb w16, [x17] */ write_word(h,reg(h,17),1,(uint32_t)reg(h,16)); break;
        case 0x6c994: /* D100054A sub x10, x10, #1 */ set(h,10,reg(h,10)-UINT64_C(0x1)); break;
        case 0x6c998: /* AA0F03F0 mov x16, x15 */ move(h,16,15); break;
        case 0x6c99c: /* B5FFFDF0 cbnz x16, #0x6c958 */ if(reg(h,16)!=0)next=S(6c958); break;
        case 0x6c9a0: /* CB0A03EB neg x11, x10 */ set(h,11,0-reg(h,10)); break;
        case 0x6c9a4: /* 781E03BF sturh wzr, [x29, #-0x20] */ write_word(h,reg(h,29)-32,2,(uint32_t)reg(h,32)); break;
        case 0x6c9a8: /* 910023ED add x13, sp, #8 */ set(h,13,reg(h,31)+UINT64_C(0x8)); break;
        case 0x6c9ac: /* 34000083 cbz w3, #0x6c9bc */ if((uint32_t)reg(h,3)==0)next=S(6c9bc); break;
        case 0x6c9b0: /* 34000184 cbz w4, #0x6c9e0 */ if((uint32_t)reg(h,4)==0)next=S(6c9e0); break;
        case 0x6c9b4: /* 528005AC mov w12, #0x2d */ set(h,12,(uint32_t)(UINT64_C(0x2d))); break;
        case 0x6c9b8: /* 1400001E b #0x6ca30 */ next=S(6ca30); break;
        case 0x6c9e0: /* 37280229 tbnz w9, #5, #0x6ca24 */ if(((uint32_t)reg(h,9)&BIT(5)))next=S(6ca24); break;
        case 0x6c9e4: /* 37200249 tbnz w9, #4, #0x6ca2c */ if(((uint32_t)reg(h,9)&BIT(4)))next=S(6ca2c); break;
        case 0x6c9e8: /* 5280000C mov w12, #0 */ set(h,12,(uint32_t)(UINT64_C(0x0))); break;
        case 0x6c9ec: /* 14000013 b #0x6ca38 */ next=S(6ca38); break;
        case 0x6ca30: /* 381E03AC sturb w12, [x29, #-0x20] */ write_word(h,reg(h,29)-32,1,(uint32_t)reg(h,12)); break;
        case 0x6ca34: /* 5280002C mov w12, #1 */ set(h,12,(uint32_t)(UINT64_C(0x1))); break;
        case 0x6ca38: /* 8B0A01AD add x13, x13, x10 */ set(h,13,reg(h,13)+reg(h,10)); break;
        case 0x6ca3c: /* B940082A ldr w10, [x1, #8] */ set(h,10,(uint32_t)(read_word(h,reg(h,1)+8,4))); break;
        case 0x6ca40: /* 6B0B015F cmp w10, w11 */ (void)sub_flags(h,(uint32_t)reg(h,10),(uint32_t)reg(h,11),32); break;
        case 0x6ca44: /* 54000062 b.hs #0x6ca50 */ if(cond(h,2))next=S(6ca50); break;
        case 0x6ca48: /* B900082B str w11, [x1, #8] */ write_word(h,reg(h,1)+8,4,(uint32_t)reg(h,11)); break;
        case 0x6ca4c: /* AA0B03EA mov x10, x11 */ move(h,10,11); break;
        case 0x6ca50: /* 910061A4 add x4, x13, #0x18 */ set(h,4,reg(h,13)+UINT64_C(0x18)); break;
        case 0x6ca54: /* 361800E9 tbz w9, #3, #0x6ca70 */ if(!((uint32_t)reg(h,9)&BIT(3)))next=S(6ca70); break;
        case 0x6ca70: /* B40000C2 cbz x2, #0x6ca88 */ if(reg(h,2)==0)next=S(6ca88); break;
        case 0x6ca74: /* 710020BF cmp w5, #8 */ (void)sub_flags(h,(uint32_t)reg(h,5),UINT64_C(0x8),32); break;
        case 0x6ca78: /* 54000081 b.ne #0x6ca88 */ if(cond(h,1))next=S(6ca88); break;
        case 0x6ca7c: /* 36100069 tbz w9, #2, #0x6ca88 */ if(!((uint32_t)reg(h,9)&BIT(2)))next=S(6ca88); break;
        case 0x6ca80: /* 11000549 add w9, w10, #1 */ set(h,9,(uint32_t)((uint32_t)reg(h,10)+UINT64_C(0x1))); break;
        case 0x6ca84: /* B9000829 str w9, [x1, #8] */ write_word(h,reg(h,1)+8,4,(uint32_t)reg(h,9)); break;
        case 0x6ca88: /* EB08009F cmp x4, x8 */ (void)sub_flags(h,reg(h,4),reg(h,8),64); break;
        case 0x6ca8c: /* 540002C8 b.hi #0x6cae4 */ if(cond(h,8))next=S(6cae4); break;
        case 0x6ca90: /* 92407D65 and x5, x11, #0xffffffff */ set(h,5,reg(h,11)&UINT64_C(0xffffffff)); break;
        case 0x6ca94: /* 2A0C03E3 mov w3, w12 */ move32(h,3,12); break;
        case 0x6ca98: /* D10083A2 sub x2, x29, #0x20 */ set(h,2,reg(h,29)-UINT64_C(0x20)); break;
        case 0x6ca9c: /* 94000045 bl #0x6cbb0 */ set(h,30,next);next=S(6cbb0); break;
        case 0x6caa0: /* F85F83A8 ldur x8, [x29, #-8] */ set(h,8,read_word(h,reg(h,29)-8,8)); break;
        case 0x6caa4: /* D503201F nop  */  break;
        case 0x6caa8: /* D503201F nop  */  break;
        case 0x6caac: /* 58D184A9 ldr x9, #0xfb40 */ set(h,9,read_word(h,S(fb40),8)); break;
        case 0x6cab0: /* EB08013F cmp x9, x8 */ (void)sub_flags(h,reg(h,9),reg(h,8),64); break;
        case 0x6cab4: /* 540001A1 b.ne #0x6cae8 */ if(cond(h,1))next=S(6cae8); break;
        case 0x6cab8: /* A9467BFD ldp x29, x30, [sp, #0x60] */ pair_load(h,reg(h,31)+96,29,30); break;
        case 0x6cabc: /* 9101C3FF add sp, sp, #0x70 */ set(h,31,reg(h,31)+UINT64_C(0x70)); break;
        case 0x6cac0: /* D65F0FFF retab  */ next=action(h,18,UINT64_C(0xd65f0fff),reg(h,30),reg(h,31)); break;
        case 0x6cbb0: /* D503237F pacibsp  */ set(h,30,action(h,17,UINT64_C(0xd503237f),reg(h,30),reg(h,31))); break;
        case 0x6cbb4: /* A9BB67FA stp x26, x25, [sp, #-0x50]! */ set(h,31,reg(h,31)-80);spill(h,reg(h,31),26,25); break;
        case 0x6cbb8: /* A9015FF8 stp x24, x23, [sp, #0x10] */ spill(h,reg(h,31)+16,24,23); break;
        case 0x6cbbc: /* A90257F6 stp x22, x21, [sp, #0x20] */ spill(h,reg(h,31)+32,22,21); break;
        case 0x6cbc0: /* A9034FF4 stp x20, x19, [sp, #0x30] */ spill(h,reg(h,31)+48,20,19); break;
        case 0x6cbc4: /* A9047BFD stp x29, x30, [sp, #0x40] */ spill(h,reg(h,31)+64,29,30); break;
        case 0x6cbc8: /* 910103FD add x29, sp, #0x40 */ set(h,29,reg(h,31)+UINT64_C(0x40)); break;
        case 0x6cbcc: /* AA0503F5 mov x21, x5 */ move(h,21,5); break;
        case 0x6cbd0: /* AA0403F6 mov x22, x4 */ move(h,22,4); break;
        case 0x6cbd4: /* AA0303F7 mov x23, x3 */ move(h,23,3); break;
        case 0x6cbd8: /* AA0203F8 mov x24, x2 */ move(h,24,2); break;
        case 0x6cbdc: /* AA0103F3 mov x19, x1 */ move(h,19,1); break;
        case 0x6cbe0: /* AA0003F4 mov x20, x0 */ move(h,20,0); break;
        case 0x6cbe4: /* 39400028 ldrb w8, [x1] */ set(h,8,(uint32_t)(read_word(h,reg(h,1),1))); break;
        case 0x6cbe8: /* AA0503FA mov x26, x5 */ move(h,26,5); break;
        case 0x6cbec: /* 36000048 tbz w8, #0, #0x6cbf4 */ if(!((uint32_t)reg(h,8)&BIT(0)))next=S(6cbf4); break;
        case 0x6cbf0: /* B9400A7A ldr w26, [x19, #8] */ set(h,26,(uint32_t)(read_word(h,reg(h,19)+8,4))); break;
        case 0x6cbf4: /* F9400E99 ldr x25, [x20, #0x18] */ set(h,25,read_word(h,reg(h,20)+24,8)); break;
        case 0x6cbf8: /* 373000A8 tbnz w8, #6, #0x6cc0c */ if(((uint32_t)reg(h,8)&BIT(6)))next=S(6cc0c); break;
        case 0x6cbfc: /* 8B170348 add x8, x26, x23 */ set(h,8,reg(h,26)+reg(h,23)); break;
        case 0x6cc00: /* B9400669 ldr w9, [x19, #4] */ set(h,9,(uint32_t)(read_word(h,reg(h,19)+4,4))); break;
        case 0x6cc04: /* 940000AC bl #0x6ceb4 */ set(h,30,next);next=S(6ceb4); break;
        case 0x6cc08: /* 34000360 cbz w0, #0x6cc74 */ if((uint32_t)reg(h,0)==0)next=S(6cc74); break;
        case 0x6cc0c: /* B7F80417 tbnz x23, #0x3f, #0x6cc8c */ if((reg(h,23)&BIT(63)))next=S(6cc8c); break;
        case 0x6cc10: /* AA1403E0 mov x0, x20 */ move(h,0,20); break;
        case 0x6cc14: /* AA1803E1 mov x1, x24 */ move(h,1,24); break;
        case 0x6cc18: /* AA1703E2 mov x2, x23 */ move(h,2,23); break;
        case 0x6cc1c: /* 9400004C bl #0x6cd4c */ set(h,30,next);next=S(6cd4c); break;
        case 0x6cc20: /* 340002A0 cbz w0, #0x6cc74 */ if((uint32_t)reg(h,0)==0)next=S(6cc74); break;
        case 0x6cc24: /* EB150348 subs x8, x26, x21 */ set(h,8,sub_flags(h,reg(h,26),reg(h,21),64)); break;
        case 0x6cc28: /* 9A8833E2 csel x2, xzr, x8, lo */ set(h,2,cond(h,3)?reg(h,32):reg(h,8)); break;
        case 0x6cc2c: /* AA1403E0 mov x0, x20 */ move(h,0,20); break;
        case 0x6cc30: /* 52800601 mov w1, #0x30 */ set(h,1,(uint32_t)(UINT64_C(0x30))); break;
        case 0x6cc34: /* 94000017 bl #0x6cc90 */ set(h,30,next);next=S(6cc90); break;
        case 0x6cc38: /* 340001E0 cbz w0, #0x6cc74 */ if((uint32_t)reg(h,0)==0)next=S(6cc74); break;
        case 0x6cc3c: /* AA1403E0 mov x0, x20 */ move(h,0,20); break;
        case 0x6cc40: /* AA1603E1 mov x1, x22 */ move(h,1,22); break;
        case 0x6cc44: /* AA1503E2 mov x2, x21 */ move(h,2,21); break;
        case 0x6cc48: /* 94000041 bl #0x6cd4c */ set(h,30,next);next=S(6cd4c); break;
        case 0x6cc4c: /* 34000140 cbz w0, #0x6cc74 */ if((uint32_t)reg(h,0)==0)next=S(6cc74); break;
        case 0x6cc50: /* 39400268 ldrb w8, [x19] */ set(h,8,(uint32_t)(read_word(h,reg(h,19),1))); break;
        case 0x6cc54: /* 363000C8 tbz w8, #6, #0x6cc6c */ if(!((uint32_t)reg(h,8)&BIT(6)))next=S(6cc6c); break;
        case 0x6cc58: /* F9400E88 ldr x8, [x20, #0x18] */ set(h,8,read_word(h,reg(h,20)+24,8)); break;
        case 0x6cc5c: /* B9400669 ldr w9, [x19, #4] */ set(h,9,(uint32_t)(read_word(h,reg(h,19)+4,4))); break;
        case 0x6cc60: /* 8B090329 add x9, x25, x9 */ set(h,9,reg(h,25)+reg(h,9)); break;
        case 0x6cc64: /* 94000094 bl #0x6ceb4 */ set(h,30,next);next=S(6ceb4); break;
        case 0x6cc68: /* 34000060 cbz w0, #0x6cc74 */ if((uint32_t)reg(h,0)==0)next=S(6cc74); break;
        case 0x6cc6c: /* 3900027F strb wzr, [x19] */ write_word(h,reg(h,19),1,(uint32_t)reg(h,32)); break;
        case 0x6cc70: /* 52800020 mov w0, #1 */ set(h,0,(uint32_t)(UINT64_C(0x1))); break;
        case 0x6cc74: /* A9447BFD ldp x29, x30, [sp, #0x40] */ pair_load(h,reg(h,31)+64,29,30); break;
        case 0x6cc78: /* A9434FF4 ldp x20, x19, [sp, #0x30] */ pair_load(h,reg(h,31)+48,20,19); break;
        case 0x6cc7c: /* A94257F6 ldp x22, x21, [sp, #0x20] */ pair_load(h,reg(h,31)+32,22,21); break;
        case 0x6cc80: /* A9415FF8 ldp x24, x23, [sp, #0x10] */ pair_load(h,reg(h,31)+16,24,23); break;
        case 0x6cc84: /* A8C567FA ldp x26, x25, [sp], #0x50 */ pair_load(h,reg(h,31),26,25);set(h,31,reg(h,31)+80); break;
        case 0x6cc88: /* D65F0FFF retab  */ next=action(h,18,UINT64_C(0xd65f0fff),reg(h,30),reg(h,31)); break;
        case 0x6cc8c: /* D42AA320 brk #0x5519 */ halt(h,3,h->pc,UINT64_C(0xd42aa320),0); break;
        case 0x6cc90: /* D503237F pacibsp  */ set(h,30,action(h,17,UINT64_C(0xd503237f),reg(h,30),reg(h,31))); break;
        case 0x6cc94: /* A9BD57F6 stp x22, x21, [sp, #-0x30]! */ set(h,31,reg(h,31)-48);spill(h,reg(h,31),22,21); break;
        case 0x6cc98: /* A9014FF4 stp x20, x19, [sp, #0x10] */ spill(h,reg(h,31)+16,20,19); break;
        case 0x6cc9c: /* A9027BFD stp x29, x30, [sp, #0x20] */ spill(h,reg(h,31)+32,29,30); break;
        case 0x6cca0: /* 910083FD add x29, sp, #0x20 */ set(h,29,reg(h,31)+UINT64_C(0x20)); break;
        case 0x6cca4: /* B4000102 cbz x2, #0x6ccc4 */ if(reg(h,2)==0)next=S(6ccc4); break;
        case 0x6ccc4: /* 52800020 mov w0, #1 */ set(h,0,(uint32_t)(UINT64_C(0x1))); break;
        case 0x6ccc8: /* A9427BFD ldp x29, x30, [sp, #0x20] */ pair_load(h,reg(h,31)+32,29,30); break;
        case 0x6cccc: /* A9414FF4 ldp x20, x19, [sp, #0x10] */ pair_load(h,reg(h,31)+16,20,19); break;
        case 0x6ccd0: /* A8C357F6 ldp x22, x21, [sp], #0x30 */ pair_load(h,reg(h,31),22,21);set(h,31,reg(h,31)+48); break;
        case 0x6ccd4: /* D65F0FFF retab  */ next=action(h,18,UINT64_C(0xd65f0fff),reg(h,30),reg(h,31)); break;
        case 0x6cd4c: /* D503237F pacibsp  */ set(h,30,action(h,17,UINT64_C(0xd503237f),reg(h,30),reg(h,31))); break;
        case 0x6cd50: /* A9BD57F6 stp x22, x21, [sp, #-0x30]! */ set(h,31,reg(h,31)-48);spill(h,reg(h,31),22,21); break;
        case 0x6cd54: /* A9014FF4 stp x20, x19, [sp, #0x10] */ spill(h,reg(h,31)+16,20,19); break;
        case 0x6cd58: /* A9027BFD stp x29, x30, [sp, #0x20] */ spill(h,reg(h,31)+32,29,30); break;
        case 0x6cd5c: /* 910083FD add x29, sp, #0x20 */ set(h,29,reg(h,31)+UINT64_C(0x20)); break;
        case 0x6cd60: /* B4000102 cbz x2, #0x6cd80 */ if(reg(h,2)==0)next=S(6cd80); break;
        case 0x6cd64: /* AA0203F3 mov x19, x2 */ move(h,19,2); break;
        case 0x6cd68: /* AA0003F4 mov x20, x0 */ move(h,20,0); break;
        case 0x6cd6c: /* 39400008 ldrb w8, [x0] */ set(h,8,(uint32_t)(read_word(h,reg(h,0),1))); break;
        case 0x6cd70: /* 34000128 cbz w8, #0x6cd94 */ if((uint32_t)reg(h,8)==0)next=S(6cd94); break;
        case 0x6cd74: /* F9400E88 ldr x8, [x20, #0x18] */ set(h,8,read_word(h,reg(h,20)+24,8)); break;
        case 0x6cd78: /* 8B130108 add x8, x8, x19 */ set(h,8,reg(h,8)+reg(h,19)); break;
        case 0x6cd7c: /* F9000E88 str x8, [x20, #0x18] */ write_word(h,reg(h,20)+24,8,reg(h,8)); break;
        case 0x6cd80: /* 52800020 mov w0, #1 */ set(h,0,(uint32_t)(UINT64_C(0x1))); break;
        case 0x6cd84: /* A9427BFD ldp x29, x30, [sp, #0x20] */ pair_load(h,reg(h,31)+32,29,30); break;
        case 0x6cd88: /* A9414FF4 ldp x20, x19, [sp, #0x10] */ pair_load(h,reg(h,31)+16,20,19); break;
        case 0x6cd8c: /* A8C357F6 ldp x22, x21, [sp], #0x30 */ pair_load(h,reg(h,31),22,21);set(h,31,reg(h,31)+48); break;
        case 0x6cd90: /* D65F0FFF retab  */ next=action(h,18,UINT64_C(0xd65f0fff),reg(h,30),reg(h,31)); break;
        case 0x6cd94: /* F9400E88 ldr x8, [x20, #0x18] */ set(h,8,read_word(h,reg(h,20)+24,8)); break;
        case 0x6cd98: /* AB13010A adds x10, x8, x19 */ set(h,10,add_flags(h,reg(h,8),reg(h,19),64)); break;
        case 0x6cd9c: /* 54000063 b.lo #0x6cda8 */ if(cond(h,3))next=S(6cda8); break;
        case 0x6cda0: /* 52800000 mov w0, #0 */ set(h,0,(uint32_t)(UINT64_C(0x0))); break;
        case 0x6cda4: /* 17FFFFF8 b #0x6cd84 */ next=S(6cd84); break;
        case 0x6cda8: /* F9400A89 ldr x9, [x20, #0x10] */ set(h,9,read_word(h,reg(h,20)+16,8)); break;
        case 0x6cdac: /* EB09015F cmp x10, x9 */ (void)sub_flags(h,reg(h,10),reg(h,9),64); break;
        case 0x6cdb0: /* 54000142 b.hs #0x6cdd8 */ if(cond(h,2))next=S(6cdd8); break;
        case 0x6cdb4: /* B7F80333 tbnz x19, #0x3f, #0x6ce18 */ if((reg(h,19)&BIT(63)))next=S(6ce18); break;
        case 0x6cdb8: /* 9400003A bl #0x6cea0 */ set(h,30,next);next=S(6cea0); break;
        case 0x6cdbc: /* EB09001F cmp x0, x9 */ (void)sub_flags(h,reg(h,0),reg(h,9),64); break;
        case 0x6cdc0: /* FA409142 ccmp x10, x0, #2, ls */ if(cond(h,9))(void)sub_flags(h,reg(h,10),reg(h,0),64);else flags(h,2); break;
        case 0x6cdc4: /* FA539100 ccmp x8, x19, #0, ls */ if(cond(h,9))(void)sub_flags(h,reg(h,8),reg(h,19),64);else flags(h,0); break;
        case 0x6cdc8: /* 54000283 b.lo #0x6ce18 */ if(cond(h,3))next=S(6ce18); break;
        case 0x6cdcc: /* AA1303E2 mov x2, x19 */ move(h,2,19); break;
        case 0x6cdd0: /* 94000396 bl #0x6dc28 */ set(h,30,next);copy_bytes(h); break;
        case 0x6cdd4: /* 17FFFFE8 b #0x6cd74 */ next=S(6cd74); break;
        case 0x6ce1c: /* F94023E8 ldr x8, [sp, #0x40] */ set(h,8,read_word(h,reg(h,31)+64,8)); break;
        case 0x6ce20: /* 91002109 add x9, x8, #8 */ set(h,9,reg(h,8)+UINT64_C(0x8)); break;
        case 0x6ce24: /* F90023E9 str x9, [sp, #0x40] */ write_word(h,reg(h,31)+64,8,reg(h,9)); break;
        case 0x6ce28: /* D65F03C0 ret  */ next=reg(h,30); break;
        case 0x6ce64: /* F94023E9 ldr x9, [sp, #0x40] */ set(h,9,read_word(h,reg(h,31)+64,8)); break;
        case 0x6ce68: /* 9100212A add x10, x9, #8 */ set(h,10,reg(h,9)+UINT64_C(0x8)); break;
        case 0x6ce6c: /* F90023EA str x10, [sp, #0x40] */ write_word(h,reg(h,31)+64,8,reg(h,10)); break;
        case 0x6ce70: /* D65F03C0 ret  */ next=reg(h,30); break;
        case 0x6cea0: /* F940068A ldr x10, [x20, #8] */ set(h,10,read_word(h,reg(h,20)+8,8)); break;
        case 0x6cea4: /* 8B090149 add x9, x10, x9 */ set(h,9,reg(h,10)+reg(h,9)); break;
        case 0x6cea8: /* 8B080140 add x0, x10, x8 */ set(h,0,reg(h,10)+reg(h,8)); break;
        case 0x6ceac: /* CB000128 sub x8, x9, x0 */ set(h,8,reg(h,9)-reg(h,0)); break;
        case 0x6ceb0: /* D65F03C0 ret  */ next=reg(h,30); break;
        case 0x6ceb4: /* EB080128 subs x8, x9, x8 */ set(h,8,sub_flags(h,reg(h,9),reg(h,8),64)); break;
        case 0x6ceb8: /* 9A8833E2 csel x2, xzr, x8, lo */ set(h,2,cond(h,3)?reg(h,32):reg(h,8)); break;
        case 0x6cebc: /* AA1403E0 mov x0, x20 */ move(h,0,20); break;
        case 0x6cec0: /* 52800401 mov w1, #0x20 */ set(h,1,(uint32_t)(UINT64_C(0x20))); break;
        case 0x6cec4: /* CA1E07D0 eor x16, x30, x30, lsl #1 */ set(h,16,reg(h,30)^(reg(h,30)<<1)); break;
        case 0x6cec8: /* B6F00050 tbz x16, #0x3e, #0x6ced0 */ if(!(reg(h,16)&BIT(62)))next=S(6ced0); break;
        case 0x6cecc: /* D4388E20 brk #0xc471 */ halt(h,3,h->pc,UINT64_C(0xd4388e20),0); break;
        case 0x6ced0: /* 17FFFF70 b #0x6cc90 */ next=S(6cc90); break;
        case 0x6ced4: /* D503245F bti c */  break;
        case 0x6ced8: /* AA0303E4 mov x4, x3 */ move(h,4,3); break;
        case 0x6cedc: /* AA0203E3 mov x3, x2 */ move(h,3,2); break;
        case 0x6cee0: /* AA0103E2 mov x2, x1 */ move(h,2,1); break;
        case 0x6cee4: /* AA0003E1 mov x1, x0 */ move(h,1,0); break;
        case 0x6cee8: /* D2800000 mov x0, #0 */ set(h,0,UINT64_C(0x0)); break;
        case 0x6ceec: /* 17FFFCAE b #0x6c1a4 */ next=S(6c1a4); break;
        case 0x6cef0: /* D503245F bti c */  break;
        case 0x6cef4: /* EB03003F cmp x1, x3 */ (void)sub_flags(h,reg(h,1),reg(h,3),64); break;
        case 0x6cef8: /* 540000E8 b.hi #0x6cf14 */ if(cond(h,8))next=S(6cf14); break;
        case 0x6cefc: /* AA0403E2 mov x2, x4 */ move(h,2,4); break;
        case 0x6cf00: /* AA0503E3 mov x3, x5 */ move(h,3,5); break;
        case 0x6cf04: /* CA1E07D0 eor x16, x30, x30, lsl #1 */ set(h,16,reg(h,30)^(reg(h,30)<<1)); break;
        case 0x6cf08: /* B6F00050 tbz x16, #0x3e, #0x6cf10 */ if(!(reg(h,16)&BIT(62)))next=S(6cf10); break;
        case 0x6cf0c: /* D4388E20 brk #0xc471 */ halt(h,3,h->pc,UINT64_C(0xd4388e20),0); break;
        case 0x6cf10: /* 17FFFFF1 b #0x6ced4 */ next=S(6ced4); break;
        case 0x6dc9c: /* D503245F bti c */  break;
        case 0x6dca0: /* 17FFF918 b #0x6c100 */ next=S(6c100); break;
/* END FIXED ORIGINAL WORDS */
        default:halt(h,4,h->pc,h->pc,0);
        }
        h->pc=next;
    }
}
int vm_sptm_format_decimal_reference(const mapper_bus*bus,U base,
    const sptm_boot_allocate_state*input,sptm_io_ranges_result*r,sptm_boot_allocate_state*out) {
    if(!r)return 4;
    memset(r,0,sizeof(*r));Context storage={.bus=bus,.r=r,.base=base,.pc=base+0x6cef0};
    Context*h=&storage;
    if(!input||!bus){r->status=4;r->stop=h->pc;r->missing=h->pc;return 4;}
    h->s=*input;
    if(!(input->known_mask&BIT(30))){r->status=5;r->stop=h->pc;r->missing=30;r->width=8;}
    else{h->ret=input->x[30];execute(h);}
    if(out)*out=h->s;
    return(int)r->status;
}
