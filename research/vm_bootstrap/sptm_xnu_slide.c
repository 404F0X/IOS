/* KC21G93 fileoff38C4010, arm_slide_rebase_and_sign_image prefix.
 * Source: xnu-10063.141.1/osfmk/arm64/sptm/arm_init_sptm.c:217..275.
 * Fixed instruction semantics; no stack/header/guard fixture is supplied. */
#include "sptm_xnu_slide.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    sptm_boot_allocate_state s;
    sptm_io_ranges_result *r;
    U base,pc,steps,step_limit,saved_known;
    unsigned bounded,saved_known_supplied;
    jmp_buf stop;
} Context;
#define K(off) (h->base+UINT64_C(0x##off))
#define BIT(n) (UINT64_C(1)<<(n))

static void halt(Context *h,unsigned status,U missing,U width) {
    h->r->status=status;h->r->stop=h->pc;
    h->r->missing=missing;h->r->width=width;
    longjmp(h->stop,1);
}
static U reg(Context *h,unsigned n) {
    if(n==31) {
        if(!h->s.sp_known)halt(h,5,31,8);
        return h->s.sp;
    }
    if(!(h->s.known_mask&BIT(n)))halt(h,5,n,8);
    return h->s.x[n];
}
static void set(Context *h,unsigned n,U value) {
    if(n==31) {h->s.sp=value;h->s.sp_known=1;}
    else {h->s.x[n]=value;h->s.known_mask|=BIT(n);}
}
static U read_word(Context *h,U address,unsigned width) {
    U value=0;
    if(!h->bus->read||!h->bus->read(h->bus->opaque,h->pc,address,width,&value))
        halt(h,1,address,width);
    h->r->reads++;
    return width==1?(uint8_t)value:width==2?(uint16_t)value:width==4?(uint32_t)value:value;
}
static void write_word(Context *h,U address,U value) {
    if(!h->bus->write||!h->bus->write(h->bus->opaque,h->pc,address,8,value))
        halt(h,2,address,8);
    h->r->writes++;
}
static void spill(Context *h,U offset,unsigned a,unsigned b) {
    U address=reg(h,31)+offset;
    /* STP preserves the physical values of unknown-tagged saved registers.
     * Their known bits remain unchanged in the live CPU state. */
    write_word(h,address,h->s.x[a]);
    write_word(h,address+8,h->s.x[b]);
}
static void restore(Context *h,U offset,unsigned a,unsigned b) {
    /* A continuation's current mask cannot reconstruct the caller's tags.
     * Slot values always come from this actor's own original stack. */
    if(!h->saved_known_supplied)halt(h,5,33,0);
    U address=reg(h,31)+offset;
    U first=read_word(h,address,8),second=read_word(h,address+8,8);
    h->s.x[a]=first;h->s.x[b]=second;
    U mask=BIT(a)|BIT(b);
    h->s.known_mask=(h->s.known_mask&~mask)|(h->saved_known&mask);
}
static void compare32(Context *h,U first,U second) {
    uint32_t a=(uint32_t)first,b=(uint32_t)second,v=a-b;
    h->s.nzcv=((U)(v>>31)<<3)|(!v?4:0)|(a>=b?2:0)|
        (((a^b)&(a^v))>>31);
    h->s.nzcv_known=1;
}
static unsigned equal(Context *h) {
    if(!h->s.nzcv_known)halt(h,5,32,0);
    return !!(h->s.nzcv&4);
}
/* Architectural NZCV for SUBS/CMP/CCMP at either operand width. */
static U subtract(Context *h,U a,U b,unsigned bits) {
    U mask=bits==32?UINT64_C(0xffffffff):UINT64_MAX;
    a&=mask;b&=mask;U v=(a-b)&mask;
    h->s.nzcv=((v>>(bits-1))<<3)|(!v?4:0)|(a>=b?2:0)|
        (((a^b)&(a^v))>>(bits-1)&1);
    h->s.nzcv_known=1;return v;
}
static unsigned condition(Context *h,const char *name) {
    if(!h->s.nzcv_known)halt(h,5,32,0);
    unsigned z=!!(h->s.nzcv&4),c=!!(h->s.nzcv&2);
    if(name[0]=='e')return z;
    if(name[0]=='n')return !z;
    if(name[0]=='h')return c;
    if(name[1]=='o')return !c;
    return !c||z; /* LS */
}
static void logical_flags(Context *h,U value) {
    h->s.nzcv=((value>>63)<<3)|(!value?4:0);h->s.nzcv_known=1;
}
/* These four actual signing instructions all consume X17 pointer/X16
 * modifier. The provider must execute the original word on its own CPU. */
static void sign_pointer(Context *h,unsigned kind,U word) {
    U modifier=reg(h,16),pointer=reg(h,17);
    h->r->actions++;
    if(!h->bus->action||!h->bus->action(h->bus->opaque,kind,h->pc,modifier,&pointer))
        halt(h,3,word,0);
    set(h,17,pointer);
}
static void pending_call(Context *h,U target) {
    U return_pc=h->pc+4;
    h->r->pending=(service_table_call){.pc=h->pc,.target=target,
        .return_pc=return_pc,.defined_argument_mask=h->s.known_mask&255};
    memcpy(h->r->pending.arguments,h->s.x,sizeof(h->r->pending.arguments));
    set(h,30,return_pc);
    /* The BL itself retires before the unsupported callee is entered. */
    h->steps++;h->pc=target;
    halt(h,4,target,0);
}
static void execute(Context *h) {
    if(setjmp(h->stop))return;
    for(;;) {
        if(h->bounded&&h->steps>=h->step_limit)halt(h,6,0,0);
        /* Preserve the original API's first-store slice exactly. */
        if(!h->bounded&&h->pc==K(a8c849c))halt(h,4,h->pc,0);
        U next=h->pc+4;
        switch(h->pc-h->base) {
        case 0xa8c8010: { /* D503237F PACIBSP */
            U lr=reg(h,30),value=reg(h,31);
            h->r->actions++;
            if(!h->bus->action||!h->bus->action(h->bus->opaque,17,h->pc,lr,&value))
                halt(h,3,UINT64_C(0xd503237f),0);
            set(h,30,value);break;
        }
        case 0xa8c8014: /* D10283FF SUB SP,SP,#A0 */ set(h,31,reg(h,31)-0xa0);break;
        case 0xa8c8018: /* A9046FFC STP X28,X27,[SP,#40] */ spill(h,0x40,28,27);break;
        case 0xa8c801c: /* A90567FA STP X26,X25,[SP,#50] */ spill(h,0x50,26,25);break;
        case 0xa8c8020: /* A9065FF8 STP X24,X23,[SP,#60] */ spill(h,0x60,24,23);break;
        case 0xa8c8024: /* A90757F6 STP X22,X21,[SP,#70] */ spill(h,0x70,22,21);break;
        case 0xa8c8028: /* A9084FF4 STP X20,X19,[SP,#80] */ spill(h,0x80,20,19);break;
        case 0xa8c802c: /* A9097BFD STP FP,LR,[SP,#90] */ spill(h,0x90,29,30);break;
        case 0xa8c8030: /* 910243FD ADD FP,SP,#90 */ set(h,29,reg(h,31)+0x90);break;
        case 0xa8c8034: /* B0001429 ADRP X9,stack_chk_guard */ set(h,9,K(ab4d000));break;
        case 0xa8c8038: /* 91000129 ADD X9,X9,#0 */ set(h,9,reg(h,9));break;
        case 0xa8c803c: /* F9400129 LDR X9,[X9] */ set(h,9,read_word(h,reg(h,9),8));break;
        case 0xa8c8040: /* 90FE3A28 ADRP X8,_mh_execute_header */ set(h,8,K(700c000));break;
        case 0xa8c8044: /* 91000108 ADD X8,X8,#0 */ set(h,8,reg(h,8));break;
        case 0xa8c8048: /* F9001FE9 STR X9,[SP,#38] */ write_word(h,reg(h,31)+0x38,reg(h,9));break;
        case 0xa8c804c: /* F9401D0D LDR X13,[X8,#38] */ set(h,13,read_word(h,reg(h,8)+0x38,8));break;
        /* MOV/MOVK materializes the linked VM_KERNEL_LINK_ADDRESS. Unlike
         * ADRP, these immediate instructions do not include runtime slide. */
        case 0xa8c8050: /* 9297FFE9 MOV X9,#-C000 */ set(h,9,UINT64_C(0xffffffffffff4000));break;
        case 0xa8c8054: /* F2A0E009 MOVK X9,#700,LSL#16 */
            set(h,9,(reg(h,9)&~UINT64_C(0xffff0000))|UINT64_C(0x07000000));break;
        case 0xa8c8058: /* F2DFC009 MOVK X9,#FE00,LSL#32 */
            set(h,9,(reg(h,9)&~UINT64_C(0xffff00000000))|UINT64_C(0xfe0000000000));break;
        case 0xa8c805c: /* CB0D0113 SUB X19,X8,X13 */ set(h,19,reg(h,8)-reg(h,13));break;
        case 0xa8c8060: /* 8B090260 ADD X0,X19,X9 */ set(h,0,reg(h,19)+reg(h,9));break;
        case 0xa8c8064: { /* A902FFFF STP XZR,XZR,[SP,#28] */
            U address=reg(h,31)+0x28;write_word(h,address,0);write_word(h,address+8,0);break;
        }
        case 0xa8c8068: { /* A901FFE0 STP X0,XZR,[SP,#18] */
            U address=reg(h,31)+0x18;write_word(h,address,reg(h,0));write_word(h,address+8,0);break;
        }
        case 0xa8c806c: /* B9400009 LDR W9,[X0] */ set(h,9,read_word(h,reg(h,0),4));break;
        case 0xa8c8070: /* 529F59EA MOV W10,#FACF */ set(h,10,0xfacf);break;
        case 0xa8c8074: /* 72BFDDAA MOVK W10,#FEED,LSL#16 */
            set(h,10,((uint32_t)reg(h,10)&UINT32_C(0xffff))|UINT32_C(0xfeed0000));break;
        case 0xa8c8078: /* 6B0A013F CMP W9,W10 */ compare32(h,reg(h,9),reg(h,10));break;
        case 0xa8c807c: /* 540000E0 B.EQ A8C8098 */ if(equal(h))next=K(a8c8098);break;
        /* dyld_kernel_fixups.h: kernel_collection_slide and walk_chain. */
        case 0xa8c8098: /* 9297FBE9 MOV x9, #-0xbfe0 */ set(h,9,UINT64_C(0xffffffffffff4020));break;
        case 0xa8c809c: /* F2A0E009 MOVK x9, #0x700, lsl #16 */ set(h,9,(reg(h,9)&~UINT64_C(0xffff0000))|UINT64_C(0x7000000));break;
        case 0xa8c80a0: /* F2DFC009 MOVK x9, #0xfe00, lsl #32 */ set(h,9,(reg(h,9)&~UINT64_C(0xffff00000000))|UINT64_C(0xfe0000000000));break;
        case 0xa8c80a4: /* 8B09010E ADD x14, x8, x9 */ set(h,14,reg(h,8)+reg(h,9));break;
        case 0xa8c80a8: /* B940100B LDR w11, [x0, #0x10] */ set(h,11,(uint32_t)(read_word(h,reg(h,0)+UINT64_C(0x10),4)));break;
        case 0xa8c80ac: /* 3400240B CBZ w11, #0xa8c852c */ if(!(uint32_t)reg(h,11))next=K(a8c852c);break;
        case 0xa8c80b0: /* D2800008 MOV x8, #0 */ set(h,8,UINT64_C(0x0));break;
        case 0xa8c80b4: /* D280000C MOV x12, #0 */ set(h,12,UINT64_C(0x0));break;
        case 0xa8c80b8: /* D280000A MOV x10, #0 */ set(h,10,UINT64_C(0x0));break;
        case 0xa8c80bc: /* D2800009 MOV x9, #0 */ set(h,9,UINT64_C(0x0));break;
        case 0xa8c80c0: /* B940140F LDR w15, [x0, #0x14] */ set(h,15,(uint32_t)(read_word(h,reg(h,0)+UINT64_C(0x14),4)));break;
        case 0xa8c80c4: /* CB0D01CD SUB x13, x14, x13 */ set(h,13,reg(h,14)-reg(h,13));break;
        case 0xa8c80c8: /* 8B0F01AE ADD x14, x13, x15 */ set(h,14,reg(h,13)+reg(h,15));break;
        case 0xa8c80cc: /* B0FE3EA7 ADRP x7, #0x709d000 */ set(h,7,K(709d000));break;
        case 0xa8c80d0: /* 910754E7 ADD x7, x7, #0x1d5 */ set(h,7,reg(h,7)+UINT64_C(0x1d5));break;
        case 0xa8c80d4: /* D0FE3ED0 ADRP x16, #0x70a2000 */ set(h,16,K(70a2000));break;
        case 0xa8c80d8: /* 91086E10 ADD x16, x16, #0x21b */ set(h,16,reg(h,16)+UINT64_C(0x21b));break;
        case 0xa8c80dc: /* B0FE3EB1 ADRP x17, #0x709d000 */ set(h,17,K(709d000));break;
        case 0xa8c80e0: /* 91075A31 ADD x17, x17, #0x1d6 */ set(h,17,reg(h,17)+UINT64_C(0x1d6));break;
        case 0xa8c80e4: /* B0FE3EA1 ADRP x1, #0x709d000 */ set(h,1,K(709d000));break;
        case 0xa8c80e8: /* 91075C21 ADD x1, x1, #0x1d7 */ set(h,1,reg(h,1)+UINT64_C(0x1d7));break;
        case 0xa8c80ec: /* B0FE3EA2 ADRP x2, #0x709d000 */ set(h,2,K(709d000));break;
        case 0xa8c80f0: /* 91076042 ADD x2, x2, #0x1d8 */ set(h,2,reg(h,2)+UINT64_C(0x1d8));break;
        case 0xa8c80f4: /* B0FE3EA3 ADRP x3, #0x709d000 */ set(h,3,K(709d000));break;
        case 0xa8c80f8: /* 91076463 ADD x3, x3, #0x1d9 */ set(h,3,reg(h,3)+UINT64_C(0x1d9));break;
        case 0xa8c80fc: /* B0FE3EB4 ADRP x20, #0x709d000 */ set(h,20,K(709d000));break;
        case 0xa8c8100: /* 91077A94 ADD x20, x20, #0x1de */ set(h,20,reg(h,20)+UINT64_C(0x1de));break;
        case 0xa8c8104: /* B0FE3EB5 ADRP x21, #0x709d000 */ set(h,21,K(709d000));break;
        case 0xa8c8108: /* 91077EB5 ADD x21, x21, #0x1df */ set(h,21,reg(h,21)+UINT64_C(0x1df));break;
        case 0xa8c810c: /* D0FE3ED6 ADRP x22, #0x70a2000 */ set(h,22,K(70a2000));break;
        case 0xa8c8110: /* 910872D6 ADD x22, x22, #0x21c */ set(h,22,reg(h,22)+UINT64_C(0x21c));break;
        case 0xa8c8114: /* D0FE3ED7 ADRP x23, #0x70a2000 */ set(h,23,K(70a2000));break;
        case 0xa8c8118: /* 910876F7 ADD x23, x23, #0x21d */ set(h,23,reg(h,23)+UINT64_C(0x21d));break;
        case 0xa8c811c: /* D0FE3ED8 ADRP x24, #0x70a2000 */ set(h,24,K(70a2000));break;
        case 0xa8c8120: /* 91087B18 ADD x24, x24, #0x21e */ set(h,24,reg(h,24)+UINT64_C(0x21e));break;
        case 0xa8c8124: /* 52800699 MOV w25, #0x34 */ set(h,25,(uint32_t)(UINT64_C(0x34)));break;
        case 0xa8c8128: /* 72B00019 MOVK w25, #0x8000, lsl #16 */ set(h,25,(uint32_t)(((uint32_t)reg(h,25)&~UINT64_C(0xffff0000))|UINT64_C(0x80000000)));break;
        case 0xa8c812c: /* D0FE3EDA ADRP x26, #0x70a2000 */ set(h,26,K(70a2000));break;
        case 0xa8c8130: /* 91087F5A ADD x26, x26, #0x21f */ set(h,26,reg(h,26)+UINT64_C(0x21f));break;
        case 0xa8c8134: /* AA0D03FC MOV x28, x13 */ set(h,28,reg(h,13));break;
        case 0xa8c8138: /* D0FE3EDB ADRP x27, #0x70a2000 */ set(h,27,K(70a2000));break;
        case 0xa8c813c: /* 9108837B ADD x27, x27, #0x220 */ set(h,27,reg(h,27)+UINT64_C(0x220));break;
        case 0xa8c8140: /* 14000005 B #0xa8c8154 */ next=K(a8c8154);break;
        case 0xa8c8144: /* AA1C03EC MOV x12, x28 */ set(h,12,reg(h,28));break;
        case 0xa8c8148: /* AA0403FC MOV x28, x4 */ set(h,28,reg(h,4));break;
        case 0xa8c814c: /* 7100056B SUBS w11, w11, #1 */ set(h,11,(uint32_t)(subtract(h,(uint32_t)reg(h,11),UINT64_C(0x1),32)));break;
        case 0xa8c8150: /* 54000F40 B.EQ #0xa8c8338 */ if(condition(h,"eq"))next=K(a8c8338);break;
        case 0xa8c8154: /* B940078F LDR w15, [x28, #4] */ set(h,15,(uint32_t)(read_word(h,reg(h,28)+UINT64_C(0x4),4)));break;
        case 0xa8c8158: /* 8B1C01E4 ADD x4, x15, x28 */ set(h,4,reg(h,15)+reg(h,28));break;
        case 0xa8c815c: /* 710021FF CMP w15, #8 */ (void)subtract(h,(uint32_t)reg(h,15),UINT64_C(0x8),32);break;
        case 0xa8c8160: /* FA4E2082 CCMP x4, x14, #2, hs */ if(condition(h,"hs"))(void)subtract(h,reg(h,4),reg(h,14),64);else{h->s.nzcv=UINT64_C(0x2);h->s.nzcv_known=1;}break;
        case 0xa8c8164: /* FA4D9080 CCMP x4, x13, #0, ls */ if(condition(h,"ls"))(void)subtract(h,reg(h,4),reg(h,13),64);else{h->s.nzcv=UINT64_C(0x0);h->s.nzcv_known=1;}break;
        case 0xa8c8168: /* 54001E23 B.LO #0xa8c852c */ if(condition(h,"lo"))next=K(a8c852c);break;
        case 0xa8c816c: /* B940038F LDR w15, [x28] */ set(h,15,(uint32_t)(read_word(h,reg(h,28),4)));break;
        case 0xa8c8170: /* 6B1901FF CMP w15, w25 */ (void)subtract(h,(uint32_t)reg(h,15),(uint32_t)reg(h,25),32);break;
        case 0xa8c8174: /* 54FFFE80 B.EQ #0xa8c8144 */ if(condition(h,"eq"))next=K(a8c8144);break;
        case 0xa8c8178: /* 710065FF CMP w15, #0x19 */ (void)subtract(h,(uint32_t)reg(h,15),UINT64_C(0x19),32);break;
        case 0xa8c817c: /* 54FFFE61 B.NE #0xa8c8148 */ if(condition(h,"ne"))next=K(a8c8148);break;
        case 0xa8c8180: /* 39402385 LDRB w5, [x28, #8] */ set(h,5,(uint32_t)(read_word(h,reg(h,28)+UINT64_C(0x8),1)));break;
        case 0xa8c8184: /* 34000345 CBZ w5, #0xa8c81ec */ if(!(uint32_t)reg(h,5))next=K(a8c81ec);break;
        case 0xa8c8188: /* 71017CBF CMP w5, #0x5f */ (void)subtract(h,(uint32_t)reg(h,5),UINT64_C(0x5f),32);break;
        case 0xa8c818c: /* 54FFFDE1 B.NE #0xa8c8148 */ if(condition(h,"ne"))next=K(a8c8148);break;
        case 0xa8c8190: /* 39402785 LDRB w5, [x28, #9] */ set(h,5,(uint32_t)(read_word(h,reg(h,28)+UINT64_C(0x9),1)));break;
        case 0xa8c8194: /* 340003A5 CBZ w5, #0xa8c8208 */ if(!(uint32_t)reg(h,5))next=K(a8c8208);break;
        case 0xa8c8198: /* 71017CBF CMP w5, #0x5f */ (void)subtract(h,(uint32_t)reg(h,5),UINT64_C(0x5f),32);break;
        case 0xa8c819c: /* 54FFFD61 B.NE #0xa8c8148 */ if(condition(h,"ne"))next=K(a8c8148);break;
        case 0xa8c81a0: /* 39402B86 LDRB w6, [x28, #0xa] */ set(h,6,(uint32_t)(read_word(h,reg(h,28)+UINT64_C(0xa),1)));break;
        case 0xa8c81a4: /* 34000386 CBZ w6, #0xa8c8214 */ if(!(uint32_t)reg(h,6))next=K(a8c8214);break;
        case 0xa8c81a8: /* 710150DF CMP w6, #0x54 */ (void)subtract(h,(uint32_t)reg(h,6),UINT64_C(0x54),32);break;
        case 0xa8c81ac: /* 54000541 B.NE #0xa8c8254 */ if(condition(h,"ne"))next=K(a8c8254);break;
        case 0xa8c81b0: /* 39402F86 LDRB w6, [x28, #0xb] */ set(h,6,(uint32_t)(read_word(h,reg(h,28)+UINT64_C(0xb),1)));break;
        case 0xa8c81b4: /* 34000346 CBZ w6, #0xa8c821c */ if(!(uint32_t)reg(h,6))next=K(a8c821c);break;
        case 0xa8c81b8: /* 710114DF CMP w6, #0x45 */ (void)subtract(h,(uint32_t)reg(h,6),UINT64_C(0x45),32);break;
        case 0xa8c81bc: /* 540004A1 B.NE #0xa8c8250 */ if(condition(h,"ne"))next=K(a8c8250);break;
        case 0xa8c81c0: /* 39403386 LDRB w6, [x28, #0xc] */ set(h,6,(uint32_t)(read_word(h,reg(h,28)+UINT64_C(0xc),1)));break;
        case 0xa8c81c4: /* 34000306 CBZ w6, #0xa8c8224 */ if(!(uint32_t)reg(h,6))next=K(a8c8224);break;
        case 0xa8c81c8: /* 710160DF CMP w6, #0x58 */ (void)subtract(h,(uint32_t)reg(h,6),UINT64_C(0x58),32);break;
        case 0xa8c81cc: /* 54000421 B.NE #0xa8c8250 */ if(condition(h,"ne"))next=K(a8c8250);break;
        case 0xa8c81d0: /* 39403786 LDRB w6, [x28, #0xd] */ set(h,6,(uint32_t)(read_word(h,reg(h,28)+UINT64_C(0xd),1)));break;
        case 0xa8c81d4: /* 340002C6 CBZ w6, #0xa8c822c */ if(!(uint32_t)reg(h,6))next=K(a8c822c);break;
        case 0xa8c81d8: /* 710150DF CMP w6, #0x54 */ (void)subtract(h,(uint32_t)reg(h,6),UINT64_C(0x54),32);break;
        case 0xa8c81dc: /* 540003A1 B.NE #0xa8c8250 */ if(condition(h,"ne"))next=K(a8c8250);break;
        case 0xa8c81e0: /* 39403B86 LDRB w6, [x28, #0xe] */ set(h,6,(uint32_t)(read_word(h,reg(h,28)+UINT64_C(0xe),1)));break;
        case 0xa8c81e4: /* AA1B03EF MOV x15, x27 */ set(h,15,reg(h,27));break;
        case 0xa8c81e8: /* 14000012 B #0xa8c8230 */ next=K(a8c8230);break;
        case 0xa8c81ec: /* AA0703EF MOV x15, x7 */ set(h,15,reg(h,7));break;
        case 0xa8c81f0: /* 394001EF LDRB w15, [x15] */ set(h,15,(uint32_t)(read_word(h,reg(h,15),1)));break;
        case 0xa8c81f4: /* 6B0F00BF CMP w5, w15 */ (void)subtract(h,(uint32_t)reg(h,5),(uint32_t)reg(h,15),32);break;
        case 0xa8c81f8: /* 54FFFA81 B.NE #0xa8c8148 */ if(condition(h,"ne"))next=K(a8c8148);break;
        case 0xa8c81fc: /* F9400F89 LDR x9, [x28, #0x18] */ set(h,9,read_word(h,reg(h,28)+UINT64_C(0x18),8));break;
        case 0xa8c8200: /* F940178A LDR x10, [x28, #0x28] */ set(h,10,read_word(h,reg(h,28)+UINT64_C(0x28),8));break;
        case 0xa8c8204: /* 17FFFFD1 B #0xa8c8148 */ next=K(a8c8148);break;
        case 0xa8c8208: /* AA1003EF MOV x15, x16 */ set(h,15,reg(h,16));break;
        case 0xa8c820c: /* AA0503E6 MOV x6, x5 */ set(h,6,reg(h,5));break;
        case 0xa8c8210: /* 14000008 B #0xa8c8230 */ next=K(a8c8230);break;
        case 0xa8c8214: /* AA1603EF MOV x15, x22 */ set(h,15,reg(h,22));break;
        case 0xa8c8218: /* 14000006 B #0xa8c8230 */ next=K(a8c8230);break;
        case 0xa8c821c: /* AA1703EF MOV x15, x23 */ set(h,15,reg(h,23));break;
        case 0xa8c8220: /* 14000004 B #0xa8c8230 */ next=K(a8c8230);break;
        case 0xa8c8224: /* AA1803EF MOV x15, x24 */ set(h,15,reg(h,24));break;
        case 0xa8c8228: /* 14000002 B #0xa8c8230 */ next=K(a8c8230);break;
        case 0xa8c822c: /* AA1A03EF MOV x15, x26 */ set(h,15,reg(h,26));break;
        case 0xa8c8230: /* 394001EF LDRB w15, [x15] */ set(h,15,(uint32_t)(read_word(h,reg(h,15),1)));break;
        case 0xa8c8234: /* 6B0F00DF CMP w6, w15 */ (void)subtract(h,(uint32_t)reg(h,6),(uint32_t)reg(h,15),32);break;
        case 0xa8c8238: /* 54000061 B.NE #0xa8c8244 */ if(condition(h,"ne"))next=K(a8c8244);break;
        case 0xa8c823c: /* F9400F88 LDR x8, [x28, #0x18] */ set(h,8,read_word(h,reg(h,28)+UINT64_C(0x18),8));break;
        case 0xa8c8240: /* 17FFFFC2 B #0xa8c8148 */ next=K(a8c8148);break;
        case 0xa8c8244: /* 340004C5 CBZ w5, #0xa8c82dc */ if(!(uint32_t)reg(h,5))next=K(a8c82dc);break;
        case 0xa8c8248: /* 71017CBF CMP w5, #0x5f */ (void)subtract(h,(uint32_t)reg(h,5),UINT64_C(0x5f),32);break;
        case 0xa8c824c: /* 54FFF7E1 B.NE #0xa8c8148 */ if(condition(h,"ne"))next=K(a8c8148);break;
        case 0xa8c8250: /* 39402B86 LDRB w6, [x28, #0xa] */ set(h,6,(uint32_t)(read_word(h,reg(h,28)+UINT64_C(0xa),1)));break;
        case 0xa8c8254: /* 34000486 CBZ w6, #0xa8c82e4 */ if(!(uint32_t)reg(h,6))next=K(a8c82e4);break;
        case 0xa8c8258: /* 710130DF CMP w6, #0x4c */ (void)subtract(h,(uint32_t)reg(h,6),UINT64_C(0x4c),32);break;
        case 0xa8c825c: /* 54FFF761 B.NE #0xa8c8148 */ if(condition(h,"ne"))next=K(a8c8148);break;
        case 0xa8c8260: /* 39402F85 LDRB w5, [x28, #0xb] */ set(h,5,(uint32_t)(read_word(h,reg(h,28)+UINT64_C(0xb),1)));break;
        case 0xa8c8264: /* 34000465 CBZ w5, #0xa8c82f0 */ if(!(uint32_t)reg(h,5))next=K(a8c82f0);break;
        case 0xa8c8268: /* 710124BF CMP w5, #0x49 */ (void)subtract(h,(uint32_t)reg(h,5),UINT64_C(0x49),32);break;
        case 0xa8c826c: /* 54FFF6E1 B.NE #0xa8c8148 */ if(condition(h,"ne"))next=K(a8c8148);break;
        case 0xa8c8270: /* 39403385 LDRB w5, [x28, #0xc] */ set(h,5,(uint32_t)(read_word(h,reg(h,28)+UINT64_C(0xc),1)));break;
        case 0xa8c8274: /* 34000425 CBZ w5, #0xa8c82f8 */ if(!(uint32_t)reg(h,5))next=K(a8c82f8);break;
        case 0xa8c8278: /* 710138BF CMP w5, #0x4e */ (void)subtract(h,(uint32_t)reg(h,5),UINT64_C(0x4e),32);break;
        case 0xa8c827c: /* 54FFF661 B.NE #0xa8c8148 */ if(condition(h,"ne"))next=K(a8c8148);break;
        case 0xa8c8280: /* 39403785 LDRB w5, [x28, #0xd] */ set(h,5,(uint32_t)(read_word(h,reg(h,28)+UINT64_C(0xd),1)));break;
        case 0xa8c8284: /* 340003E5 CBZ w5, #0xa8c8300 */ if(!(uint32_t)reg(h,5))next=K(a8c8300);break;
        case 0xa8c8288: /* 71012CBF CMP w5, #0x4b */ (void)subtract(h,(uint32_t)reg(h,5),UINT64_C(0x4b),32);break;
        case 0xa8c828c: /* 54FFF5E1 B.NE #0xa8c8148 */ if(condition(h,"ne"))next=K(a8c8148);break;
        case 0xa8c8290: /* 39403B85 LDRB w5, [x28, #0xe] */ set(h,5,(uint32_t)(read_word(h,reg(h,28)+UINT64_C(0xe),1)));break;
        case 0xa8c8294: /* 340003C5 CBZ w5, #0xa8c830c */ if(!(uint32_t)reg(h,5))next=K(a8c830c);break;
        case 0xa8c8298: /* 710114BF CMP w5, #0x45 */ (void)subtract(h,(uint32_t)reg(h,5),UINT64_C(0x45),32);break;
        case 0xa8c829c: /* 54FFF561 B.NE #0xa8c8148 */ if(condition(h,"ne"))next=K(a8c8148);break;
        case 0xa8c82a0: /* 39403F85 LDRB w5, [x28, #0xf] */ set(h,5,(uint32_t)(read_word(h,reg(h,28)+UINT64_C(0xf),1)));break;
        case 0xa8c82a4: /* 340003A5 CBZ w5, #0xa8c8318 */ if(!(uint32_t)reg(h,5))next=K(a8c8318);break;
        case 0xa8c82a8: /* 710110BF CMP w5, #0x44 */ (void)subtract(h,(uint32_t)reg(h,5),UINT64_C(0x44),32);break;
        case 0xa8c82ac: /* 54FFF4E1 B.NE #0xa8c8148 */ if(condition(h,"ne"))next=K(a8c8148);break;
        case 0xa8c82b0: /* 39404385 LDRB w5, [x28, #0x10] */ set(h,5,(uint32_t)(read_word(h,reg(h,28)+UINT64_C(0x10),1)));break;
        case 0xa8c82b4: /* 34000385 CBZ w5, #0xa8c8324 */ if(!(uint32_t)reg(h,5))next=K(a8c8324);break;
        case 0xa8c82b8: /* 710124BF CMP w5, #0x49 */ (void)subtract(h,(uint32_t)reg(h,5),UINT64_C(0x49),32);break;
        case 0xa8c82bc: /* 54FFF461 B.NE #0xa8c8148 */ if(condition(h,"ne"))next=K(a8c8148);break;
        case 0xa8c82c0: /* 39404785 LDRB w5, [x28, #0x11] */ set(h,5,(uint32_t)(read_word(h,reg(h,28)+UINT64_C(0x11),1)));break;
        case 0xa8c82c4: /* 34000365 CBZ w5, #0xa8c8330 */ if(!(uint32_t)reg(h,5))next=K(a8c8330);break;
        case 0xa8c82c8: /* 710150BF CMP w5, #0x54 */ (void)subtract(h,(uint32_t)reg(h,5),UINT64_C(0x54),32);break;
        case 0xa8c82cc: /* 54FFF3E1 B.NE #0xa8c8148 */ if(condition(h,"ne"))next=K(a8c8148);break;
        case 0xa8c82d0: /* 39404B85 LDRB w5, [x28, #0x12] */ set(h,5,(uint32_t)(read_word(h,reg(h,28)+UINT64_C(0x12),1)));break;
        case 0xa8c82d4: /* AA1503EF MOV x15, x21 */ set(h,15,reg(h,21));break;
        case 0xa8c82d8: /* 17FFFFC6 B #0xa8c81f0 */ next=K(a8c81f0);break;
        case 0xa8c82dc: /* AA1103EF MOV x15, x17 */ set(h,15,reg(h,17));break;
        case 0xa8c82e0: /* 17FFFFC4 B #0xa8c81f0 */ next=K(a8c81f0);break;
        case 0xa8c82e4: /* AA0103EF MOV x15, x1 */ set(h,15,reg(h,1));break;
        case 0xa8c82e8: /* AA0603E5 MOV x5, x6 */ set(h,5,reg(h,6));break;
        case 0xa8c82ec: /* 17FFFFC1 B #0xa8c81f0 */ next=K(a8c81f0);break;
        case 0xa8c82f0: /* AA0203EF MOV x15, x2 */ set(h,15,reg(h,2));break;
        case 0xa8c82f4: /* 17FFFFBF B #0xa8c81f0 */ next=K(a8c81f0);break;
        case 0xa8c82f8: /* AA0303EF MOV x15, x3 */ set(h,15,reg(h,3));break;
        case 0xa8c82fc: /* 17FFFFBD B #0xa8c81f0 */ next=K(a8c81f0);break;
        case 0xa8c8300: /* B0FE3EAF ADRP x15, #0x709d000 */ set(h,15,K(709d000));break;
        case 0xa8c8304: /* 910769EF ADD x15, x15, #0x1da */ set(h,15,reg(h,15)+UINT64_C(0x1da));break;
        case 0xa8c8308: /* 17FFFFBA B #0xa8c81f0 */ next=K(a8c81f0);break;
        case 0xa8c830c: /* B0FE3EAF ADRP x15, #0x709d000 */ set(h,15,K(709d000));break;
        case 0xa8c8310: /* 91076DEF ADD x15, x15, #0x1db */ set(h,15,reg(h,15)+UINT64_C(0x1db));break;
        case 0xa8c8314: /* 17FFFFB7 B #0xa8c81f0 */ next=K(a8c81f0);break;
        case 0xa8c8318: /* B0FE3EAF ADRP x15, #0x709d000 */ set(h,15,K(709d000));break;
        case 0xa8c831c: /* 910771EF ADD x15, x15, #0x1dc */ set(h,15,reg(h,15)+UINT64_C(0x1dc));break;
        case 0xa8c8320: /* 17FFFFB4 B #0xa8c81f0 */ next=K(a8c81f0);break;
        case 0xa8c8324: /* B0FE3EAF ADRP x15, #0x709d000 */ set(h,15,K(709d000));break;
        case 0xa8c8328: /* 910775EF ADD x15, x15, #0x1dd */ set(h,15,reg(h,15)+UINT64_C(0x1dd));break;
        case 0xa8c832c: /* 17FFFFB1 B #0xa8c81f0 */ next=K(a8c81f0);break;
        case 0xa8c8330: /* AA1403EF MOV x15, x20 */ set(h,15,reg(h,20));break;
        case 0xa8c8334: /* 17FFFFAF B #0xa8c81f0 */ next=K(a8c81f0);break;
        case 0xa8c8338: /* B4000FAC CBZ x12, #0xa8c852c */ if(!reg(h,12))next=K(a8c852c);break;
        case 0xa8c833c: /* B940098B LDR w11, [x12, #8] */ set(h,11,(uint32_t)(read_word(h,reg(h,12)+UINT64_C(0x8),4)));break;
        case 0xa8c8340: /* 8B000129 ADD x9, x9, x0 */ set(h,9,reg(h,9)+reg(h,0));break;
        case 0xa8c8344: /* CB080128 SUB x8, x9, x8 */ set(h,8,reg(h,9)-reg(h,8));break;
        case 0xa8c8348: /* CB0A0169 SUB x9, x11, x10 */ set(h,9,reg(h,11)-reg(h,10));break;
        case 0xa8c834c: /* 8B090108 ADD x8, x8, x9 */ set(h,8,reg(h,8)+reg(h,9));break;
        case 0xa8c8350: /* B9400509 LDR w9, [x8, #4] */ set(h,9,(uint32_t)(read_word(h,reg(h,8)+UINT64_C(0x4),4)));break;
        case 0xa8c8354: /* 8B09010A ADD x10, x8, x9 */ set(h,10,reg(h,8)+reg(h,9));break;
        case 0xa8c8358: /* B9400149 LDR w9, [x10] */ set(h,9,(uint32_t)(read_word(h,reg(h,10),4)));break;
        case 0xa8c835c: /* 34000E89 CBZ w9, #0xa8c852c */ if(!(uint32_t)reg(h,9))next=K(a8c852c);break;
        case 0xa8c8360: /* D280000B MOV x11, #0 */ set(h,11,UINT64_C(0x0));break;
        case 0xa8c8364: /* 529FFFEC MOV w12, #0xffff */ set(h,12,(uint32_t)(UINT64_C(0xffff)));break;
        case 0xa8c8368: /* 910063ED ADD x13, sp, #0x18 */ set(h,13,reg(h,31)+UINT64_C(0x18));break;
        case 0xa8c836c: /* 5280002E MOV w14, #1 */ set(h,14,(uint32_t)(UINT64_C(0x1)));break;
        case 0xa8c8370: /* 5280016F MOV w15, #0xb */ set(h,15,(uint32_t)(UINT64_C(0xb)));break;
        case 0xa8c8374: /* 52800101 MOV w1, #8 */ set(h,1,(uint32_t)(UINT64_C(0x8)));break;
        case 0xa8c8378: /* 8B0B0948 ADD x8, x10, x11, lsl #2 */ set(h,8,reg(h,10)+(reg(h,11)<<2));break;
        case 0xa8c837c: /* B9400508 LDR w8, [x8, #4] */ set(h,8,(uint32_t)(read_word(h,reg(h,8)+UINT64_C(0x4),4)));break;
        case 0xa8c8380: /* 34000CE8 CBZ w8, #0xa8c851c */ if(!(uint32_t)reg(h,8))next=K(a8c851c);break;
        case 0xa8c8384: /* 8B080142 ADD x2, x10, x8 */ set(h,2,reg(h,10)+reg(h,8));break;
        case 0xa8c8388: /* 79402850 LDRH w16, [x2, #0x14] */ set(h,16,(uint32_t)(read_word(h,reg(h,2)+UINT64_C(0x14),2)));break;
        case 0xa8c838c: /* 34000C70 CBZ w16, #0xa8c8518 */ if(!(uint32_t)reg(h,16))next=K(a8c8518);break;
        case 0xa8c8390: /* D2800003 MOV x3, #0 */ set(h,3,UINT64_C(0x0));break;
        case 0xa8c8394: /* 8B030448 ADD x8, x2, x3, lsl #1 */ set(h,8,reg(h,2)+(reg(h,3)<<1));break;
        case 0xa8c8398: /* 79402D08 LDRH w8, [x8, #0x16] */ set(h,8,(uint32_t)(read_word(h,reg(h,8)+UINT64_C(0x16),2)));break;
        case 0xa8c839c: /* EB0C011F CMP x8, x12 */ (void)subtract(h,reg(h,8),reg(h,12),64);break;
        case 0xa8c83a0: /* 54000AE0 B.EQ #0xa8c84fc */ if(condition(h,"eq"))next=K(a8c84fc);break;
        case 0xa8c83a4: /* 37780C48 TBNZ w8, #0xf, #0xa8c852c */ if(!!((uint32_t)reg(h,8)&BIT(15)))next=K(a8c852c);break;
        case 0xa8c83a8: /* F9400449 LDR x9, [x2, #8] */ set(h,9,read_word(h,reg(h,2)+UINT64_C(0x8),8));break;
        case 0xa8c83ac: /* 79400850 LDRH w16, [x2, #4] */ set(h,16,(uint32_t)(read_word(h,reg(h,2)+UINT64_C(0x4),2)));break;
        case 0xa8c83b0: /* 1B107C70 MUL w16, w3, w16 */ set(h,16,(uint32_t)((uint32_t)reg(h,3)*(uint32_t)reg(h,16)));break;
        case 0xa8c83b4: /* 8B080008 ADD x8, x0, x8 */ set(h,8,reg(h,0)+reg(h,8));break;
        case 0xa8c83b8: /* 8B090108 ADD x8, x8, x9 */ set(h,8,reg(h,8)+reg(h,9));break;
        case 0xa8c83bc: /* 8B100104 ADD x4, x8, x16 */ set(h,4,reg(h,8)+reg(h,16));break;
        case 0xa8c83c0: /* 79400C49 LDRH w9, [x2, #6] */ set(h,9,(uint32_t)(read_word(h,reg(h,2)+UINT64_C(0x6),2)));break;
        case 0xa8c83c4: /* 14000005 B #0xa8c83d8 */ next=K(a8c83d8);break;
        case 0xa8c83c8: /* 52800010 MOV w16, #0 */ set(h,16,(uint32_t)(UINT64_C(0x0)));break;
        case 0xa8c83cc: /* 52800028 MOV w8, #1 */ set(h,8,(uint32_t)(UINT64_C(0x1)));break;
        case 0xa8c83d0: /* 2A080210 ORR w16, w16, w8 */ set(h,16,(uint32_t)((uint32_t)reg(h,16)|(uint32_t)reg(h,8)));break;
        case 0xa8c83d4: /* 35000910 CBNZ w16, #0xa8c84f4 */ if((uint32_t)reg(h,16))next=K(a8c84f4);break;
        case 0xa8c83d8: /* 12003D28 AND w8, w9, #0xffff */ set(h,8,(uint32_t)((uint32_t)reg(h,9)&UINT64_C(0xffff)));break;
        case 0xa8c83dc: /* 71002D1F CMP w8, #0xb */ (void)subtract(h,(uint32_t)reg(h,8),UINT64_C(0xb),32);break;
        case 0xa8c83e0: /* 7A481904 CCMP w8, #8, #4, ne */ if(condition(h,"ne"))(void)subtract(h,(uint32_t)reg(h,8),UINT64_C(0x8),32);else{h->s.nzcv=UINT64_C(0x4);h->s.nzcv_known=1;}break;
        case 0xa8c83e4: /* 54FFFF21 B.NE #0xa8c83c8 */ if(condition(h,"ne"))next=K(a8c83c8);break;
        case 0xa8c83e8: /* F9400085 LDR x5, [x4] */ set(h,5,read_word(h,reg(h,4),8));break;
        case 0xa8c83ec: /* D35E7CA8 UBFX x8, x5, #0x1e, #2 */ set(h,8,(reg(h,5)>>0x1e)&UINT64_C(0x3));break;
        case 0xa8c83f0: /* F86879A8 LDR x8, [x13, x8, lsl #3] */ set(h,8,read_word(h,reg(h,13)+(reg(h,8)<<3),8));break;
        case 0xa8c83f4: /* B4FFFEA8 CBZ x8, #0xa8c83c8 */ if(!reg(h,8))next=K(a8c83c8);break;
        case 0xa8c83f8: /* 924074A9 AND x9, x5, #0x3fffffff */ set(h,9,reg(h,5)&UINT64_C(0x3fffffff));break;
        case 0xa8c83fc: /* 8B080128 ADD x8, x9, x8 */ set(h,8,reg(h,9)+reg(h,8));break;
        case 0xa8c8400: /* B6F804C5 TBZ x5, #0x3f, #0xa8c8498 */ if(!(reg(h,5)&BIT(63)))next=K(a8c8498);break;
        case 0xa8c8404: /* D360BCA9 UBFX x9, x5, #0x20, #0x10 */ set(h,9,(reg(h,5)>>0x20)&UINT64_C(0xffff));break;
        case 0xa8c8408: /* AA0403F0 MOV x16, x4 */ set(h,16,reg(h,4));break;
        case 0xa8c840c: /* B3503D30 BFI x16, x9, #0x30, #0x10 */ set(h,16,(reg(h,16)&~UINT64_C(0xffff000000000000))|((reg(h,9)<<48)&UINT64_C(0xffff000000000000)));break;
        case 0xa8c8410: /* F100013F CMP x9, #0 */ (void)subtract(h,reg(h,9),UINT64_C(0x0),64);break;
        case 0xa8c8414: /* 9A900090 CSEL x16, x4, x16, eq */ set(h,16,condition(h,"eq")?reg(h,4):reg(h,16));break;
        case 0xa8c8418: /* F25000BF TST x5, #0x1000000000000 */ logical_flags(h,reg(h,5)&UINT64_C(0x1000000000000));break;
        case 0xa8c841c: /* 9A900129 CSEL x9, x9, x16, eq */ set(h,9,condition(h,"eq")?reg(h,9):reg(h,16));break;
        case 0xa8c8420: /* D371C8B0 UBFX x16, x5, #0x31, #2 */ set(h,16,(reg(h,5)>>0x31)&UINT64_C(0x3));break;
        case 0xa8c8424: /* 2A1003F0 MOV w16, w16 */ set(h,16,(uint32_t)((uint32_t)reg(h,16)));break;
        case 0xa8c8428: /* F1000E1F CMP x16, #3 */ (void)subtract(h,reg(h,16),UINT64_C(0x3),64);break;
        case 0xa8c842c: /* 9A9F9210 CSEL x16, x16, xzr, ls */ set(h,16,condition(h,"ls")?reg(h,16):0);break;
        case 0xa8c8430: /* 90000011 ADRP x17, #0xa8c8000 */ set(h,17,K(a8c8000));break;
        case 0xa8c8434: /* 91184231 ADD x17, x17, #0x610 */ set(h,17,reg(h,17)+UINT64_C(0x610));break;
        case 0xa8c8438: /* B8B07A30 LDRSW x16, [x17, x16, lsl #2] */ set(h,16,(U)(int64_t)(int32_t)read_word(h,reg(h,17)+(reg(h,16)<<2),4));break;
        case 0xa8c843c: /* 10000011 ADR x17, #0xa8c843c */ set(h,17,K(a8c843c));break;
        case 0xa8c8440: /* 8B100230 ADD x16, x17, x16 */ set(h,16,reg(h,17)+reg(h,16));break;
        case 0xa8c8444: /* D61F0200 BR x16 */ next=reg(h,16);break;
        case 0xa8c8448: /* D503249F BTI j */ break;
        case 0xa8c844c: /* AA0803F1 MOV x17, x8 */ set(h,17,reg(h,8));break;
        case 0xa8c8450: /* AA0903F0 MOV x16, x9 */ set(h,16,reg(h,9));break;
        case 0xa8c8454: /* D503211F PACIA1716  */ sign_pointer(h,21,UINT64_C(0xd503211f));break;
        case 0xa8c8458: /* 1400000F B #0xa8c8494 */ next=K(a8c8494);break;
        case 0xa8c845c: /* D503249F BTI j */ break;
        case 0xa8c8460: /* AA0803F1 MOV x17, x8 */ set(h,17,reg(h,8));break;
        case 0xa8c8464: /* AA0903F0 MOV x16, x9 */ set(h,16,reg(h,9));break;
        case 0xa8c8468: /* D503215F PACIB1716  */ sign_pointer(h,22,UINT64_C(0xd503215f));break;
        case 0xa8c846c: /* 1400000A B #0xa8c8494 */ next=K(a8c8494);break;
        case 0xa8c8470: /* D503249F BTI j */ break;
        case 0xa8c8474: /* AA0803F1 MOV x17, x8 */ set(h,17,reg(h,8));break;
        case 0xa8c8478: /* AA0903F0 MOV x16, x9 */ set(h,16,reg(h,9));break;
        case 0xa8c847c: /* DAC10A11 PACDA x17, x16 */ sign_pointer(h,31,UINT64_C(0xdac10a11));break;
        case 0xa8c8480: /* 14000005 B #0xa8c8494 */ next=K(a8c8494);break;
        case 0xa8c8484: /* D503249F BTI j */ break;
        case 0xa8c8488: /* AA0803F1 MOV x17, x8 */ set(h,17,reg(h,8));break;
        case 0xa8c848c: /* AA0903F0 MOV x16, x9 */ set(h,16,reg(h,9));break;
        case 0xa8c8490: /* DAC10E11 PACDB x17, x16 */ sign_pointer(h,32,UINT64_C(0xdac10e11));break;
        case 0xa8c8494: /* AA1103E8 MOV x8, x17 */ set(h,8,reg(h,17));break;
        case 0xa8c8498: /* F9000088 STR x8, [x4] */ write_word(h,reg(h,4),reg(h,8));break;
        /* Bounded continuations follow the remaining chains on the same
         * Bus. The original entry above still stops before this LDRH. */
        case 0xa8c849c: /* 79400C49 LDRH w9, [x2, #6] */ set(h,9,read_word(h,reg(h,2)+6,2));break;
        case 0xa8c84a0: /* 71002D3F CMP w9, #0xb */ (void)subtract(h,(uint32_t)reg(h,9),0xb,32);break;
        case 0xa8c84a4: /* 54000160 B.EQ #0xa8c84d0 */ if(equal(h))next=K(a8c84d0);break;
        case 0xa8c84a8: /* 7100213F CMP w9, #8 */ (void)subtract(h,(uint32_t)reg(h,9),8,32);break;
        case 0xa8c84ac: /* 54FFF8E1 B.NE #0xa8c83c8 */ if(!equal(h))next=K(a8c83c8);break;
        case 0xa8c84b0: /* D373F8A8 UBFX x8, x5, #0x33, #0xc */ set(h,8,(reg(h,5)>>51)&0xfff);break;
        case 0xa8c84b4: /* 531E7509 LSL w9, w8, #2 */ set(h,9,(uint32_t)((uint32_t)reg(h,8)<<2));break;
        case 0xa8c84b8: /* 8B040130 ADD x16, x9, x4 */ set(h,16,reg(h,9)+reg(h,4));break;
        case 0xa8c84bc: /* 7100011F CMP w8, #0 */ (void)subtract(h,(uint32_t)reg(h,8),0,32);break;
        case 0xa8c84c0: /* 1A810029 CSEL w9, w1, w1, eq */ set(h,9,(uint32_t)reg(h,1));break;
        case 0xa8c84c4: /* 1A9F03E8 CSEL w8, wzr, wzr, eq */ set(h,8,0);break;
        case 0xa8c84c8: /* 9A900084 CSEL x4, x4, x16, eq */ set(h,4,equal(h)?reg(h,4):reg(h,16));break;
        case 0xa8c84cc: /* 14000007 B #0xa8c84e8 */ next=K(a8c84e8);break;
        case 0xa8c84d0: /* D373F8A8 UBFX x8, x5, #0x33, #0xc */ set(h,8,(reg(h,5)>>51)&0xfff);break;
        case 0xa8c84d4: /* 8B040109 ADD x9, x8, x4 */ set(h,9,reg(h,8)+reg(h,4));break;
        case 0xa8c84d8: /* F100011F CMP x8, #0 */ (void)subtract(h,reg(h,8),0,64);break;
        case 0xa8c84dc: /* 9A890084 CSEL x4, x4, x9, eq */ set(h,4,equal(h)?reg(h,4):reg(h,9));break;
        case 0xa8c84e0: /* 1A8F01E9 CSEL w9, w15, w15, eq */ set(h,9,(uint32_t)reg(h,15));break;
        case 0xa8c84e4: /* 1A9F03E8 CSEL w8, wzr, wzr, eq */ set(h,8,0);break;
        case 0xa8c84e8: /* 1A9F01D0 CSEL w16, w14, wzr, eq */ set(h,16,equal(h)?(uint32_t)reg(h,14):0);break;
        case 0xa8c84ec: /* 2A080210 ORR w16, w16, w8 */ set(h,16,(uint32_t)reg(h,16)|(uint32_t)reg(h,8));break;
        case 0xa8c84f0: /* 34FFF750 CBZ w16, #0xa8c83d8 */ if(!(uint32_t)reg(h,16))next=K(a8c83d8);break;
        case 0xa8c84f4: /* 79402850 LDRH w16, [x2, #0x14] */ set(h,16,read_word(h,reg(h,2)+0x14,2));break;
        case 0xa8c84f8: /* 14000002 B #0xa8c8500 */ next=K(a8c8500);break;
        case 0xa8c84fc: /* 52800008 MOV w8, #0 */ set(h,8,0);break;
        case 0xa8c8500: /* 91000463 ADD x3, x3, #1 */ set(h,3,reg(h,3)+1);break;
        case 0xa8c8504: /* EB30207F CMP x3, w16, uxth */ (void)subtract(h,reg(h,3),reg(h,16)&0xffff,64);break;
        case 0xa8c8508: /* 54000042 B.HS #0xa8c8510 */ if(condition(h,"hs"))next=K(a8c8510);break;
        case 0xa8c850c: /* 34FFF448 CBZ w8, #0xa8c8394 */ if(!(uint32_t)reg(h,8))next=K(a8c8394);break;
        case 0xa8c8510: /* B9400149 LDR w9, [x10] */ set(h,9,read_word(h,reg(h,10),4));break;
        case 0xa8c8514: /* 14000002 B #0xa8c851c */ next=K(a8c851c);break;
        case 0xa8c8518: /* 52800008 MOV w8, #0 */ set(h,8,0);break;
        case 0xa8c851c: /* 9100056B ADD x11, x11, #1 */ set(h,11,reg(h,11)+1);break;
        case 0xa8c8520: /* EB09017F CMP x11, x9 */ (void)subtract(h,reg(h,11),reg(h,9),64);break;
        case 0xa8c8524: /* 54000042 B.HS #0xa8c852c */ if(condition(h,"hs"))next=K(a8c852c);break;
        case 0xa8c8528: /* 34FFF288 CBZ w8, #0xa8c8378 */ if(!(uint32_t)reg(h,8))next=K(a8c8378);break;
        case 0xa8c852c: /* B0FE9068 ADRP x8, #0x7ad5000 */ set(h,8,K(7ad5000));break;
        case 0xa8c8530: /* F9020100 STR x0, [x8, #0x400] */ write_word(h,reg(h,8)+0x400,reg(h,0));break;
        case 0xa8c8534: /* B0FE9068 ADRP x8, #0x7ad5000 */ set(h,8,K(7ad5000));break;
        case 0xa8c8538: /* F9021113 STR x19, [x8, #0x420] */ write_word(h,reg(h,8)+0x420,reg(h,19));break;
        case 0xa8c853c: /* B9401008 LDR w8, [x0, #0x10] */ set(h,8,read_word(h,reg(h,0)+0x10,4));break;
        case 0xa8c8540: /* 34000248 CBZ w8, #0xa8c8588 */ if(!(uint32_t)reg(h,8))next=K(a8c8588);break;
        case 0xa8c8544: /* 9297FBE9 MOV x9, #-0xbfe0 */ set(h,9,UINT64_C(0xffffffffffff4020));break;
        case 0xa8c8548: /* F2A0E009 MOVK x9, #0x700, lsl #16 */
            set(h,9,(reg(h,9)&~UINT64_C(0xffff0000))|UINT64_C(0x07000000));break;
        case 0xa8c854c: /* F2DFC009 MOVK x9, #0xfe00, lsl #32 */
            set(h,9,(reg(h,9)&~UINT64_C(0xffff00000000))|UINT64_C(0xfe0000000000));break;
        case 0xa8c8550: /* 8B09026A ADD x10, x19, x9 */ set(h,10,reg(h,19)+reg(h,9));break;
        case 0xa8c8554: /* 92800009 MOV x9, #-1 */ set(h,9,UINT64_MAX);break;
        case 0xa8c8558: /* 14000005 B #0xa8c856c */ next=K(a8c856c);break;
        case 0xa8c855c: /* B940054B LDR w11, [x10, #4] */ set(h,11,read_word(h,reg(h,10)+4,4));break;
        case 0xa8c8560: /* 8B0B014A ADD x10, x10, x11 */ set(h,10,reg(h,10)+reg(h,11));break;
        case 0xa8c8564: /* 71000508 SUBS w8, w8, #1 */ set(h,8,subtract(h,reg(h,8),1,32));break;
        case 0xa8c8568: /* 54000120 B.EQ #0xa8c858c */ if(equal(h))next=K(a8c858c);break;
        case 0xa8c856c: /* B940014B LDR w11, [x10] */ set(h,11,read_word(h,reg(h,10),4));break;
        case 0xa8c8570: /* 7100657F CMP w11, #0x19 */ (void)subtract(h,reg(h,11),0x19,32);break;
        case 0xa8c8574: /* 54FFFF41 B.NE #0xa8c855c */ if(!equal(h))next=K(a8c855c);break;
        case 0xa8c8578: /* F9400D4B LDR x11, [x10, #0x18] */ set(h,11,read_word(h,reg(h,10)+0x18,8));break;
        case 0xa8c857c: /* EB09017F CMP x11, x9 */ (void)subtract(h,reg(h,11),reg(h,9),64);break;
        case 0xa8c8580: /* 9A893169 CSEL x9, x11, x9, lo */ set(h,9,condition(h,"lo")?reg(h,11):reg(h,9));break;
        case 0xa8c8584: /* 17FFFFF6 B #0xa8c855c */ next=K(a8c855c);break;
        case 0xa8c8588: /* 92800009 MOV x9, #-1 */ set(h,9,UINT64_MAX);break;
        case 0xa8c858c: /* 8B130128 ADD x8, x9, x19 */ set(h,8,reg(h,9)+reg(h,19));break;
        case 0xa8c8590: /* B0FE9069 ADRP x9, #0x7ad5000 */ set(h,9,K(7ad5000));break;
        case 0xa8c8594: /* F9022128 STR x8, [x9, #0x440] */ write_word(h,reg(h,9)+0x440,reg(h,8));break;
        case 0xa8c8598: { /* A9007FFF STP xzr, xzr, [sp] */
            U address=reg(h,31);write_word(h,address,0);write_word(h,address+8,0);break;
        }
        case 0xa8c859c: /* 90FE8883 ADRP x3, #0x79d8000 */ set(h,3,K(79d8000));break;
        case 0xa8c85a0: /* 91258063 ADD x3, x3, #0x960 */ set(h,3,reg(h,3)+0x960);break;
        case 0xa8c85a4: /* 90FE8884 ADRP x4, #0x79d8000 */ set(h,4,K(79d8000));break;
        case 0xa8c85a8: /* 9125A084 ADD x4, x4, #0x968 */ set(h,4,reg(h,4)+0x968);break;
        case 0xa8c85ac: /* 90FE8885 ADRP x5, #0x79d8000 */ set(h,5,K(79d8000));break;
        case 0xa8c85b0: /* 9125C0A5 ADD x5, x5, #0x970 */ set(h,5,reg(h,5)+0x970);break;
        case 0xa8c85b4: /* 90FE8886 ADRP x6, #0x79d8000 */ set(h,6,K(79d8000));break;
        case 0xa8c85b8: /* 9125E0C6 ADD x6, x6, #0x978 */ set(h,6,reg(h,6)+0x978);break;
        case 0xa8c85bc: /* AA1303E1 MOV x1, x19 */ set(h,1,reg(h,19));break;
        case 0xa8c85c0: /* 52800002 MOV w2, #0 */ set(h,2,0);break;
        case 0xa8c85c4: /* D2800007 MOV x7, #0 */ set(h,7,0);break;
        case 0xa8c85c8: /* 940000AE BL #0xa8c8880 */ pending_call(h,K(a8c8880));break;
        case 0xa8c85cc: /* B0FE9068 ADRP x8, #0x7ad5000 */ set(h,8,K(7ad5000));break;
        case 0xa8c85d0: /* F9024113 STR x19, [x8, #0x480] */ write_word(h,reg(h,8)+0x480,reg(h,19));break;
        case 0xa8c85d4: /* F9401FE8 LDR x8, [sp, #0x38] */ set(h,8,read_word(h,reg(h,31)+0x38,8));break;
        case 0xa8c85d8: /* B0001429 ADRP x9, #0xab4d000 */ set(h,9,K(ab4d000));break;
        case 0xa8c85dc: /* 91000129 ADD x9, x9, #0 */ set(h,9,reg(h,9));break;
        case 0xa8c85e0: /* F9400129 LDR x9, [x9] */ set(h,9,read_word(h,reg(h,9),8));break;
        case 0xa8c85e4: /* EB08013F CMP x9, x8 */ (void)subtract(h,reg(h,9),reg(h,8),64);break;
        case 0xa8c85e8: /* 54000121 B.NE #0xa8c860c */ if(!equal(h))next=K(a8c860c);break;
        case 0xa8c85ec: /* A9497BFD LDP x29, x30, [sp, #0x90] */ restore(h,0x90,29,30);break;
        case 0xa8c85f0: /* A9484FF4 LDP x20, x19, [sp, #0x80] */ restore(h,0x80,20,19);break;
        case 0xa8c85f4: /* A94757F6 LDP x22, x21, [sp, #0x70] */ restore(h,0x70,22,21);break;
        case 0xa8c85f8: /* A9465FF8 LDP x24, x23, [sp, #0x60] */ restore(h,0x60,24,23);break;
        case 0xa8c85fc: /* A94567FA LDP x26, x25, [sp, #0x50] */ restore(h,0x50,26,25);break;
        case 0xa8c8600: /* A9446FFC LDP x28, x27, [sp, #0x40] */ restore(h,0x40,28,27);break;
        case 0xa8c8604: /* 910283FF ADD sp, sp, #0xa0 */ set(h,31,reg(h,31)+0xa0);break;
        case 0xa8c8608: { /* D65F0FFF RETAB */
            U lr=reg(h,30),target=reg(h,31);h->r->actions++;
            if(!h->bus->action||!h->bus->action(h->bus->opaque,18,h->pc,lr,&target))
                halt(h,3,UINT64_C(0xd65f0fff),0);
            h->steps++;h->pc=target;h->r->returned=1;halt(h,0,0,0);break;
        }
        case 0xa8c860c: /* 975BFF18 BL #0x7fc826c */ pending_call(h,K(7fc826c));break;
        default:halt(h,4,h->pc,0);
        }
        h->steps++;h->pc=next;
    }
}
int vm_sptm_xnu_slide_reference(const mapper_bus *bus,U base,U entry,
    const sptm_boot_allocate_state *input,sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out) {
    if(!bus||!input||!result||!out)return 1;
    memset(result,0,sizeof(*result));
    Context h={.bus=bus,.s=*input,.r=result,.base=base,.pc=entry};
    execute(&h);*out=h.s;result->value=h.s.x[0];
    return (int)result->status;
}
static int bounded_reference(const mapper_bus *bus,U base,U entry,
    const sptm_boot_allocate_state *input,U limit,unsigned have_saved,U saved_known,
    sptm_io_ranges_result *result,sptm_boot_allocate_state *out,U *steps) {
    if(!bus||!input||!result||!out||!steps)return 1;
    memset(result,0,sizeof(*result));*steps=0;
    Context h={.bus=bus,.s=*input,.r=result,.base=base,.pc=entry,
        .bounded=1,.step_limit=limit,.saved_known=saved_known,
        .saved_known_supplied=have_saved};
    /* Starting at the real prologue also provides its own caller tags. */
    if(entry==base+UINT64_C(0xa8c8010)) {
        h.saved_known=input->known_mask;h.saved_known_supplied=1;
    }
    execute(&h);*out=h.s;*steps=h.steps;result->value=h.s.x[0];
    return (int)result->status;
}
int vm_sptm_xnu_slide_bounded_reference(const mapper_bus *bus,U base,U entry,
    const sptm_boot_allocate_state *input,U limit,sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out,U *steps) {
    return bounded_reference(bus,base,entry,input,limit,0,0,result,out,steps);
}
int vm_sptm_xnu_slide_bounded_with_saved_known_reference(const mapper_bus *bus,
    U base,U entry,const sptm_boot_allocate_state *input,U limit,U saved_known,
    sptm_io_ranges_result *result,sptm_boot_allocate_state *out,U *steps) {
    return bounded_reference(bus,base,entry,input,limit,1,saved_known,result,out,steps);
}
