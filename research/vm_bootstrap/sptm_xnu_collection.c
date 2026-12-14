/* Same-KC21G93 live collection address adjustment.
 * Source: osfmk/mach/dyld_kernel_fixups.h,
 * kernel_collection_adjust_fileset_entry_addrs / kernel_collection_adjust_mh_addrs.
 * Each case binds its actual KC word; no legacy profile7 state is used. */
#include "sptm_xnu_collection.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    sptm_boot_allocate_state s;
    sptm_xnu_collection_context caller;
    sptm_io_ranges_result *r;
    U base,pc,steps,step_limit;
    jmp_buf fault;
} Context;
#define K(off) (h->base+UINT64_C(0x##off))
#define BIT(n) (UINT64_C(1)<<(n))
static void halt(Context *h,unsigned status,U missing,U width) {
    h->r->status=status;h->r->stop=h->pc;
    h->r->missing=missing;h->r->width=width;
    longjmp(h->fault,1);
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
static void move(Context *h,unsigned to,unsigned from) {
    h->s.x[to]=h->s.x[from];
    h->s.known_mask=(h->s.known_mask&~BIT(to))|
        ((h->s.known_mask&BIT(from))?BIT(to):0);
}
static U read_word(Context *h,U address,unsigned width) {
    U value=0;
    if(!h->bus->read||!h->bus->read(h->bus->opaque,h->pc,address,width,&value))
        halt(h,1,address,width);
    h->r->reads++;
    return width==1?(uint8_t)value:width==4?(uint32_t)value:value;
}
static void write_word(Context *h,U address,U value) {
    if(!h->bus->write||!h->bus->write(h->bus->opaque,h->pc,address,8,value))
        halt(h,2,address,8);
    h->r->writes++;
}
static void spill(Context *h,U offset,unsigned a,unsigned b) {
    U address=reg(h,31)+offset;
    write_word(h,address,h->s.x[a]);write_word(h,address+8,h->s.x[b]);
}
static void restore(Context *h,U offset,unsigned a,unsigned b,unsigned child) {
    if(child?!h->caller.child_active:!h->caller.outer_active)halt(h,5,33,0);
    U address=reg(h,31)+offset;
    U first=read_word(h,address,8),second=read_word(h,address+8,8);
    U known=child?h->caller.child_known_mask:h->caller.outer_known_mask;
    h->s.x[a]=first;h->s.x[b]=second;
    U mask=BIT(a)|BIT(b);
    h->s.known_mask=(h->s.known_mask&~mask)|(known&mask);
}
static void outer_argument(Context *h,U offset,unsigned to,unsigned from) {
    if(!h->caller.outer_active)halt(h,5,33,0);
    h->s.x[to]=read_word(h,reg(h,31)+offset,8);
    h->s.known_mask=(h->s.known_mask&~BIT(to))|
        ((h->caller.outer_known_mask&BIT(from))?BIT(to):0);
}
static void outer_arguments(Context *h,U offset,unsigned a,unsigned b,unsigned from_a,unsigned from_b) {
    if(!h->caller.outer_active)halt(h,5,33,0);
    U address=reg(h,31)+offset;
    U first=read_word(h,address,8),second=read_word(h,address+8,8);
    h->s.x[a]=first;h->s.x[b]=second;
    U known=h->caller.outer_known_mask,mask=BIT(a)|BIT(b);
    h->s.known_mask=(h->s.known_mask&~mask)|
        ((known&BIT(from_a))?BIT(a):0)|((known&BIT(from_b))?BIT(b):0);
}
static U subtract(Context *h,U a,U b,unsigned bits) {
    U mask=bits==32?UINT64_C(0xffffffff):UINT64_MAX;
    a&=mask;b&=mask;U value=(a-b)&mask;
    h->s.nzcv=((value>>(bits-1))<<3)|(!value?4:0)|(a>=b?2:0)|
        (((a^b)&(a^value))>>(bits-1)&1);
    h->s.nzcv_known=1;return value;
}
static unsigned condition(Context *h,const char *name) {
    if(!h->s.nzcv_known)halt(h,5,32,0);
    unsigned z=!!(h->s.nzcv&4),c=!!(h->s.nzcv&2);
    if(name[0]=='e')return z;
    if(name[0]=='n')return !z;
    if(name[0]=='h')return name[1]=='i'?c&&!z:c;
    return name[1]=='o'?!c:!c||z;
}
static void logical_flags(Context *h,U value,unsigned bits) {
    if(bits==32)value=(uint32_t)value;
    h->s.nzcv=((value>>(bits-1))<<3)|(!value?4:0);h->s.nzcv_known=1;
}
static U action(Context *h,unsigned kind,U word,U operand,U modifier) {
    U value=modifier;h->r->actions++;
    if(!h->bus->action||!h->bus->action(h->bus->opaque,kind,h->pc,operand,&value))
        halt(h,3,word,0);
    return value;
}
static void finish(Context *h,U target,unsigned status) {
    h->steps++;h->pc=target;h->r->returned=!status;
    halt(h,status,status?target:0,0);
}
static void execute(Context *h) {
    if(setjmp(h->fault))return;
    for(;;){
        if(h->steps>=h->step_limit)halt(h,6,0,0);
        U next=h->pc+4;
        switch(h->pc-h->base){
        case 0xa8c8620: /* D503245F BTI c */ break;
        case 0xa8c8624: /* A9BF4FF4 STP x20, x19, [sp, #-0x10]! */ {U address=reg(h,31)-0x10;write_word(h,address,h->s.x[20]);write_word(h,address+8,h->s.x[19]);set(h,31,address);break;}
        case 0xa8c8628: /* B9401008 LDR w8, [x0, #0x10] */ set(h,8,(uint32_t)(read_word(h,reg(h,0)+UINT64_C(0x10),4)));break;
        case 0xa8c862c: /* 34001268 CBZ w8, #0xa8c8878 */ if(!(uint32_t)reg(h,8))next=K(a8c8878);break;
        case 0xa8c8630: /* 52800009 MOV w9, #0 */ set(h,9,(uint32_t)(UINT64_C(0x0)));break;
        case 0xa8c8634: /* D2800008 MOV x8, #0 */ set(h,8,UINT64_C(0x0));break;
        case 0xa8c8638: /* D2800005 MOV x5, #0 */ set(h,5,UINT64_C(0x0));break;
        case 0xa8c863c: /* 9100800A ADD x10, x0, #0x20 */ set(h,10,reg(h,0)+UINT64_C(0x20));break;
        case 0xa8c8640: /* B0FE3EAB ADRP x11, #0x709d000 */ set(h,11,K(709d000));break;
        case 0xa8c8644: /* 9107556B ADD x11, x11, #0x1d5 */ set(h,11,reg(h,11)+UINT64_C(0x1d5));break;
        case 0xa8c8648: /* B0FE3EAC ADRP x12, #0x709d000 */ set(h,12,K(709d000));break;
        case 0xa8c864c: /* 9107598C ADD x12, x12, #0x1d6 */ set(h,12,reg(h,12)+UINT64_C(0x1d6));break;
        case 0xa8c8650: /* B0FE3EAD ADRP x13, #0x709d000 */ set(h,13,K(709d000));break;
        case 0xa8c8654: /* 91075DAD ADD x13, x13, #0x1d7 */ set(h,13,reg(h,13)+UINT64_C(0x1d7));break;
        case 0xa8c8658: /* B0FE3EAE ADRP x14, #0x709d000 */ set(h,14,K(709d000));break;
        case 0xa8c865c: /* 910761CE ADD x14, x14, #0x1d8 */ set(h,14,reg(h,14)+UINT64_C(0x1d8));break;
        case 0xa8c8660: /* B0FE3EAF ADRP x15, #0x709d000 */ set(h,15,K(709d000));break;
        case 0xa8c8664: /* 910765EF ADD x15, x15, #0x1d9 */ set(h,15,reg(h,15)+UINT64_C(0x1d9));break;
        case 0xa8c8668: /* B0FE3EB0 ADRP x16, #0x709d000 */ set(h,16,K(709d000));break;
        case 0xa8c866c: /* 91076A10 ADD x16, x16, #0x1da */ set(h,16,reg(h,16)+UINT64_C(0x1da));break;
        case 0xa8c8670: /* B0FE3EB1 ADRP x17, #0x709d000 */ set(h,17,K(709d000));break;
        case 0xa8c8674: /* 91076E31 ADD x17, x17, #0x1db */ set(h,17,reg(h,17)+UINT64_C(0x1db));break;
        case 0xa8c8678: /* B0FE3EA2 ADRP x2, #0x709d000 */ set(h,2,K(709d000));break;
        case 0xa8c867c: /* 91077042 ADD x2, x2, #0x1dc */ set(h,2,reg(h,2)+UINT64_C(0x1dc));break;
        case 0xa8c8680: /* B0FE3EA3 ADRP x3, #0x709d000 */ set(h,3,K(709d000));break;
        case 0xa8c8684: /* 91077463 ADD x3, x3, #0x1dd */ set(h,3,reg(h,3)+UINT64_C(0x1dd));break;
        case 0xa8c8688: /* B0FE3EA4 ADRP x4, #0x709d000 */ set(h,4,K(709d000));break;
        case 0xa8c868c: /* 91077884 ADD x4, x4, #0x1de */ set(h,4,reg(h,4)+UINT64_C(0x1de));break;
        case 0xa8c8690: /* B0FE3EA6 ADRP x6, #0x709d000 */ set(h,6,K(709d000));break;
        case 0xa8c8694: /* 91077CC6 ADD x6, x6, #0x1df */ set(h,6,reg(h,6)+UINT64_C(0x1df));break;
        case 0xa8c8698: /* 14000008 B #0xa8c86b8 */ next=K(a8c86b8);break;
        case 0xa8c869c: /* AA0A03E8 MOV x8, x10 */ move(h,8,10);break;
        case 0xa8c86a0: /* 11000529 ADD w9, w9, #1 */ set(h,9,(uint32_t)((uint32_t)reg(h,9)+UINT64_C(0x1)));break;
        case 0xa8c86a4: /* B9400547 LDR w7, [x10, #4] */ set(h,7,(uint32_t)(read_word(h,reg(h,10)+UINT64_C(0x4),4)));break;
        case 0xa8c86a8: /* 8B07014A ADD x10, x10, x7 */ set(h,10,reg(h,10)+reg(h,7));break;
        case 0xa8c86ac: /* B9401007 LDR w7, [x0, #0x10] */ set(h,7,(uint32_t)(read_word(h,reg(h,0)+UINT64_C(0x10),4)));break;
        case 0xa8c86b0: /* 6B07013F CMP w9, w7 */ (void)subtract(h,(uint32_t)reg(h,9),(uint32_t)reg(h,7),32);break;
        case 0xa8c86b4: /* 54000B22 B.HS #0xa8c8818 */ if(condition(h,"hs"))next=K(a8c8818);break;
        case 0xa8c86b8: /* B9400147 LDR w7, [x10] */ set(h,7,(uint32_t)(read_word(h,reg(h,10),4)));break;
        case 0xa8c86bc: /* 710008FF CMP w7, #2 */ (void)subtract(h,(uint32_t)reg(h,7),UINT64_C(0x2),32);break;
        case 0xa8c86c0: /* 54FFFEE0 B.EQ #0xa8c869c */ if(condition(h,"eq"))next=K(a8c869c);break;
        case 0xa8c86c4: /* 710064FF CMP w7, #0x19 */ (void)subtract(h,(uint32_t)reg(h,7),UINT64_C(0x19),32);break;
        case 0xa8c86c8: /* 54FFFEC1 B.NE #0xa8c86a0 */ if(condition(h,"ne"))next=K(a8c86a0);break;
        case 0xa8c86cc: /* 39402147 LDRB w7, [x10, #8] */ set(h,7,(uint32_t)(read_word(h,reg(h,10)+UINT64_C(0x8),1)));break;
        case 0xa8c86d0: /* 34000547 CBZ w7, #0xa8c8778 */ if(!(uint32_t)reg(h,7))next=K(a8c8778);break;
        case 0xa8c86d4: /* 71017CFF CMP w7, #0x5f */ (void)subtract(h,(uint32_t)reg(h,7),UINT64_C(0x5f),32);break;
        case 0xa8c86d8: /* 540007E1 B.NE #0xa8c87d4 */ if(condition(h,"ne"))next=K(a8c87d4);break;
        case 0xa8c86dc: /* 39402547 LDRB w7, [x10, #9] */ set(h,7,(uint32_t)(read_word(h,reg(h,10)+UINT64_C(0x9),1)));break;
        case 0xa8c86e0: /* 34000507 CBZ w7, #0xa8c8780 */ if(!(uint32_t)reg(h,7))next=K(a8c8780);break;
        case 0xa8c86e4: /* 71017CFF CMP w7, #0x5f */ (void)subtract(h,(uint32_t)reg(h,7),UINT64_C(0x5f),32);break;
        case 0xa8c86e8: /* 54000761 B.NE #0xa8c87d4 */ if(condition(h,"ne"))next=K(a8c87d4);break;
        case 0xa8c86ec: /* 39402947 LDRB w7, [x10, #0xa] */ set(h,7,(uint32_t)(read_word(h,reg(h,10)+UINT64_C(0xa),1)));break;
        case 0xa8c86f0: /* 340004C7 CBZ w7, #0xa8c8788 */ if(!(uint32_t)reg(h,7))next=K(a8c8788);break;
        case 0xa8c86f4: /* 710130FF CMP w7, #0x4c */ (void)subtract(h,(uint32_t)reg(h,7),UINT64_C(0x4c),32);break;
        case 0xa8c86f8: /* 540006E1 B.NE #0xa8c87d4 */ if(condition(h,"ne"))next=K(a8c87d4);break;
        case 0xa8c86fc: /* 39402D47 LDRB w7, [x10, #0xb] */ set(h,7,(uint32_t)(read_word(h,reg(h,10)+UINT64_C(0xb),1)));break;
        case 0xa8c8700: /* 34000487 CBZ w7, #0xa8c8790 */ if(!(uint32_t)reg(h,7))next=K(a8c8790);break;
        case 0xa8c8704: /* 710124FF CMP w7, #0x49 */ (void)subtract(h,(uint32_t)reg(h,7),UINT64_C(0x49),32);break;
        case 0xa8c8708: /* 54000661 B.NE #0xa8c87d4 */ if(condition(h,"ne"))next=K(a8c87d4);break;
        case 0xa8c870c: /* 39403147 LDRB w7, [x10, #0xc] */ set(h,7,(uint32_t)(read_word(h,reg(h,10)+UINT64_C(0xc),1)));break;
        case 0xa8c8710: /* 34000447 CBZ w7, #0xa8c8798 */ if(!(uint32_t)reg(h,7))next=K(a8c8798);break;
        case 0xa8c8714: /* 710138FF CMP w7, #0x4e */ (void)subtract(h,(uint32_t)reg(h,7),UINT64_C(0x4e),32);break;
        case 0xa8c8718: /* 540005E1 B.NE #0xa8c87d4 */ if(condition(h,"ne"))next=K(a8c87d4);break;
        case 0xa8c871c: /* 39403547 LDRB w7, [x10, #0xd] */ set(h,7,(uint32_t)(read_word(h,reg(h,10)+UINT64_C(0xd),1)));break;
        case 0xa8c8720: /* 34000407 CBZ w7, #0xa8c87a0 */ if(!(uint32_t)reg(h,7))next=K(a8c87a0);break;
        case 0xa8c8724: /* 71012CFF CMP w7, #0x4b */ (void)subtract(h,(uint32_t)reg(h,7),UINT64_C(0x4b),32);break;
        case 0xa8c8728: /* 54000561 B.NE #0xa8c87d4 */ if(condition(h,"ne"))next=K(a8c87d4);break;
        case 0xa8c872c: /* 39403947 LDRB w7, [x10, #0xe] */ set(h,7,(uint32_t)(read_word(h,reg(h,10)+UINT64_C(0xe),1)));break;
        case 0xa8c8730: /* 340003C7 CBZ w7, #0xa8c87a8 */ if(!(uint32_t)reg(h,7))next=K(a8c87a8);break;
        case 0xa8c8734: /* 710114FF CMP w7, #0x45 */ (void)subtract(h,(uint32_t)reg(h,7),UINT64_C(0x45),32);break;
        case 0xa8c8738: /* 540004E1 B.NE #0xa8c87d4 */ if(condition(h,"ne"))next=K(a8c87d4);break;
        case 0xa8c873c: /* 39403D47 LDRB w7, [x10, #0xf] */ set(h,7,(uint32_t)(read_word(h,reg(h,10)+UINT64_C(0xf),1)));break;
        case 0xa8c8740: /* 34000387 CBZ w7, #0xa8c87b0 */ if(!(uint32_t)reg(h,7))next=K(a8c87b0);break;
        case 0xa8c8744: /* 710110FF CMP w7, #0x44 */ (void)subtract(h,(uint32_t)reg(h,7),UINT64_C(0x44),32);break;
        case 0xa8c8748: /* 54000461 B.NE #0xa8c87d4 */ if(condition(h,"ne"))next=K(a8c87d4);break;
        case 0xa8c874c: /* 39404147 LDRB w7, [x10, #0x10] */ set(h,7,(uint32_t)(read_word(h,reg(h,10)+UINT64_C(0x10),1)));break;
        case 0xa8c8750: /* 34000347 CBZ w7, #0xa8c87b8 */ if(!(uint32_t)reg(h,7))next=K(a8c87b8);break;
        case 0xa8c8754: /* 710124FF CMP w7, #0x49 */ (void)subtract(h,(uint32_t)reg(h,7),UINT64_C(0x49),32);break;
        case 0xa8c8758: /* 540003E1 B.NE #0xa8c87d4 */ if(condition(h,"ne"))next=K(a8c87d4);break;
        case 0xa8c875c: /* 39404547 LDRB w7, [x10, #0x11] */ set(h,7,(uint32_t)(read_word(h,reg(h,10)+UINT64_C(0x11),1)));break;
        case 0xa8c8760: /* 34000307 CBZ w7, #0xa8c87c0 */ if(!(uint32_t)reg(h,7))next=K(a8c87c0);break;
        case 0xa8c8764: /* 710150FF CMP w7, #0x54 */ (void)subtract(h,(uint32_t)reg(h,7),UINT64_C(0x54),32);break;
        case 0xa8c8768: /* 54000361 B.NE #0xa8c87d4 */ if(condition(h,"ne"))next=K(a8c87d4);break;
        case 0xa8c876c: /* 39404947 LDRB w7, [x10, #0x12] */ set(h,7,(uint32_t)(read_word(h,reg(h,10)+UINT64_C(0x12),1)));break;
        case 0xa8c8770: /* AA0603F3 MOV x19, x6 */ move(h,19,6);break;
        case 0xa8c8774: /* 14000014 B #0xa8c87c4 */ next=K(a8c87c4);break;
        case 0xa8c8778: /* AA0B03F3 MOV x19, x11 */ move(h,19,11);break;
        case 0xa8c877c: /* 14000012 B #0xa8c87c4 */ next=K(a8c87c4);break;
        case 0xa8c8780: /* AA0C03F3 MOV x19, x12 */ move(h,19,12);break;
        case 0xa8c8784: /* 14000010 B #0xa8c87c4 */ next=K(a8c87c4);break;
        case 0xa8c8788: /* AA0D03F3 MOV x19, x13 */ move(h,19,13);break;
        case 0xa8c878c: /* 1400000E B #0xa8c87c4 */ next=K(a8c87c4);break;
        case 0xa8c8790: /* AA0E03F3 MOV x19, x14 */ move(h,19,14);break;
        case 0xa8c8794: /* 1400000C B #0xa8c87c4 */ next=K(a8c87c4);break;
        case 0xa8c8798: /* AA0F03F3 MOV x19, x15 */ move(h,19,15);break;
        case 0xa8c879c: /* 1400000A B #0xa8c87c4 */ next=K(a8c87c4);break;
        case 0xa8c87a0: /* AA1003F3 MOV x19, x16 */ move(h,19,16);break;
        case 0xa8c87a4: /* 14000008 B #0xa8c87c4 */ next=K(a8c87c4);break;
        case 0xa8c87a8: /* AA1103F3 MOV x19, x17 */ move(h,19,17);break;
        case 0xa8c87ac: /* 14000006 B #0xa8c87c4 */ next=K(a8c87c4);break;
        case 0xa8c87b0: /* AA0203F3 MOV x19, x2 */ move(h,19,2);break;
        case 0xa8c87b4: /* 14000004 B #0xa8c87c4 */ next=K(a8c87c4);break;
        case 0xa8c87b8: /* AA0303F3 MOV x19, x3 */ move(h,19,3);break;
        case 0xa8c87bc: /* 14000002 B #0xa8c87c4 */ next=K(a8c87c4);break;
        case 0xa8c87c0: /* AA0403F3 MOV x19, x4 */ move(h,19,4);break;
        case 0xa8c87c4: /* 39400274 LDRB w20, [x19] */ set(h,20,(uint32_t)(read_word(h,reg(h,19),1)));break;
        case 0xa8c87c8: /* AA0A03F3 MOV x19, x10 */ move(h,19,10);break;
        case 0xa8c87cc: /* 6B1400FF CMP w7, w20 */ (void)subtract(h,(uint32_t)reg(h,7),(uint32_t)reg(h,20),32);break;
        case 0xa8c87d0: /* 54000040 B.EQ #0xa8c87d8 */ if(condition(h,"eq"))next=K(a8c87d8);break;
        case 0xa8c87d4: /* AA0503F3 MOV x19, x5 */ move(h,19,5);break;
        case 0xa8c87d8: /* F9400D45 LDR x5, [x10, #0x18] */ set(h,5,read_word(h,reg(h,10)+UINT64_C(0x18),8));break;
        case 0xa8c87dc: /* 8B0100A5 ADD x5, x5, x1 */ set(h,5,reg(h,5)+reg(h,1));break;
        case 0xa8c87e0: /* F9000D45 STR x5, [x10, #0x18] */ write_word(h,reg(h,10)+UINT64_C(0x18),reg(h,5));break;
        case 0xa8c87e4: /* B9404145 LDR w5, [x10, #0x40] */ set(h,5,(uint32_t)(read_word(h,reg(h,10)+UINT64_C(0x40),4)));break;
        case 0xa8c87e8: /* 34000145 CBZ w5, #0xa8c8810 */ if(!(uint32_t)reg(h,5))next=K(a8c8810);break;
        case 0xa8c87ec: /* 52800005 MOV w5, #0 */ set(h,5,(uint32_t)(UINT64_C(0x0)));break;
        case 0xa8c87f0: /* 9101A147 ADD x7, x10, #0x68 */ set(h,7,reg(h,10)+UINT64_C(0x68));break;
        case 0xa8c87f4: /* F94000F4 LDR x20, [x7] */ set(h,20,read_word(h,reg(h,7),8));break;
        case 0xa8c87f8: /* 8B010294 ADD x20, x20, x1 */ set(h,20,reg(h,20)+reg(h,1));break;
        case 0xa8c87fc: /* F80504F4 STR x20, [x7], #0x50 */ write_word(h,reg(h,7),reg(h,20));set(h,7,reg(h,7)+UINT64_C(0x50));break;
        case 0xa8c8800: /* 110004A5 ADD w5, w5, #1 */ set(h,5,(uint32_t)((uint32_t)reg(h,5)+UINT64_C(0x1)));break;
        case 0xa8c8804: /* B9404154 LDR w20, [x10, #0x40] */ set(h,20,(uint32_t)(read_word(h,reg(h,10)+UINT64_C(0x40),4)));break;
        case 0xa8c8808: /* 6B1400BF CMP w5, w20 */ (void)subtract(h,(uint32_t)reg(h,5),(uint32_t)reg(h,20),32);break;
        case 0xa8c880c: /* 54FFFF43 B.LO #0xa8c87f4 */ if(condition(h,"lo"))next=K(a8c87f4);break;
        case 0xa8c8810: /* AA1303E5 MOV x5, x19 */ move(h,5,19);break;
        case 0xa8c8814: /* 17FFFFA3 B #0xa8c86a0 */ next=K(a8c86a0);break;
        case 0xa8c8818: /* B4000308 CBZ x8, #0xa8c8878 */ if(!reg(h,8))next=K(a8c8878);break;
        case 0xa8c881c: /* B40002E5 CBZ x5, #0xa8c8878 */ if(!reg(h,5))next=K(a8c8878);break;
        case 0xa8c8820: /* B9400D09 LDR w9, [x8, #0xc] */ set(h,9,(uint32_t)(read_word(h,reg(h,8)+UINT64_C(0xc),4)));break;
        case 0xa8c8824: /* 340002A9 CBZ w9, #0xa8c8878 */ if(!(uint32_t)reg(h,9))next=K(a8c8878);break;
        case 0xa8c8828: /* D280000A MOV x10, #0 */ set(h,10,UINT64_C(0x0));break;
        case 0xa8c882c: /* F9400CAB LDR x11, [x5, #0x18] */ set(h,11,read_word(h,reg(h,5)+UINT64_C(0x18),8));break;
        case 0xa8c8830: /* B940090C LDR w12, [x8, #8] */ set(h,12,(uint32_t)(read_word(h,reg(h,8)+UINT64_C(0x8),4)));break;
        case 0xa8c8834: /* F94014AD LDR x13, [x5, #0x28] */ set(h,13,read_word(h,reg(h,5)+UINT64_C(0x28),8));break;
        case 0xa8c8838: /* 8B0C016B ADD x11, x11, x12 */ set(h,11,reg(h,11)+reg(h,12));break;
        case 0xa8c883c: /* CB0D016B SUB x11, x11, x13 */ set(h,11,reg(h,11)-reg(h,13));break;
        case 0xa8c8840: /* 9100216B ADD x11, x11, #8 */ set(h,11,reg(h,11)+UINT64_C(0x8));break;
        case 0xa8c8844: /* 14000005 B #0xa8c8858 */ next=K(a8c8858);break;
        case 0xa8c8848: /* 9100054A ADD x10, x10, #1 */ set(h,10,reg(h,10)+UINT64_C(0x1));break;
        case 0xa8c884c: /* 9100416B ADD x11, x11, #0x10 */ set(h,11,reg(h,11)+UINT64_C(0x10));break;
        case 0xa8c8850: /* EB09015F CMP x10, x9 */ (void)subtract(h,reg(h,10),reg(h,9),64);break;
        case 0xa8c8854: /* 54000122 B.HS #0xa8c8878 */ if(condition(h,"hs"))next=K(a8c8878);break;
        case 0xa8c8858: /* 385FC16C LDURB w12, [x11, #-4] */ set(h,12,(uint32_t)(read_word(h,reg(h,11)+UINT64_C(0xfffffffffffffffc),1)));break;
        case 0xa8c885c: /* 71007D9F CMP w12, #0x1f */ (void)subtract(h,(uint32_t)reg(h,12),UINT64_C(0x1f),32);break;
        case 0xa8c8860: /* 54FFFF48 B.HI #0xa8c8848 */ if(condition(h,"hi"))next=K(a8c8848);break;
        case 0xa8c8864: /* F9400169 LDR x9, [x11] */ set(h,9,read_word(h,reg(h,11),8));break;
        case 0xa8c8868: /* 8B010129 ADD x9, x9, x1 */ set(h,9,reg(h,9)+reg(h,1));break;
        case 0xa8c886c: /* F9000169 STR x9, [x11] */ write_word(h,reg(h,11),reg(h,9));break;
        case 0xa8c8870: /* B9400D09 LDR w9, [x8, #0xc] */ set(h,9,(uint32_t)(read_word(h,reg(h,8)+UINT64_C(0xc),4)));break;
        case 0xa8c8874: /* 17FFFFF5 B #0xa8c8848 */ next=K(a8c8848);break;
        case 0xa8c8878: /* A8C14FF4 LDP x20, x19, [sp], #0x10 */ restore(h,0,20,19,1);set(h,31,reg(h,31)+0x10);break;
        case 0xa8c887c: /* D65F03C0 RET  */ {
            if(!h->caller.child_active)halt(h,5,33,0);
            U target=reg(h,30);
            unsigned good=target==h->caller.child_lr&&reg(h,31)==h->caller.child_sp;
            h->caller.child_active=0;
            if(!good)finish(h,target,4);
            if(h->caller.outer_active){
                if(target!=K(a8c8948))finish(h,target,4);
                next=target;break;
            }
            finish(h,target,0);break;
        }
        case 0xa8c8880: /* D503237F PACIBSP  */ set(h,30,action(h,17,UINT64_C(0xd503237f),reg(h,30),reg(h,31)));break;
        case 0xa8c8884: /* D10283FF SUB sp, sp, #0xa0 */ set(h,31,reg(h,31)-UINT64_C(0xa0));break;
        case 0xa8c8888: /* A9046FFC STP x28, x27, [sp, #0x40] */ spill(h,0x40,28,27);break;
        case 0xa8c888c: /* A90567FA STP x26, x25, [sp, #0x50] */ spill(h,0x50,26,25);break;
        case 0xa8c8890: /* A9065FF8 STP x24, x23, [sp, #0x60] */ spill(h,0x60,24,23);break;
        case 0xa8c8894: /* A90757F6 STP x22, x21, [sp, #0x70] */ spill(h,0x70,22,21);break;
        case 0xa8c8898: /* A9084FF4 STP x20, x19, [sp, #0x80] */ spill(h,0x80,20,19);break;
        case 0xa8c889c: /* A9097BFD STP x29, x30, [sp, #0x90] */ spill(h,0x90,29,30);break;
        case 0xa8c88a0: /* 910243FD ADD x29, sp, #0x90 */ set(h,29,reg(h,31)+UINT64_C(0x90));break;
        case 0xa8c88a4: /* A9021FE6 STP x6, x7, [sp, #0x20] */ spill(h,0x20,6,7);break;
        case 0xa8c88a8: /* A90117E4 STP x4, x5, [sp, #0x10] */ spill(h,0x10,4,5);break;
        case 0xa8c88ac: /* F90007E3 STR x3, [sp, #8] */ write_word(h,reg(h,31)+UINT64_C(0x8),reg(h,3));break;
        case 0xa8c88b0: /* B9401008 LDR w8, [x0, #0x10] */ set(h,8,(uint32_t)(read_word(h,reg(h,0)+UINT64_C(0x10),4)));break;
        case 0xa8c88b4: /* 34001628 CBZ w8, #0xa8c8b78 */ if(!(uint32_t)reg(h,8))next=K(a8c8b78);break;
        case 0xa8c88b8: /* AA0203F3 MOV x19, x2 */ move(h,19,2);break;
        case 0xa8c88bc: /* AA0103F9 MOV x25, x1 */ move(h,25,1);break;
        case 0xa8c88c0: /* AA0003E1 MOV x1, x0 */ move(h,1,0);break;
        case 0xa8c88c4: /* 52800016 MOV w22, #0 */ set(h,22,(uint32_t)(UINT64_C(0x0)));break;
        case 0xa8c88c8: /* D280001A MOV x26, #0 */ set(h,26,UINT64_C(0x0));break;
        case 0xa8c88cc: /* D2800017 MOV x23, #0 */ set(h,23,UINT64_C(0x0));break;
        case 0xa8c88d0: /* D2800014 MOV x20, #0 */ set(h,20,UINT64_C(0x0));break;
        case 0xa8c88d4: /* D280001B MOV x27, #0 */ set(h,27,UINT64_C(0x0));break;
        case 0xa8c88d8: /* 91008018 ADD x24, x0, #0x20 */ set(h,24,reg(h,0)+UINT64_C(0x20));break;
        case 0xa8c88dc: /* 528006A6 MOV w6, #0x35 */ set(h,6,(uint32_t)(UINT64_C(0x35)));break;
        case 0xa8c88e0: /* 72B00006 MOVK w6, #0x8000, lsl #16 */ set(h,6,(uint32_t)(((uint32_t)reg(h,6)&~UINT64_C(0xffff0000))|UINT64_C(0x80000000)));break;
        case 0xa8c88e4: /* 9280001C MOV x28, #-1 */ set(h,28,UINT64_C(0xffffffffffffffff));break;
        case 0xa8c88e8: /* 92800000 MOV x0, #-1 */ set(h,0,UINT64_C(0xffffffffffffffff));break;
        case 0xa8c88ec: /* 92800015 MOV x21, #-1 */ set(h,21,UINT64_C(0xffffffffffffffff));break;
        case 0xa8c88f0: /* F9001BE1 STR x1, [sp, #0x30] */ write_word(h,reg(h,31)+UINT64_C(0x30),reg(h,1));break;
        case 0xa8c88f4: /* 1400000A B #0xa8c891c */ next=K(a8c891c);break;
        case 0xa8c88f8: /* F9400708 LDR x8, [x24, #8] */ set(h,8,read_word(h,reg(h,24)+UINT64_C(0x8),8));break;
        case 0xa8c88fc: /* 8B190108 ADD x8, x8, x25 */ set(h,8,reg(h,8)+reg(h,25));break;
        case 0xa8c8900: /* F9000708 STR x8, [x24, #8] */ write_word(h,reg(h,24)+UINT64_C(0x8),reg(h,8));break;
        case 0xa8c8904: /* 110006D6 ADD w22, w22, #1 */ set(h,22,(uint32_t)((uint32_t)reg(h,22)+UINT64_C(0x1)));break;
        case 0xa8c8908: /* B9400708 LDR w8, [x24, #4] */ set(h,8,(uint32_t)(read_word(h,reg(h,24)+UINT64_C(0x4),4)));break;
        case 0xa8c890c: /* 8B080318 ADD x24, x24, x8 */ set(h,24,reg(h,24)+reg(h,8));break;
        case 0xa8c8910: /* B9401028 LDR w8, [x1, #0x10] */ set(h,8,(uint32_t)(read_word(h,reg(h,1)+UINT64_C(0x10),4)));break;
        case 0xa8c8914: /* 6B0802DF CMP w22, w8 */ (void)subtract(h,(uint32_t)reg(h,22),(uint32_t)reg(h,8),32);break;
        case 0xa8c8918: /* 540013E2 B.HS #0xa8c8b94 */ if(condition(h,"hs"))next=K(a8c8b94);break;
        case 0xa8c891c: /* B9400308 LDR w8, [x24] */ set(h,8,(uint32_t)(read_word(h,reg(h,24),4)));break;
        case 0xa8c8920: /* 7100651F CMP w8, #0x19 */ (void)subtract(h,(uint32_t)reg(h,8),UINT64_C(0x19),32);break;
        case 0xa8c8924: /* 540001A0 B.EQ #0xa8c8958 */ if(condition(h,"eq"))next=K(a8c8958);break;
        case 0xa8c8928: /* 6B06011F CMP w8, w6 */ (void)subtract(h,(uint32_t)reg(h,8),(uint32_t)reg(h,6),32);break;
        case 0xa8c892c: /* 54FFFEC1 B.NE #0xa8c8904 */ if(condition(h,"ne"))next=K(a8c8904);break;
        case 0xa8c8930: /* 3707FE53 TBNZ w19, #0, #0xa8c88f8 */ if((uint32_t)reg(h,19)&BIT(0))next=K(a8c88f8);break;
        case 0xa8c8934: /* F9400708 LDR x8, [x24, #8] */ set(h,8,read_word(h,reg(h,24)+UINT64_C(0x8),8));break;
        case 0xa8c8938: /* F9001FE0 STR x0, [sp, #0x38] */ write_word(h,reg(h,31)+UINT64_C(0x38),reg(h,0));break;
        case 0xa8c893c: /* 8B190100 ADD x0, x8, x25 */ set(h,0,reg(h,8)+reg(h,25));break;
        case 0xa8c8940: /* AA1903E1 MOV x1, x25 */ move(h,1,25);break;
        case 0xa8c8944: /* 97FFFF37 BL #0xa8c8620 */ {if(h->caller.child_active)halt(h,4,h->pc,0);set(h,30,next);h->caller.child_known_mask=h->s.known_mask;h->caller.child_sp=reg(h,31);h->caller.child_lr=next;h->caller.child_active=1;next=K(a8c8620);break;}
        case 0xa8c8948: /* 528006A6 MOV w6, #0x35 */ set(h,6,(uint32_t)(UINT64_C(0x35)));break;
        case 0xa8c894c: /* 72B00006 MOVK w6, #0x8000, lsl #16 */ set(h,6,(uint32_t)(((uint32_t)reg(h,6)&~UINT64_C(0xffff0000))|UINT64_C(0x80000000)));break;
        case 0xa8c8950: /* A94303E1 LDP x1, x0, [sp, #0x30] */ {U address=reg(h,31)+0x30;U first=read_word(h,address,8),second=read_word(h,address+8,8);set(h,1,first);set(h,0,second);break;}
        case 0xa8c8954: /* 17FFFFE9 B #0xa8c88f8 */ next=K(a8c88f8);break;
        case 0xa8c8958: /* F9400F08 LDR x8, [x24, #0x18] */ set(h,8,read_word(h,reg(h,24)+UINT64_C(0x18),8));break;
        case 0xa8c895c: /* 8B190108 ADD x8, x8, x25 */ set(h,8,reg(h,8)+reg(h,25));break;
        case 0xa8c8960: /* F9000F08 STR x8, [x24, #0x18] */ write_word(h,reg(h,24)+UINT64_C(0x18),reg(h,8));break;
        case 0xa8c8964: /* B9404308 LDR w8, [x24, #0x40] */ set(h,8,(uint32_t)(read_word(h,reg(h,24)+UINT64_C(0x40),4)));break;
        case 0xa8c8968: /* 34000148 CBZ w8, #0xa8c8990 */ if(!(uint32_t)reg(h,8))next=K(a8c8990);break;
        case 0xa8c896c: /* 52800008 MOV w8, #0 */ set(h,8,(uint32_t)(UINT64_C(0x0)));break;
        case 0xa8c8970: /* 9101A309 ADD x9, x24, #0x68 */ set(h,9,reg(h,24)+UINT64_C(0x68));break;
        case 0xa8c8974: /* F940012A LDR x10, [x9] */ set(h,10,read_word(h,reg(h,9),8));break;
        case 0xa8c8978: /* 8B19014A ADD x10, x10, x25 */ set(h,10,reg(h,10)+reg(h,25));break;
        case 0xa8c897c: /* F805052A STR x10, [x9], #0x50 */ write_word(h,reg(h,9),reg(h,10));set(h,9,reg(h,9)+UINT64_C(0x50));break;
        case 0xa8c8980: /* 11000508 ADD w8, w8, #1 */ set(h,8,(uint32_t)((uint32_t)reg(h,8)+UINT64_C(0x1)));break;
        case 0xa8c8984: /* B940430A LDR w10, [x24, #0x40] */ set(h,10,(uint32_t)(read_word(h,reg(h,24)+UINT64_C(0x40),4)));break;
        case 0xa8c8988: /* 6B0A011F CMP w8, w10 */ (void)subtract(h,(uint32_t)reg(h,8),(uint32_t)reg(h,10),32);break;
        case 0xa8c898c: /* 54FFFF43 B.LO #0xa8c8974 */ if(condition(h,"lo"))next=K(a8c8974);break;
        case 0xa8c8990: /* F9401309 LDR x9, [x24, #0x20] */ set(h,9,read_word(h,reg(h,24)+UINT64_C(0x20),8));break;
        case 0xa8c8994: /* B4FFFB89 CBZ x9, #0xa8c8904 */ if(!reg(h,9))next=K(a8c8904);break;
        case 0xa8c8998: /* F9400F08 LDR x8, [x24, #0x18] */ set(h,8,read_word(h,reg(h,24)+UINT64_C(0x18),8));break;
        case 0xa8c899c: /* EB15011F CMP x8, x21 */ (void)subtract(h,reg(h,8),reg(h,21),64);break;
        case 0xa8c89a0: /* 9A953115 CSEL x21, x8, x21, lo */ set(h,21,condition(h,"lo")?reg(h,8):reg(h,21));break;
        case 0xa8c89a4: /* 3940230A LDRB w10, [x24, #8] */ set(h,10,(uint32_t)(read_word(h,reg(h,24)+UINT64_C(0x8),1)));break;
        case 0xa8c89a8: /* 340005EA CBZ w10, #0xa8c8a64 */ if(!(uint32_t)reg(h,10))next=K(a8c8a64);break;
        case 0xa8c89ac: /* 71017D5F CMP w10, #0x5f */ (void)subtract(h,(uint32_t)reg(h,10),UINT64_C(0x5f),32);break;
        case 0xa8c89b0: /* 54000521 B.NE #0xa8c8a54 */ if(condition(h,"ne"))next=K(a8c8a54);break;
        case 0xa8c89b4: /* 3940270A LDRB w10, [x24, #9] */ set(h,10,(uint32_t)(read_word(h,reg(h,24)+UINT64_C(0x9),1)));break;
        case 0xa8c89b8: /* 340005CA CBZ w10, #0xa8c8a70 */ if(!(uint32_t)reg(h,10))next=K(a8c8a70);break;
        case 0xa8c89bc: /* 71017D5F CMP w10, #0x5f */ (void)subtract(h,(uint32_t)reg(h,10),UINT64_C(0x5f),32);break;
        case 0xa8c89c0: /* 540004A1 B.NE #0xa8c8a54 */ if(condition(h,"ne"))next=K(a8c8a54);break;
        case 0xa8c89c4: /* 39402B0A LDRB w10, [x24, #0xa] */ set(h,10,(uint32_t)(read_word(h,reg(h,24)+UINT64_C(0xa),1)));break;
        case 0xa8c89c8: /* 340005AA CBZ w10, #0xa8c8a7c */ if(!(uint32_t)reg(h,10))next=K(a8c8a7c);break;
        case 0xa8c89cc: /* 7101315F CMP w10, #0x4c */ (void)subtract(h,(uint32_t)reg(h,10),UINT64_C(0x4c),32);break;
        case 0xa8c89d0: /* 54000421 B.NE #0xa8c8a54 */ if(condition(h,"ne"))next=K(a8c8a54);break;
        case 0xa8c89d4: /* 39402F0A LDRB w10, [x24, #0xb] */ set(h,10,(uint32_t)(read_word(h,reg(h,24)+UINT64_C(0xb),1)));break;
        case 0xa8c89d8: /* 3400058A CBZ w10, #0xa8c8a88 */ if(!(uint32_t)reg(h,10))next=K(a8c8a88);break;
        case 0xa8c89dc: /* 7101255F CMP w10, #0x49 */ (void)subtract(h,(uint32_t)reg(h,10),UINT64_C(0x49),32);break;
        case 0xa8c89e0: /* 540003A1 B.NE #0xa8c8a54 */ if(condition(h,"ne"))next=K(a8c8a54);break;
        case 0xa8c89e4: /* 3940330A LDRB w10, [x24, #0xc] */ set(h,10,(uint32_t)(read_word(h,reg(h,24)+UINT64_C(0xc),1)));break;
        case 0xa8c89e8: /* 3400056A CBZ w10, #0xa8c8a94 */ if(!(uint32_t)reg(h,10))next=K(a8c8a94);break;
        case 0xa8c89ec: /* 7101395F CMP w10, #0x4e */ (void)subtract(h,(uint32_t)reg(h,10),UINT64_C(0x4e),32);break;
        case 0xa8c89f0: /* 54000321 B.NE #0xa8c8a54 */ if(condition(h,"ne"))next=K(a8c8a54);break;
        case 0xa8c89f4: /* 3940370A LDRB w10, [x24, #0xd] */ set(h,10,(uint32_t)(read_word(h,reg(h,24)+UINT64_C(0xd),1)));break;
        case 0xa8c89f8: /* 3400054A CBZ w10, #0xa8c8aa0 */ if(!(uint32_t)reg(h,10))next=K(a8c8aa0);break;
        case 0xa8c89fc: /* 71012D5F CMP w10, #0x4b */ (void)subtract(h,(uint32_t)reg(h,10),UINT64_C(0x4b),32);break;
        case 0xa8c8a00: /* 540002A1 B.NE #0xa8c8a54 */ if(condition(h,"ne"))next=K(a8c8a54);break;
        case 0xa8c8a04: /* 39403B0A LDRB w10, [x24, #0xe] */ set(h,10,(uint32_t)(read_word(h,reg(h,24)+UINT64_C(0xe),1)));break;
        case 0xa8c8a08: /* 3400052A CBZ w10, #0xa8c8aac */ if(!(uint32_t)reg(h,10))next=K(a8c8aac);break;
        case 0xa8c8a0c: /* 7101155F CMP w10, #0x45 */ (void)subtract(h,(uint32_t)reg(h,10),UINT64_C(0x45),32);break;
        case 0xa8c8a10: /* 54000221 B.NE #0xa8c8a54 */ if(condition(h,"ne"))next=K(a8c8a54);break;
        case 0xa8c8a14: /* 39403F0A LDRB w10, [x24, #0xf] */ set(h,10,(uint32_t)(read_word(h,reg(h,24)+UINT64_C(0xf),1)));break;
        case 0xa8c8a18: /* 3400050A CBZ w10, #0xa8c8ab8 */ if(!(uint32_t)reg(h,10))next=K(a8c8ab8);break;
        case 0xa8c8a1c: /* 7101115F CMP w10, #0x44 */ (void)subtract(h,(uint32_t)reg(h,10),UINT64_C(0x44),32);break;
        case 0xa8c8a20: /* 540001A1 B.NE #0xa8c8a54 */ if(condition(h,"ne"))next=K(a8c8a54);break;
        case 0xa8c8a24: /* 3940430A LDRB w10, [x24, #0x10] */ set(h,10,(uint32_t)(read_word(h,reg(h,24)+UINT64_C(0x10),1)));break;
        case 0xa8c8a28: /* 340004EA CBZ w10, #0xa8c8ac4 */ if(!(uint32_t)reg(h,10))next=K(a8c8ac4);break;
        case 0xa8c8a2c: /* 7101255F CMP w10, #0x49 */ (void)subtract(h,(uint32_t)reg(h,10),UINT64_C(0x49),32);break;
        case 0xa8c8a30: /* 54000121 B.NE #0xa8c8a54 */ if(condition(h,"ne"))next=K(a8c8a54);break;
        case 0xa8c8a34: /* 3940470A LDRB w10, [x24, #0x11] */ set(h,10,(uint32_t)(read_word(h,reg(h,24)+UINT64_C(0x11),1)));break;
        case 0xa8c8a38: /* 340004CA CBZ w10, #0xa8c8ad0 */ if(!(uint32_t)reg(h,10))next=K(a8c8ad0);break;
        case 0xa8c8a3c: /* 7101515F CMP w10, #0x54 */ (void)subtract(h,(uint32_t)reg(h,10),UINT64_C(0x54),32);break;
        case 0xa8c8a40: /* 540000A1 B.NE #0xa8c8a54 */ if(condition(h,"ne"))next=K(a8c8a54);break;
        case 0xa8c8a44: /* 39404B0A LDRB w10, [x24, #0x12] */ set(h,10,(uint32_t)(read_word(h,reg(h,24)+UINT64_C(0x12),1)));break;
        case 0xa8c8a48: /* B0FE3EAB ADRP x11, #0x709d000 */ set(h,11,K(709d000));break;
        case 0xa8c8a4c: /* 91077D6B ADD x11, x11, #0x1df */ set(h,11,reg(h,11)+UINT64_C(0x1df));break;
        case 0xa8c8a50: /* 14000022 B #0xa8c8ad8 */ next=K(a8c8ad8);break;
        case 0xa8c8a54: /* 8B090109 ADD x9, x8, x9 */ set(h,9,reg(h,8)+reg(h,9));break;
        case 0xa8c8a58: /* EB1B013F CMP x9, x27 */ (void)subtract(h,reg(h,9),reg(h,27),64);break;
        case 0xa8c8a5c: /* 1A9F97EB CSET w11, hi */ set(h,11,(uint32_t)(condition(h,"hi")));break;
        case 0xa8c8a60: /* 14000027 B #0xa8c8afc */ next=K(a8c8afc);break;
        case 0xa8c8a64: /* B0FE3EAB ADRP x11, #0x709d000 */ set(h,11,K(709d000));break;
        case 0xa8c8a68: /* 9107556B ADD x11, x11, #0x1d5 */ set(h,11,reg(h,11)+UINT64_C(0x1d5));break;
        case 0xa8c8a6c: /* 1400001B B #0xa8c8ad8 */ next=K(a8c8ad8);break;
        case 0xa8c8a70: /* B0FE3EAB ADRP x11, #0x709d000 */ set(h,11,K(709d000));break;
        case 0xa8c8a74: /* 9107596B ADD x11, x11, #0x1d6 */ set(h,11,reg(h,11)+UINT64_C(0x1d6));break;
        case 0xa8c8a78: /* 14000018 B #0xa8c8ad8 */ next=K(a8c8ad8);break;
        case 0xa8c8a7c: /* B0FE3EAB ADRP x11, #0x709d000 */ set(h,11,K(709d000));break;
        case 0xa8c8a80: /* 91075D6B ADD x11, x11, #0x1d7 */ set(h,11,reg(h,11)+UINT64_C(0x1d7));break;
        case 0xa8c8a84: /* 14000015 B #0xa8c8ad8 */ next=K(a8c8ad8);break;
        case 0xa8c8a88: /* B0FE3EAB ADRP x11, #0x709d000 */ set(h,11,K(709d000));break;
        case 0xa8c8a8c: /* 9107616B ADD x11, x11, #0x1d8 */ set(h,11,reg(h,11)+UINT64_C(0x1d8));break;
        case 0xa8c8a90: /* 14000012 B #0xa8c8ad8 */ next=K(a8c8ad8);break;
        case 0xa8c8a94: /* B0FE3EAB ADRP x11, #0x709d000 */ set(h,11,K(709d000));break;
        case 0xa8c8a98: /* 9107656B ADD x11, x11, #0x1d9 */ set(h,11,reg(h,11)+UINT64_C(0x1d9));break;
        case 0xa8c8a9c: /* 1400000F B #0xa8c8ad8 */ next=K(a8c8ad8);break;
        case 0xa8c8aa0: /* B0FE3EAB ADRP x11, #0x709d000 */ set(h,11,K(709d000));break;
        case 0xa8c8aa4: /* 9107696B ADD x11, x11, #0x1da */ set(h,11,reg(h,11)+UINT64_C(0x1da));break;
        case 0xa8c8aa8: /* 1400000C B #0xa8c8ad8 */ next=K(a8c8ad8);break;
        case 0xa8c8aac: /* B0FE3EAB ADRP x11, #0x709d000 */ set(h,11,K(709d000));break;
        case 0xa8c8ab0: /* 91076D6B ADD x11, x11, #0x1db */ set(h,11,reg(h,11)+UINT64_C(0x1db));break;
        case 0xa8c8ab4: /* 14000009 B #0xa8c8ad8 */ next=K(a8c8ad8);break;
        case 0xa8c8ab8: /* B0FE3EAB ADRP x11, #0x709d000 */ set(h,11,K(709d000));break;
        case 0xa8c8abc: /* 9107716B ADD x11, x11, #0x1dc */ set(h,11,reg(h,11)+UINT64_C(0x1dc));break;
        case 0xa8c8ac0: /* 14000006 B #0xa8c8ad8 */ next=K(a8c8ad8);break;
        case 0xa8c8ac4: /* B0FE3EAB ADRP x11, #0x709d000 */ set(h,11,K(709d000));break;
        case 0xa8c8ac8: /* 9107756B ADD x11, x11, #0x1dd */ set(h,11,reg(h,11)+UINT64_C(0x1dd));break;
        case 0xa8c8acc: /* 14000003 B #0xa8c8ad8 */ next=K(a8c8ad8);break;
        case 0xa8c8ad0: /* B0FE3EAB ADRP x11, #0x709d000 */ set(h,11,K(709d000));break;
        case 0xa8c8ad4: /* 9107796B ADD x11, x11, #0x1de */ set(h,11,reg(h,11)+UINT64_C(0x1de));break;
        case 0xa8c8ad8: /* 3940016C LDRB w12, [x11] */ set(h,12,(uint32_t)(read_word(h,reg(h,11),1)));break;
        case 0xa8c8adc: /* 8B090109 ADD x9, x8, x9 */ set(h,9,reg(h,8)+reg(h,9));break;
        case 0xa8c8ae0: /* EB1B013F CMP x9, x27 */ (void)subtract(h,reg(h,9),reg(h,27),64);break;
        case 0xa8c8ae4: /* 1A9F97EB CSET w11, hi */ set(h,11,(uint32_t)(condition(h,"hi")));break;
        case 0xa8c8ae8: /* 6B0C015F CMP w10, w12 */ (void)subtract(h,(uint32_t)reg(h,10),(uint32_t)reg(h,12),32);break;
        case 0xa8c8aec: /* 54000081 B.NE #0xa8c8afc */ if(condition(h,"ne"))next=K(a8c8afc);break;
        case 0xa8c8af0: /* 5280002A MOV w10, #1 */ set(h,10,(uint32_t)(UINT64_C(0x1)));break;
        case 0xa8c8af4: /* AA1403EC MOV x12, x20 */ move(h,12,20);break;
        case 0xa8c8af8: /* 14000003 B #0xa8c8b04 */ next=K(a8c8b04);break;
        case 0xa8c8afc: /* 5280000A MOV w10, #0 */ set(h,10,(uint32_t)(UINT64_C(0x0)));break;
        case 0xa8c8b00: /* AA0903EC MOV x12, x9 */ move(h,12,9);break;
        case 0xa8c8b04: /* 7100017F CMP w11, #0 */ (void)subtract(h,(uint32_t)reg(h,11),UINT64_C(0x0),32);break;
        case 0xa8c8b08: /* 9A9B113B CSEL x27, x9, x27, ne */ set(h,27,condition(h,"ne")?reg(h,9):reg(h,27));break;
        case 0xa8c8b0c: /* 9A941194 CSEL x20, x12, x20, ne */ set(h,20,condition(h,"ne")?reg(h,12):reg(h,20));break;
        case 0xa8c8b10: /* B9403B0B LDR w11, [x24, #0x38] */ set(h,11,(uint32_t)(read_word(h,reg(h,24)+UINT64_C(0x38),4)));break;
        case 0xa8c8b14: /* 121F016C AND w12, w11, #2 */ set(h,12,(uint32_t)((uint32_t)reg(h,11)&UINT64_C(0x2)));break;
        case 0xa8c8b18: /* 2A0A018A ORR w10, w12, w10 */ set(h,10,(uint32_t)((uint32_t)reg(h,12)|(uint32_t)reg(h,10)));break;
        case 0xa8c8b1c: /* EB00011F CMP x8, x0 */ (void)subtract(h,reg(h,8),reg(h,0),64);break;
        case 0xa8c8b20: /* 9A80310C CSEL x12, x8, x0, lo */ set(h,12,condition(h,"lo")?reg(h,8):reg(h,0));break;
        case 0xa8c8b24: /* EB17013F CMP x9, x23 */ (void)subtract(h,reg(h,9),reg(h,23),64);break;
        case 0xa8c8b28: /* 9A97812D CSEL x13, x9, x23, hi */ set(h,13,condition(h,"hi")?reg(h,9):reg(h,23));break;
        case 0xa8c8b2c: /* EB09039F CMP x28, x9 */ (void)subtract(h,reg(h,28),reg(h,9),64);break;
        case 0xa8c8b30: /* 9280000E MOV x14, #-1 */ set(h,14,UINT64_C(0xffffffffffffffff));break;
        case 0xa8c8b34: /* FA4E8384 CCMP x28, x14, #4, hi */ if(condition(h,"hi"))(void)subtract(h,reg(h,28),reg(h,14),64);else{h->s.nzcv=UINT64_C(0x4);h->s.nzcv_known=1;}break;
        case 0xa8c8b38: /* FA5C0102 CCMP x8, x28, #2, eq */ if(condition(h,"eq"))(void)subtract(h,reg(h,8),reg(h,28),64);else{h->s.nzcv=UINT64_C(0x2);h->s.nzcv_known=1;}break;
        case 0xa8c8b3c: /* 9A9C310E CSEL x14, x8, x28, lo */ set(h,14,condition(h,"lo")?reg(h,8):reg(h,28));break;
        case 0xa8c8b40: /* EB08035F CMP x26, x8 */ (void)subtract(h,reg(h,26),reg(h,8),64);break;
        case 0xa8c8b44: /* FA403B44 CCMP x26, #0, #4, lo */ if(condition(h,"lo"))(void)subtract(h,reg(h,26),UINT64_C(0x0),64);else{h->s.nzcv=UINT64_C(0x4);h->s.nzcv_known=1;}break;
        case 0xa8c8b48: /* 9A9A0128 CSEL x8, x9, x26, eq */ set(h,8,condition(h,"eq")?reg(h,9):reg(h,26));break;
        case 0xa8c8b4c: /* EB1A013F CMP x9, x26 */ (void)subtract(h,reg(h,9),reg(h,26),64);break;
        case 0xa8c8b50: /* 9A889348 CSEL x8, x26, x8, ls */ set(h,8,condition(h,"ls")?reg(h,26):reg(h,8));break;
        case 0xa8c8b54: /* 721E017F TST w11, #4 */ logical_flags(h,(uint32_t)reg(h,11)&UINT64_C(0x4),32);break;
        case 0xa8c8b58: /* 9A8E0389 CSEL x9, x28, x14, eq */ set(h,9,condition(h,"eq")?reg(h,28):reg(h,14));break;
        case 0xa8c8b5c: /* 9A880348 CSEL x8, x26, x8, eq */ set(h,8,condition(h,"eq")?reg(h,26):reg(h,8));break;
        case 0xa8c8b60: /* 7100015F CMP w10, #0 */ (void)subtract(h,(uint32_t)reg(h,10),UINT64_C(0x0),32);break;
        case 0xa8c8b64: /* 9A8C1000 CSEL x0, x0, x12, ne */ set(h,0,condition(h,"ne")?reg(h,0):reg(h,12));break;
        case 0xa8c8b68: /* 9A8D12F7 CSEL x23, x23, x13, ne */ set(h,23,condition(h,"ne")?reg(h,23):reg(h,13));break;
        case 0xa8c8b6c: /* 9A89139C CSEL x28, x28, x9, ne */ set(h,28,condition(h,"ne")?reg(h,28):reg(h,9));break;
        case 0xa8c8b70: /* 9A88135A CSEL x26, x26, x8, ne */ set(h,26,condition(h,"ne")?reg(h,26):reg(h,8));break;
        case 0xa8c8b74: /* 17FFFF64 B #0xa8c8904 */ next=K(a8c8904);break;
        case 0xa8c8b78: /* D280001B MOV x27, #0 */ set(h,27,UINT64_C(0x0));break;
        case 0xa8c8b7c: /* D2800014 MOV x20, #0 */ set(h,20,UINT64_C(0x0));break;
        case 0xa8c8b80: /* D2800017 MOV x23, #0 */ set(h,23,UINT64_C(0x0));break;
        case 0xa8c8b84: /* D280001A MOV x26, #0 */ set(h,26,UINT64_C(0x0));break;
        case 0xa8c8b88: /* 92800015 MOV x21, #-1 */ set(h,21,UINT64_C(0xffffffffffffffff));break;
        case 0xa8c8b8c: /* 92800000 MOV x0, #-1 */ set(h,0,UINT64_C(0xffffffffffffffff));break;
        case 0xa8c8b90: /* 9280001C MOV x28, #-1 */ set(h,28,UINT64_C(0xffffffffffffffff));break;
        case 0xa8c8b94: /* F94007E8 LDR x8, [sp, #8] */ outer_argument(h,8,8,3);break;
        case 0xa8c8b98: /* B4000048 CBZ x8, #0xa8c8ba0 */ if(!reg(h,8))next=K(a8c8ba0);break;
        case 0xa8c8b9c: /* F9000115 STR x21, [x8] */ write_word(h,reg(h,8),reg(h,21));break;
        case 0xa8c8ba0: /* A941A7E8 LDP x8, x9, [sp, #0x18] */ outer_arguments(h,0x18,8,9,5,6);break;
        case 0xa8c8ba4: /* F9400BEA LDR x10, [sp, #0x10] */ outer_argument(h,0x10,10,4);break;
        case 0xa8c8ba8: /* B400004A CBZ x10, #0xa8c8bb0 */ if(!reg(h,10))next=K(a8c8bb0);break;
        case 0xa8c8bac: /* F900015B STR x27, [x10] */ write_word(h,reg(h,10),reg(h,27));break;
        case 0xa8c8bb0: /* B4000048 CBZ x8, #0xa8c8bb8 */ if(!reg(h,8))next=K(a8c8bb8);break;
        case 0xa8c8bb4: /* F9000100 STR x0, [x8] */ write_word(h,reg(h,8),reg(h,0));break;
        case 0xa8c8bb8: /* F9400BA8 LDR x8, [x29, #0x10] */ set(h,8,read_word(h,reg(h,29)+UINT64_C(0x10),8));break;
        case 0xa8c8bbc: /* B4000049 CBZ x9, #0xa8c8bc4 */ if(!reg(h,9))next=K(a8c8bc4);break;
        case 0xa8c8bc0: /* F9000137 STR x23, [x9] */ write_word(h,reg(h,9),reg(h,23));break;
        case 0xa8c8bc4: /* F9400FA9 LDR x9, [x29, #0x18] */ set(h,9,read_word(h,reg(h,29)+UINT64_C(0x18),8));break;
        case 0xa8c8bc8: /* F94017EA LDR x10, [sp, #0x28] */ outer_argument(h,0x28,10,7);break;
        case 0xa8c8bcc: /* B400004A CBZ x10, #0xa8c8bd4 */ if(!reg(h,10))next=K(a8c8bd4);break;
        case 0xa8c8bd0: /* F900015C STR x28, [x10] */ write_word(h,reg(h,10),reg(h,28));break;
        case 0xa8c8bd4: /* B4000048 CBZ x8, #0xa8c8bdc */ if(!reg(h,8))next=K(a8c8bdc);break;
        case 0xa8c8bd8: /* F900011A STR x26, [x8] */ write_word(h,reg(h,8),reg(h,26));break;
        case 0xa8c8bdc: /* B4000049 CBZ x9, #0xa8c8be4 */ if(!reg(h,9))next=K(a8c8be4);break;
        case 0xa8c8be0: /* F9000134 STR x20, [x9] */ write_word(h,reg(h,9),reg(h,20));break;
        case 0xa8c8be4: /* A9497BFD LDP x29, x30, [sp, #0x90] */ restore(h,0x90,29,30,0);break;
        case 0xa8c8be8: /* A9484FF4 LDP x20, x19, [sp, #0x80] */ restore(h,0x80,20,19,0);break;
        case 0xa8c8bec: /* A94757F6 LDP x22, x21, [sp, #0x70] */ restore(h,0x70,22,21,0);break;
        case 0xa8c8bf0: /* A9465FF8 LDP x24, x23, [sp, #0x60] */ restore(h,0x60,24,23,0);break;
        case 0xa8c8bf4: /* A94567FA LDP x26, x25, [sp, #0x50] */ restore(h,0x50,26,25,0);break;
        case 0xa8c8bf8: /* A9446FFC LDP x28, x27, [sp, #0x40] */ restore(h,0x40,28,27,0);break;
        case 0xa8c8bfc: /* 910283FF ADD sp, sp, #0xa0 */ set(h,31,reg(h,31)+UINT64_C(0xa0));break;
        case 0xa8c8c00: /* D65F0FFF RETAB  */ {if(!h->caller.outer_active)halt(h,5,33,0);U target=action(h,18,UINT64_C(0xd65f0fff),reg(h,30),reg(h,31));unsigned good=target==h->caller.outer_lr&&reg(h,31)==h->caller.outer_sp;h->caller.outer_active=0;finish(h,target,good?0:4);break;}
        default:halt(h,4,h->pc,0);
        }
        h->steps++;h->pc=next;
    }
}
int vm_sptm_xnu_collection_bounded_with_context_reference(const mapper_bus *bus,
    U runtime_base,U entry,const sptm_boot_allocate_state *input,U step_limit,
    const sptm_xnu_collection_context *in_context,sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out,U *steps,sptm_xnu_collection_context *out_context) {
    if(!bus||!input||!result||!out||!steps||!out_context)return 1;
    memset(result,0,sizeof(*result));*steps=0;
    Context h={.bus=bus,.s=*input,.r=result,.base=runtime_base,.pc=entry,.step_limit=step_limit};
    if(in_context)h.caller=*in_context;
    if(entry==runtime_base+UINT64_C(0xa8c8880)&&!h.caller.outer_active){
        h.caller.outer_known_mask=input->known_mask;
        h.caller.outer_sp=input->sp;h.caller.outer_lr=input->x[30];
        h.caller.outer_active=1;
    }
    if(entry==runtime_base+UINT64_C(0xa8c8620)&&!h.caller.child_active){
        h.caller.child_known_mask=input->known_mask;
        h.caller.child_sp=input->sp;h.caller.child_lr=input->x[30];
        h.caller.child_active=1;
    }
    execute(&h);*out=h.s;*steps=h.steps;*out_context=h.caller;
    result->value=h.s.x[0];return(int)result->status;
}
int vm_sptm_xnu_collection_bounded_reference(const mapper_bus *bus,U runtime_base,
    U entry,const sptm_boot_allocate_state *input,U step_limit,sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out,U *steps) {
    sptm_xnu_collection_context context;
    return vm_sptm_xnu_collection_bounded_with_context_reference(bus,runtime_base,
        entry,input,step_limit,0,result,out,steps,&context);
}
