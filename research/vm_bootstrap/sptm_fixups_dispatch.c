/* Fixed sptm.t8132.release. All raw words are bound to fileoff=vmoff-4000.
 * Request/state/function tables are read only from the caller's own Bus.
 * Actual60320 BLRAAZ remains unretired; no request handler is fabricated. */
#include "sptm_fixups_dispatch.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    sptm_boot_allocate_state s;
    sptm_io_ranges_result *r;
    U base,pc,limit,steps,decoder_spill,decoder_tags;
    unsigned decoder_spill_valid;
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
static void move(Context *h,unsigned dest,unsigned source) {
    /* MOV can carry an opaque value without consuming its numeric meaning. */
    h->s.x[dest]=h->s.x[source];
    h->s.known_mask=(h->s.known_mask&~BIT(dest))|
        ((h->s.known_mask&BIT(source))?BIT(dest):0);
}
static U read_word(Context *h,U address,unsigned width) {
    U value=0;
    if(!h->bus->read||!h->bus->read(h->bus->opaque,h->pc,address,width,&value))
        halt(h,1,address,width);
    h->r->reads++;
    return width==1?(uint8_t)value:width==4?(uint32_t)value:value;
}
static void write_word(Context *h,U address,unsigned width,U value) {
    if(!h->bus->write||!h->bus->write(h->bus->opaque,h->pc,address,width,value))
        halt(h,2,address,width);
    h->r->writes++;
}
static void pair(Context *h,U address,unsigned a,unsigned b) {
    write_word(h,address,8,h->s.x[a]);write_word(h,address+8,8,h->s.x[b]);
}
static void load_pair(Context *h,U address,unsigned a,unsigned b) {
    set(h,a,read_word(h,address,8));set(h,b,read_word(h,address+8,8));
}
static U action(Context *h,unsigned kind,U word,U operand,U carrier) {
    U value=carrier;h->r->actions++;
    if(!h->bus->action||!h->bus->action(h->bus->opaque,kind,h->pc,operand,&value))
        halt(h,3,word,0);
    return value;
}
static U mrs(Context *h,U word) {return action(h,12,word,word,0);}
static void compare(Context *h,U a,U b,unsigned bits) {
    U mask=bits==32?UINT64_C(0xffffffff):UINT64_MAX;
    a&=mask;b&=mask;U value=(a-b)&mask;
    h->s.nzcv=(((value>>(bits-1))&1)<<3)|(!value?4:0)|(a>=b?2:0)|
        (((a^b)&(a^value))>>(bits-1));
    h->s.nzcv_known=1;
}
static void test(Context *h,U value) {
    h->s.nzcv=((value>>63)<<3)|(!value?4:0);h->s.nzcv_known=1;
}
static unsigned condition(Context *h,unsigned code) {
    if(!h->s.nzcv_known)halt(h,5,32,4);
    U f=h->s.nzcv;
    switch(code){
    case 0:return !!(f&4);case 1:return !(f&4);case 2:return !!(f&2);
    case 8:return !!(f&2)&&!(f&4);case 9:return !(f&2)||!!(f&4);
    case 12:return !(f&4)&&((f>>3)&1)==(f&1);
    default:halt(h,4,h->pc,0);return 0;
    }
}
static void pending_call(Context *h,U target) {
    U ret=h->pc+4;
    h->r->pending=(service_table_call){.pc=h->pc,.target=target,.return_pc=ret,
        .defined_argument_mask=h->s.known_mask&255};
    memcpy(h->r->pending.arguments,h->s.x,sizeof(h->r->pending.arguments));
    set(h,30,ret);h->steps++;h->pc=target;halt(h,4,target,0);
}
static U signed_madd(U a,U b,U addend) {
    return (U)((int64_t)(int32_t)a*(int64_t)(int32_t)b)+addend;
}
static void execute(Context *h) {
    if(setjmp(h->fault))return;
    for(;;){
        if(h->steps>=h->limit)halt(h,6,0,0);
        U next=h->pc+4;
        switch(h->pc-h->base){
        case 0x60938: /* 1400B94E B 8EE70 */ next=S(8ee70);break;
        case 0x8ee70: /* D503245F BTI C */ break;
        case 0x8ee74: /* AA0003E8 MOV X8,X0 */ move(h,8,0);break;
        case 0x8ee78: /* D370DC09 UBFX X9,X0,#30,#8 */ set(h,9,(reg(h,0)>>48)&255);break;
        case 0x8ee7c: /* 340003E9 CBZ W9,8EEF8 */ if(!(uint32_t)reg(h,9))next=S(8eef8);break;
        case 0x8ee80: /* 71000D3F CMP W9,#3 */ compare(h,reg(h,9),3,32);break;
        case 0x8ee84: /* 54000460 B.EQ 8EF10 */ if(condition(h,0))next=S(8ef10);break;
        case 0x8ee88: /* 7100093F CMP W9,#2 */ compare(h,reg(h,9),2,32);break;
        case 0x8ee8c: /* 540004E0 B.EQ 8EF28 */ if(condition(h,0))next=S(8ef28);break;
        case 0x8ee90: /* D503237F PACIBSP */ set(h,30,action(h,17,UINT64_C(0xd503237f),reg(h,30),reg(h,31)));break;
        case 0x8ee94: /* D10183FF SUB SP,SP,#60 */ set(h,31,reg(h,31)-0x60);break;
        case 0x8ee98: /* A9057BFD STP X29,X30,[SP,#50] */ pair(h,reg(h,31)+0x50,29,30);break;
        case 0x8ee9c: /* 910143FD ADD X29,SP,#50 */ set(h,29,reg(h,31)+0x50);break;
        case 0x8eea0: /* D53EFB2A MRS X10,TPIDR_GL2 */ set(h,10,mrs(h,UINT64_C(0xd53efb2a)));break;
        case 0x8eea4: /* 3950414A LDRB W10,[X10,#410] */ set(h,10,read_word(h,reg(h,10)+0x410,1));break;
        case 0x8eea8: /* F90023E8 STR X8,[SP,#40] */ write_word(h,reg(h,31)+0x40,8,h->s.x[8]);break;
        case 0x8eeac: /* 30BFBC08 ADR X8,E62D */ set(h,8,S(e62d));break;
        case 0x8eeb0: /* D503201F NOP */ break;
        case 0x8eeb4: /* 70BFCD6B ADR X11,E863 */ set(h,11,S(e863));break;
        case 0x8eeb8: /* D503201F NOP */ break;
        case 0x8eebc: /* A90323E9 STP X9,X8,[SP,#30] */ pair(h,reg(h,31)+0x30,9,8);break;
        case 0x8eec0: /* A9022FEA STP X10,X11,[SP,#20] */ pair(h,reg(h,31)+0x20,10,11);break;
        case 0x8eec4: /* 70BFF228 ADR X8,ED0B */ set(h,8,S(ed0b));break;
        case 0x8eec8: /* D503201F NOP */ break;
        case 0x8eecc: /* 52807069 MOV W9,#383 */ set(h,9,0x383);break;
        case 0x8eed0: /* 50BFB98A ADR X10,E602 */ set(h,10,S(e602));break;
        case 0x8eed4: /* D503201F NOP */ break;
        case 0x8eed8: /* A90123E9 STP X9,X8,[SP,#10] */ pair(h,reg(h,31)+0x10,9,8);break;
        case 0x8eedc: /* 30BFCB88 ADR X8,E84D */ set(h,8,S(e84d));break;
        case 0x8eee0: /* D503201F NOP */ break;
        case 0x8eee4: /* 10BFF3C1 ADR X1,ED5C */ set(h,1,S(ed5c));break;
        case 0x8eee8: /* D503201F NOP */ break;
        case 0x8eeec: /* A9002BE8 STP X8,X10,[SP] */ pair(h,reg(h,31),8,10);break;
        case 0x8eef0: /* 52800420 MOV W0,#21 */ set(h,0,0x21);break;
        case 0x8eef4: /* 940016DC BL 94A64 */ pending_call(h,S(94a64));break;
        case 0x8eef8: /* 52800049 MOV W9,#2 */ set(h,9,2);break;
        case 0x8eefc: /* AA0903E0 MOV X0,X9 */ move(h,0,9);break;
        case 0x8ef00: /* AA0803E1 MOV X1,X8 */ move(h,1,8);break;
        case 0x8ef04: /* 1000005E ADR X30,8EF0C */ set(h,30,S(8ef0c));break;
        case 0x8ef08: /* 17FFFE84 B 8E918 */ next=S(8e918);break;

        case 0x8e918: /* D503237F PACIBSP */ set(h,30,action(h,17,UINT64_C(0xd503237f),reg(h,30),reg(h,31)));break;
        case 0x8e91c: /* D10283FF SUB SP,SP,#A0 */ set(h,31,reg(h,31)-0xa0);break;
        case 0x8e920: /* A9065FF8 STP X24,X23,[SP,#60] */ pair(h,reg(h,31)+0x60,24,23);break;
        case 0x8e924: /* A90757F6 STP X22,X21,[SP,#70] */ pair(h,reg(h,31)+0x70,22,21);break;
        case 0x8e928: /* A9084FF4 STP X20,X19,[SP,#80] */ pair(h,reg(h,31)+0x80,20,19);break;
        case 0x8e92c: /* A9097BFD STP X29,X30,[SP,#90] */ pair(h,reg(h,31)+0x90,29,30);break;
        case 0x8e930: /* 910243FD ADD X29,SP,#90 */ set(h,29,reg(h,31)+0x90);break;
        case 0x8e934: /* AA0103F3 MOV X19,X1 */ move(h,19,1);break;
        case 0x8e938: /* D53EF808 MRS X8,GXF_STATUS_EL1 */ set(h,8,mrs(h,UINT64_C(0xd53ef808)));break;
        case 0x8e93c: /* B4000B08 CBZ X8,8EA9C */ if(!reg(h,8))next=S(8ea9c);break;
        case 0x8e940: /* D53EFB35 MRS X21,TPIDR_GL2 */ set(h,21,mrs(h,UINT64_C(0xd53efb35)));break;
        case 0x8e944: /* 3950E2A8 LDRB W8,[X21,#438] */ set(h,8,read_word(h,reg(h,21)+0x438,1));break;
        case 0x8e948: /* 7100451F CMP W8,#11 */ compare(h,reg(h,8),0x11,32);break;
        case 0x8e94c: /* 54000AC2 B.HS 8EAA4 */ if(condition(h,2))next=S(8eaa4);break;
        case 0x8e950: /* 7100301F CMP W0,#C */ compare(h,reg(h,0),12,32);break;
        case 0x8e954: /* 54000B02 B.HS 8EAB4 */ if(condition(h,2))next=S(8eab4);break;
        case 0x8e958: /* 10E58D09 ADR X9,59AF8 */ set(h,9,S(59af8));break;
        case 0x8e95c: /* D503201F NOP */ break;
        case 0x8e960: /* 2A0003EA MOV W10,W0 */ set(h,10,(uint32_t)reg(h,0));break;
        case 0x8e964: /* 5280300B MOV W11,#180 */ set(h,11,0x180);break;
        case 0x8e968: /* 9BAB2509 UMADDL X9,W8,W11,X9 */ set(h,9,(U)(uint32_t)reg(h,8)*(uint32_t)reg(h,11)+reg(h,9));break;
        case 0x8e96c: /* 8B0A1529 ADD X9,X9,X10,LSL#5 */ set(h,9,reg(h,9)+(reg(h,10)<<5));break;
        case 0x8e970: /* 39400136 LDRB W22,[X9] */ set(h,22,read_word(h,reg(h,9),1));break;
        case 0x8e974: /* 710046DF CMP W22,#11 */ compare(h,reg(h,22),0x11,32);break;
        case 0x8e978: /* 54000A62 B.HS 8EAC4 */ if(condition(h,2))next=S(8eac4);break;
        case 0x8e97c: /* F9400537 LDR X23,[X9,#8] */ set(h,23,read_word(h,reg(h,9)+8,8));break;
        case 0x8e980: /* B4000AB7 CBZ X23,8EAD4 */ if(!reg(h,23))next=S(8ead4);break;
        case 0x8e984: /* 3940412A LDRB W10,[X9,#10] */ set(h,10,read_word(h,reg(h,9)+0x10,1));break;
        case 0x8e988: /* F9400D28 LDR X8,[X9,#18] */ set(h,8,read_word(h,reg(h,9)+0x18,8));break;
        case 0x8e98c: /* 391042AA STRB W10,[X21,#410] */ write_word(h,reg(h,21)+0x410,1,h->s.x[10]);break;
        case 0x8e990: /* 37000068 TBNZ W8,#0,8E99C */ if(reg(h,8)&1)next=S(8e99c);break;
        case 0x8e994: /* D2800018 MOV X24,#0 */ set(h,24,0);break;
        case 0x8e998: /* 14000021 B 8EA1C */ next=S(8ea1c);break;
        case 0x8e99c: /* D53EFB29 MRS X9,TPIDR_GL2 */ set(h,9,mrs(h,UINT64_C(0xd53efb29)));break;
        case 0x8e9a0: /* 39504129 LDRB W9,[X9,#410] */ set(h,9,read_word(h,reg(h,9)+0x410,1));break;
        case 0x8e9a4: /* F24E167F TST X19,#FC000000000000 */ test(h,reg(h,19)&UINT64_C(0xfc000000000000));break;
        case 0x8e9a8: /* 54000B01 B.NE 8EB08 */ if(condition(h,1))next=S(8eb08);break;
        case 0x8e9ac: /* F25C0E7F TST X19,#F000000000 */ test(h,reg(h,19)&UINT64_C(0xf000000000));break;
        case 0x8e9b0: /* 54000DE1 B.NE 8EB6C */ if(condition(h,1))next=S(8eb6c);break;
        case 0x8e9b4: /* D53EFB29 MRS X9,TPIDR_GL2 */ set(h,9,mrs(h,UINT64_C(0xd53efb29)));break;
        case 0x8e9b8: /* 39504129 LDRB W9,[X9,#410] */ set(h,9,read_word(h,reg(h,9)+0x410,1));break;
        case 0x8e9bc: /* D370DE6A UBFX X10,X19,#30,#8 */ set(h,10,(reg(h,19)>>48)&255);break;
        case 0x8e9c0: /* 5100054B SUB W11,W10,#1 */ set(h,11,(uint32_t)(reg(h,10)-1));break;
        case 0x8e9c4: /* 7100057F CMP W11,#1 */ compare(h,reg(h,11),1,32);break;
        case 0x8e9c8: /* 54000128 B.HI 8E9EC */ if(condition(h,8))next=S(8e9ec);break;
        case 0x8e9cc: /* D503201F NOP */ break;
        case 0x8e9d0: /* 58E5890B LDR X11,59AF0 */ set(h,11,read_word(h,S(59af0),8));break;
        case 0x8e9d4: /* D3609E6C UBFX X12,X19,#20,#8 */ set(h,12,(reg(h,19)>>32)&255);break;
        case 0x8e9d8: /* 5280300D MOV W13,#180 */ set(h,13,0x180);break;
        case 0x8e9dc: /* 9B2D2D4A SMADDL X10,W10,W13,X11 */ set(h,10,signed_madd(reg(h,10),reg(h,13),reg(h,11)));break;
        case 0x8e9e0: /* 5280030B MOV W11,#18 */ set(h,11,0x18);break;
        case 0x8e9e4: /* 9B2B298A SMADDL X10,W12,W11,X10 */ set(h,10,signed_madd(reg(h,12),reg(h,11),reg(h,10)));break;
        case 0x8e9e8: /* 14000008 B 8EA08 */ next=S(8ea08);break;
        case 0x8e9ec: /* D3609E6B UBFX X11,X19,#20,#8 */ set(h,11,(reg(h,19)>>32)&255);break;
        case 0x8e9f0: /* 5280300C MOV W12,#180 */ set(h,12,0x180);break;
        case 0x8e9f4: /* 10E557ED ADR X13,594F0 */ set(h,13,S(594f0));break;
        case 0x8e9f8: /* D503201F NOP */ break;
        case 0x8e9fc: /* 9B2C354A SMADDL X10,W10,W12,X13 */ set(h,10,signed_madd(reg(h,10),reg(h,12),reg(h,13)));break;
        case 0x8ea00: /* 5280030C MOV W12,#18 */ set(h,12,0x18);break;
        case 0x8ea04: /* 9B2C296A SMADDL X10,W11,W12,X10 */ set(h,10,signed_madd(reg(h,11),reg(h,12),reg(h,10)));break;
        case 0x8ea08: /* F940054B LDR X11,[X10,#8] */ set(h,11,read_word(h,reg(h,10)+8,8));break;
        case 0x8ea0c: /* 9AC9256C LSR X12,X11,X9 */ set(h,12,reg(h,11)>>(reg(h,9)&63));break;
        case 0x8ea10: /* 36000E0C TBZ W12,#0,8EBD0 */ if(!(reg(h,12)&1))next=S(8ebd0);break;
        case 0x8ea14: /* F9400158 LDR X24,[X10] */ set(h,24,read_word(h,reg(h,10),8));break;
        case 0x8ea18: /* B4001058 CBZ X24,8EC20 */ if(!reg(h,24))next=S(8ec20);break;
        case 0x8ea1c: /* 36081168 TBZ W8,#1,8EC48 */ if(!(reg(h,8)&2))next=S(8ec48);break;
        case 0x8ea20: /* F94222A8 LDR X8,[X21,#440] */ set(h,8,read_word(h,reg(h,21)+0x440,8));break;
        case 0x8ea24: /* F100051F CMP X8,#1 */ compare(h,reg(h,8),1,64);break;
        case 0x8ea28: /* 54000641 B.NE 8EAF0 */ if(condition(h,1))next=S(8eaf0);break;
        case 0x8ea2c: /* F94226B4 LDR X20,[X21,#448] */ set(h,20,read_word(h,reg(h,21)+0x448,8));break;
        case 0x8ea30: /* AA1403E0 MOV X0,X20 */ move(h,0,20);break;
        case 0x8ea34: /* 97FFF5DD BL 8C1A8 */ pending_call(h,S(8c1a8));break;
        case 0x8ea9c: /* D53CD055 MRS X21,TPIDR_EL2 */ set(h,21,mrs(h,UINT64_C(0xd53cd055)));break;
        case 0x8eaa0: /* 17FFFFA9 B 8E944 */ next=S(8e944);break;
        case 0x8eaa4: /* F90003E8 STR X8,[SP] */ write_word(h,reg(h,31),8,h->s.x[8]);break;
        case 0x8eaa8: /* 70BFE040 ADR X0,E6B3 */ set(h,0,S(e6b3));break;
        case 0x8eaac: /* D503201F NOP */ break;
        case 0x8eab0: /* 940017F5 BL 94A84 */ pending_call(h,S(94a84));break;
        case 0x8eab4: /* F90003E0 STR X0,[SP] */ write_word(h,reg(h,31),8,h->s.x[0]);break;
        case 0x8eab8: /* 30BFE060 ADR X0,E6C5 */ set(h,0,S(e6c5));break;
        case 0x8eabc: /* D503201F NOP */ break;
        case 0x8eac0: /* 940017F1 BL 94A84 */ pending_call(h,S(94a84));break;
        case 0x8eac4: /* F90003F6 STR X22,[SP] */ write_word(h,reg(h,31),8,h->s.x[22]);break;
        case 0x8eac8: /* 10BFE0A0 ADR X0,E6DC */ set(h,0,S(e6dc));break;
        case 0x8eacc: /* D503201F NOP */ break;
        case 0x8ead0: /* 940017ED BL 94A84 */ pending_call(h,S(94a84));break;
        case 0x8ead4: /* 50BFE4C9 ADR X9,E76E */ set(h,9,S(e76e));break;
        case 0x8ead8: /* D503201F NOP */ break;
        case 0x8eadc: /* A9014FE0 STP X0,X19,[SP,#10] */ pair(h,reg(h,31)+0x10,0,19);break;
        case 0x8eae0: /* A90023E9 STP X9,X8,[SP] */ pair(h,reg(h,31),9,8);break;
        case 0x8eae4: /* 70BFE060 ADR X0,E6F3 */ set(h,0,S(e6f3));break;
        case 0x8eae8: /* D503201F NOP */ break;
        case 0x8eaec: /* 940017D6 BL 94A44 */ pending_call(h,S(94a44));break;
        case 0x8ebd0: /* 30BFD2E8 ADR X8,E62D */ set(h,8,S(e62d));break;
        case 0x8ebd4: /* D503201F NOP */ break;
        case 0x8ebd8: /* 70BFD20A ADR X10,E61B */ set(h,10,S(e61b));break;
        case 0x8ebdc: /* D503201F NOP */ break;
        case 0x8ebe0: /* A903CFE8 STP X8,X19,[SP,#38] */ pair(h,reg(h,31)+0x38,8,19);break;
        case 0x8ebe4: /* A902AFEA STP X10,X11,[SP,#28] */ pair(h,reg(h,31)+0x28,10,11);break;
        case 0x8ebe8: /* F90013E9 STR X9,[SP,#20] */ write_word(h,reg(h,31)+0x20,8,h->s.x[9]);break;
        case 0x8ebec: /* 30BFD108 ADR X8,E60D */ set(h,8,S(e60d));break;
        case 0x8ebf0: /* D503201F NOP */ break;
        case 0x8ebf4: /* 528054E9 MOV W9,#2A7 */ set(h,9,0x2a7);break;
        case 0x8ebf8: /* 50BFD04A ADR X10,E602 */ set(h,10,S(e602));break;
        case 0x8ebfc: /* D503201F NOP */ break;
        case 0x8ec00: /* A90123E9 STP X9,X8,[SP,#10] */ pair(h,reg(h,31)+0x10,9,8);break;
        case 0x8ec04: /* 10BFCF48 ADR X8,E5EC */ set(h,8,S(e5ec));break;
        case 0x8ec08: /* D503201F NOP */ break;
        case 0x8ec0c: /* 10C00A81 ADR X1,ED5C */ set(h,1,S(ed5c));break;
        case 0x8ec10: /* D503201F NOP */ break;
        case 0x8ec14: /* A9002BE8 STP X8,X10,[SP] */ pair(h,reg(h,31),8,10);break;
        case 0x8ec18: /* 52800460 MOV W0,#23 */ set(h,0,0x23);break;
        case 0x8ec1c: /* 94001792 BL 94A64 */ pending_call(h,S(94a64));break;
        case 0x8ec48: /* 3910E2B6 STRB W22,[X21,#438] */ write_word(h,reg(h,21)+0x438,1,h->s.x[22]);break;
        case 0x8ec4c: /* 529AFC28 MOV W8,#D7E1 */ set(h,8,0xd7e1);break;
        case 0x8ec50: /* AA1303E0 MOV X0,X19 */ move(h,0,19);break;
        case 0x8ec54: /* AA1803E1 MOV X1,X24 */ move(h,1,24);break;
        case 0x8ec58: /* 1000005E ADR X30,8EC60 */ set(h,30,S(8ec60));break;
        case 0x8ec5c: /* D71F0AE8 BRAA X23,X8 */ next=action(h,23,UINT64_C(0xd71f0ae8),reg(h,23),reg(h,8));break;

        case 0x6021c: /* D53EFB28 MRS X8,TPIDR_GL2 */ set(h,8,mrs(h,UINT64_C(0xd53efb28)));break;
        case 0x60220: /* 91104108 ADD X8,X8,#410 */ set(h,8,reg(h,8)+0x410);break;
        case 0x60224: /* 9107C11F ADD SP,X8,#1F0 */ set(h,31,reg(h,8)+0x1f0);break;
        case 0x60228: /* F9400909 LDR X9,[X8,#10] */ set(h,9,read_word(h,reg(h,8)+0x10,8));break;
        case 0x6022c: /* D50040BF MSR SPSEL,#0 */ set(h,31,action(h,13,UINT64_C(0xd50040bf),0,reg(h,31)));break;
        case 0x60230: /* 9100013F MOV SP,X9 */ set(h,31,reg(h,9));break;
        case 0x60234: /* F940190A LDR X10,[X8,#30] */ set(h,10,read_word(h,reg(h,8)+0x30,8));break;
        case 0x60238: /* D100054A SUB X10,X10,#1 */ set(h,10,reg(h,10)-1);break;
        case 0x6023c: /* F100055F CMP X10,#1 */ compare(h,reg(h,10),1,64);break;
        case 0x60240: /* 5400000C B.GT . */ if(condition(h,12))next=h->pc;break;
        case 0x60244: /* F100055F CMP X10,#1 */ compare(h,reg(h,10),1,64);break;
        case 0x60248: /* 5400000C B.GT . */ if(condition(h,12))next=h->pc;break;
        case 0x6024c: /* 54000060 B.EQ 60258 */ if(condition(h,0))next=S(60258);break;
        case 0x60250: /* 9101E109 ADD X9,X8,#78 */ set(h,9,reg(h,8)+0x78);break;
        case 0x60254: /* 14000002 B 6025C */ next=S(6025c);break;
        case 0x60258: /* 9104C109 ADD X9,X8,#130 */ set(h,9,reg(h,8)+0x130);break;
        case 0x6025c: /* A949793D LDP X29,X30,[X9,#90] */ load_pair(h,reg(h,9)+0x90,29,30);break;
        case 0x60260: /* A9BF7BFD STP X29,X30,[SP,#-10]! */ {
            U address=reg(h,31)-16;pair(h,address,29,30);set(h,31,address);break;
        }
        case 0x60264: /* 910003FD MOV X29,SP */ set(h,29,reg(h,31));break;
        case 0x60268: /* D63F0020 BLR X1 */ {
            U target=reg(h,1);
            if(target!=S(8efc8))pending_call(h,target);
            set(h,30,next);next=target;break;
        }

        case 0x8efc8: /* D503237F PACIBSP */ set(h,30,action(h,17,UINT64_C(0xd503237f),reg(h,30),reg(h,31)));break;
        case 0x8efcc: /* D10183FF SUB SP,SP,#60 */ set(h,31,reg(h,31)-0x60);break;
        case 0x8efd0: /* A9057BFD STP X29,X30,[SP,#50] */ {
            U address=reg(h,31)+0x50;pair(h,address,29,30);
            h->decoder_spill=address;h->decoder_tags=h->s.known_mask&(BIT(29)|BIT(30));
            h->decoder_spill_valid=1;break;
        }
        case 0x8efd4: /* 910143FD ADD X29,SP,#50 */ set(h,29,reg(h,31)+0x50);break;
        case 0x8efd8: /* D53EFB29 MRS X9,TPIDR_GL2 */ set(h,9,mrs(h,UINT64_C(0xd53efb29)));break;
        case 0x8efdc: /* F27B081F TST X0,#E0 */ test(h,reg(h,0)&0xe0);break;
        case 0x8efe0: /* 540007C1 B.NE 8F0D8 */ if(condition(h,1))next=S(8f0d8);break;
        case 0x8efe4: /* D3609C08 UBFX X8,X0,#20,#8 */ set(h,8,(reg(h,0)>>32)&255);break;
        case 0x8efe8: /* 71001D1F CMP W8,#7 */ compare(h,reg(h,8),7,32);break;
        case 0x8efec: /* 54000BC8 B.HI 8F164 */ if(condition(h,8))next=S(8f164);break;
        case 0x8eff0: /* AA0803F0 MOV X16,X8 */ move(h,16,8);break;
        case 0x8eff4: /* F1001E1F CMP X16,#7 */ compare(h,reg(h,16),7,64);break;
        case 0x8eff8: /* 9A9F9210 CSEL X16,X16,XZR,LS */ if(!condition(h,9))set(h,16,0);break;
        case 0x8effc: /* 10000DF1 ADR X17,8F1B8 */ set(h,17,S(8f1b8));break;
        case 0x8f000: /* D503201F NOP */ break;
        case 0x8f004: /* B8B07A30 LDRSW X16,[X17,X16,LSL#2] */ set(h,16,(U)(int64_t)(int32_t)read_word(h,reg(h,17)+(reg(h,16)<<2),4));break;
        case 0x8f008: /* 10000011 ADR X17,8F008 */ set(h,17,S(8f008));break;
        case 0x8f00c: /* 8B100230 ADD X16,X17,X16 */ set(h,16,reg(h,17)+reg(h,16));break;
        case 0x8f010: /* D61F0200 BR X16 */ next=reg(h,16);break;
        case 0x8f014: /* D503249F BTI J */ break;
        case 0x8f018: /* 10E640C9 ADR X9,5B830 */ set(h,9,S(5b830));break;
        case 0x8f01c: /* D503201F NOP */ break;
        case 0x8f020: /* 14000026 B 8F0B8 */ next=S(8f0b8);break;
        case 0x8f024: /* D503249F BTI J */ break;
        case 0x8f028: /* 10E65049 ADR X9,5BA30 */ set(h,9,S(5ba30));break;
        case 0x8f02c: /* D503201F NOP */ break;
        case 0x8f030: /* 14000022 B 8F0B8 */ next=S(8f0b8);break;
        case 0x8f034: /* D503249F BTI J */ break;
        case 0x8f038: /* 528000CA MOV W10,#6 */ set(h,10,6);break;
        case 0x8f03c: /* F9020D2A STR X10,[X9,#418] */ write_word(h,reg(h,9)+0x418,8,h->s.x[10]);break;
        case 0x8f040: /* 10E4D3C9 ADR X9,58AB8 */ set(h,9,S(58ab8));break;
        case 0x8f044: /* D503201F NOP */ break;
        case 0x8f048: /* 1400001C B 8F0B8 */ next=S(8f0b8);break;
        case 0x8f04c: /* D503249F BTI J */ break;
        case 0x8f050: /* 528000CA MOV W10,#6 */ set(h,10,6);break;
        case 0x8f054: /* F9020D2A STR X10,[X9,#418] */ write_word(h,reg(h,9)+0x418,8,h->s.x[10]);break;
        case 0x8f058: /* 10E4DB09 ADR X9,58BB8 */ set(h,9,S(58bb8));break;
        case 0x8f05c: /* D503201F NOP */ break;
        case 0x8f060: /* 14000016 B 8F0B8 */ next=S(8f0b8);break;
        case 0x8f064: /* D503249F BTI J */ break;
        case 0x8f068: /* 10E64649 ADR X9,5B930 */ set(h,9,S(5b930));break;
        case 0x8f06c: /* D503201F NOP */ break;
        case 0x8f070: /* 14000012 B 8F0B8 */ next=S(8f0b8);break;
        case 0x8f074: /* D503249F BTI J */ break;
        case 0x8f078: /* 5280004A MOV W10,#2 */ set(h,10,2);break;
        case 0x8f07c: /* F9020D2A STR X10,[X9,#418] */ write_word(h,reg(h,9)+0x418,8,h->s.x[10]);break;
        case 0x8f080: /* 10E4C989 ADR X9,589B0 */ set(h,9,S(589b0));break;
        case 0x8f084: /* D503201F NOP */ break;
        case 0x8f088: /* 1400000C B 8F0B8 */ next=S(8f0b8);break;
        case 0x8f08c: /* D503249F BTI J */ break;
        case 0x8f090: /* 5280006A MOV W10,#3 */ set(h,10,3);break;
        case 0x8f094: /* F9020D2A STR X10,[X9,#418] */ write_word(h,reg(h,9)+0x418,8,h->s.x[10]);break;
        case 0x8f098: /* 10E4BF09 ADR X9,58878 */ set(h,9,S(58878));break;
        case 0x8f09c: /* D503201F NOP */ break;
        case 0x8f0a0: /* 14000006 B 8F0B8 */ next=S(8f0b8);break;
        case 0x8f0a4: /* D503249F BTI J */ break;
        case 0x8f0a8: /* 5280008A MOV W10,#4 */ set(h,10,4);break;
        case 0x8f0ac: /* F9020D2A STR X10,[X9,#418] */ write_word(h,reg(h,9)+0x418,8,h->s.x[10]);break;
        case 0x8f0b0: /* 10E47A89 ADR X9,58000 */ set(h,9,S(58000));break;
        case 0x8f0b4: /* D503201F NOP */ break;
        case 0x8f0b8: /* 8B200D29 ADD X9,X9,W0,UXTB#3 */ set(h,9,reg(h,9)+((reg(h,0)&255)<<3));break;
        case 0x8f0bc: /* F9400129 LDR X9,[X9] */ set(h,9,read_word(h,reg(h,9),8));break;
        case 0x8f0c0: /* B4000289 CBZ X9,8F110 */ if(!reg(h,9))next=S(8f110);break;
        case 0x8f0c4: /* AA0903E0 MOV X0,X9 */ move(h,0,9);break;
        case 0x8f0c8: /* A9457BFD LDP X29,X30,[SP,#50] */ {
            U address=reg(h,31)+0x50;load_pair(h,address,29,30);
            U tags=h->decoder_spill_valid&&address==h->decoder_spill?h->decoder_tags:0;
            h->s.known_mask=(h->s.known_mask&~(BIT(29)|BIT(30)))|tags;break;
        }
        case 0x8f0cc: /* 910183FF ADD SP,SP,#60 */ set(h,31,reg(h,31)+0x60);break;
        case 0x8f0d0: /* D50323FF AUTIBSP */ set(h,30,action(h,22,UINT64_C(0xd50323ff),reg(h,30),reg(h,31)));break;
        case 0x8f0d4: /* 17FF447E B 602CC */ next=S(602cc);break;
        case 0x8f0d8: /* 39504128 LDRB W8,[X9,#410] */ set(h,8,read_word(h,reg(h,9)+0x410,1));break;
        case 0x8f0dc: /* D3609C09 UBFX X9,X0,#20,#8 */ set(h,9,(reg(h,0)>>32)&255);break;
        case 0x8f0e0: /* 92401C0A AND X10,X0,#FF */ set(h,10,reg(h,0)&255);break;
        case 0x8f0e4: /* F90023EA STR X10,[SP,#40] */ write_word(h,reg(h,31)+0x40,8,h->s.x[10]);break;
        case 0x8f0e8: /* 10BFBF6A ADR X10,E8D4 */ set(h,10,S(e8d4));break;
        case 0x8f0ec: /* D503201F NOP */ break;
        case 0x8f0f0: /* 30BFB8EB ADR X11,E80D */ set(h,11,S(e80d));break;
        case 0x8f0f4: /* D503201F NOP */ break;
        case 0x8f0f8: /* A9032BE9 STP X9,X10,[SP,#30] */ pair(h,reg(h,31)+0x30,9,10);break;
        case 0x8f0fc: /* A9022FE8 STP X8,X11,[SP,#20] */ pair(h,reg(h,31)+0x20,8,11);break;
        case 0x8f100: /* 70BFBDC8 ADR X8,E8BB */ set(h,8,S(e8bb));break;
        case 0x8f104: /* D503201F NOP */ break;
        case 0x8f108: /* 52808009 MOV W9,#400 */ set(h,9,0x400);break;
        case 0x8f10c: /* 1400000C B 8F13C */ next=S(8f13c);break;
        case 0x8f110: /* 92401C0B AND X11,X0,#FF */ set(h,11,reg(h,0)&255);break;
        case 0x8f114: /* 10BFBE09 ADR X9,E8D4 */ set(h,9,S(e8d4));break;
        case 0x8f118: /* D503201F NOP */ break;
        case 0x8f11c: /* 30BFB78A ADR X10,E80D */ set(h,10,S(e80d));break;
        case 0x8f120: /* D503201F NOP */ break;
        case 0x8f124: /* A903AFE9 STP X9,X11,[SP,#38] */ pair(h,reg(h,31)+0x38,9,11);break;
        case 0x8f128: /* A902A3EA STP X10,X8,[SP,#28] */ pair(h,reg(h,31)+0x28,10,8);break;
        case 0x8f12c: /* F90013E0 STR X0,[SP,#20] */ write_word(h,reg(h,31)+0x20,8,h->s.x[0]);break;
        case 0x8f130: /* 30BFA7E8 ADR X8,E62D */ set(h,8,S(e62d));break;
        case 0x8f134: /* D503201F NOP */ break;
        case 0x8f138: /* 528084C9 MOV W9,#426 */ set(h,9,0x426);break;
        case 0x8f13c: /* 50BFA62A ADR X10,E602 */ set(h,10,S(e602));break;
        case 0x8f140: /* D503201F NOP */ break;
        case 0x8f144: /* A90123E9 STP X9,X8,[SP,#10] */ pair(h,reg(h,31)+0x10,9,8);break;
        case 0x8f148: /* 30BFBB28 ADR X8,E8AD */ set(h,8,S(e8ad));break;
        case 0x8f14c: /* D503201F NOP */ break;
        case 0x8f150: /* 10BFE061 ADR X1,ED5C */ set(h,1,S(ed5c));break;
        case 0x8f154: /* D503201F NOP */ break;
        case 0x8f158: /* A9002BE8 STP X8,X10,[SP] */ pair(h,reg(h,31),8,10);break;
        case 0x8f15c: /* 528004C0 MOV W0,#26 */ set(h,0,0x26);break;
        case 0x8f160: /* 94001641 BL 94A64 */ pending_call(h,S(94a64));break;
        case 0x8f164: /* 92401C0B AND X11,X0,#FF */ set(h,11,reg(h,0)&255);break;
        case 0x8f168: /* 10BFBB69 ADR X9,E8D4 */ set(h,9,S(e8d4));break;
        case 0x8f16c: /* D503201F NOP */ break;
        case 0x8f170: /* 30BFB4EA ADR X10,E80D */ set(h,10,S(e80d));break;
        case 0x8f174: /* D503201F NOP */ break;
        case 0x8f178: /* A903AFE9 STP X9,X11,[SP,#38] */ pair(h,reg(h,31)+0x38,9,11);break;
        case 0x8f17c: /* A902A3EA STP X10,X8,[SP,#28] */ pair(h,reg(h,31)+0x28,10,8);break;
        case 0x8f180: /* 30BFA568 ADR X8,E62D */ set(h,8,S(e62d));break;
        case 0x8f184: /* D503201F NOP */ break;
        case 0x8f188: /* 52808449 MOV W9,#422 */ set(h,9,0x422);break;
        case 0x8f18c: /* 50BFA3AA ADR X10,E602 */ set(h,10,S(e602));break;
        case 0x8f190: /* D503201F NOP */ break;
        case 0x8f194: /* A90183E8 STP X8,X0,[SP,#18] */ pair(h,reg(h,31)+0x18,8,0);break;
        case 0x8f198: /* A900A7EA STP X10,X9,[SP,#8] */ pair(h,reg(h,31)+8,10,9);break;
        case 0x8f19c: /* 30BFB888 ADR X8,E8AD */ set(h,8,S(e8ad));break;
        case 0x8f1a0: /* D503201F NOP */ break;
        case 0x8f1a4: /* 10BFDDC1 ADR X1,ED5C */ set(h,1,S(ed5c));break;
        case 0x8f1a8: /* D503201F NOP */ break;
        case 0x8f1ac: /* F90003E8 STR X8,[SP] */ write_word(h,reg(h,31),8,h->s.x[8]);break;
        case 0x8f1b0: /* 528004E0 MOV W0,#27 */ set(h,0,0x27);break;
        case 0x8f1b4: /* 9400162C BL 94A64 */ pending_call(h,S(94a64));break;

        case 0x602cc: /* D503237F PACIBSP */ set(h,30,action(h,17,UINT64_C(0xd503237f),reg(h,30),reg(h,31)));break;
        case 0x602d0: /* A9BF7BFD STP X29,X30,[SP,#-10]! */ {
            U address=reg(h,31)-16;pair(h,address,29,30);set(h,31,address);break;
        }
        case 0x602d4: /* 910003FD MOV X29,SP */ set(h,29,reg(h,31));break;
        case 0x602d8: /* AA0003EB MOV X11,X0 */ move(h,11,0);break;
        case 0x602dc: /* D53EFB28 MRS X8,TPIDR_GL2 */ set(h,8,mrs(h,UINT64_C(0xd53efb28)));break;
        case 0x602e0: /* 91104108 ADD X8,X8,#410 */ set(h,8,reg(h,8)+0x410);break;
        case 0x602e4: /* 9100E109 ADD X9,X8,#38 */ set(h,9,reg(h,8)+0x38);break;
        case 0x602e8: /* A9400520 LDP X0,X1,[X9] */ load_pair(h,reg(h,9),0,1);break;
        case 0x602ec: /* A9410D22 LDP X2,X3,[X9,#10] */ load_pair(h,reg(h,9)+0x10,2,3);break;
        case 0x602f0: /* A9421524 LDP X4,X5,[X9,#20] */ load_pair(h,reg(h,9)+0x20,4,5);break;
        case 0x602f4: /* A9431D26 LDP X6,X7,[X9,#30] */ load_pair(h,reg(h,9)+0x30,6,7);break;
        case 0x602f8: /* F9401909 LDR X9,[X8,#30] */ set(h,9,read_word(h,reg(h,8)+0x30,8));break;
        case 0x602fc: /* F100053F CMP X9,#1 */ compare(h,reg(h,9),1,64);break;
        case 0x60300: /* 540000C1 B.NE 60318 */ if(condition(h,1))next=S(60318);break;
        case 0x60304: /* 9101E108 ADD X8,X8,#78 */ set(h,8,reg(h,8)+0x78);break;
        case 0x60308: /* F9405908 LDR X8,[X8,#B0] */ set(h,8,read_word(h,reg(h,8)+0xb0,8));break;
        case 0x6030c: /* 927A0D08 AND X8,X8,#3C0 */ set(h,8,reg(h,8)&0x3c0);break;
        case 0x60310: /* B2770108 ORR X8,X8,#200 */ set(h,8,reg(h,8)|0x200);break;
        case 0x60314: /* 14000002 B 6031C */ next=S(6031c);break;
        case 0x60318: /* D2807808 MOV X8,#3C0 */ set(h,8,0x3c0);break;
        case 0x6031c: /* D51B4228 MSR DAIF,X8 */ (void)action(h,13,UINT64_C(0xd51b4228),reg(h,8),reg(h,31));break;
        /* 60320 D63F097F BLRAAZ X11 is bound by the caller but not retired. */
        default:halt(h,4,h->pc,0);
        }
        h->steps++;h->pc=next;
    }
}
int vm_sptm_fixups_dispatch_reference(const mapper_bus *bus,U base,U entry,
    const sptm_boot_allocate_state *input,U limit,sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out,U *steps) {
    if(!bus||!input||!result||!out||!steps)return 1;
    memset(result,0,sizeof(*result));*steps=0;
    Context h={.bus=bus,.s=*input,.r=result,.base=base,.pc=entry,.limit=limit};
    execute(&h);*out=h.s;*steps=h.steps;result->value=h.s.x[0];
    return(int)result->status;
}
