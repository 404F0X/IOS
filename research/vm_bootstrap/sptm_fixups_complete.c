/* Fixed sptm.t8132.release: __TEXT_EXEC vmoff60000/fileoff5C000.
 * GXF_ENTER is an actual stored source field, not a selected output frame.
 * The ordinary GENTER imm0 path saves GPRs before the first SIMD dependency.
 * Request15's static authenticated slot is5B830+15*8, target76248; actual
 * dispatcher authentication remains the caller's responsibility. */
#include "sptm_fixups_complete.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    sptm_boot_allocate_state s;
    sptm_fixups_simd_state simd;
    unsigned simd_enabled;
    sptm_io_ranges_result *r;
    U base,pc,step_limit,steps;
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
    h->r->reads++;return width==1?(uint8_t)value:width==2?(uint16_t)value:
        width==4?(uint32_t)value:value;
}
static void write_word(Context *h,U address,U value) {
    if(!h->bus->write||!h->bus->write(h->bus->opaque,h->pc,address,8,value))
        halt(h,2,address,8);
    h->r->writes++;
}
static void pair(Context *h,U address,unsigned a,unsigned b) {
    /* Saving registers preserves their physical values and existing tags. */
    write_word(h,address,h->s.x[a]);write_word(h,address+8,h->s.x[b]);
}
static void simd_pair(Context *h,U offset,unsigned first) {
    if(!h->simd_enabled)halt(h,4,h->pc,0);
    for(unsigned n=first;n<first+2;n++)
        if(!(h->simd.known_mask&BIT(n)))halt(h,5,40+n,8);
    U address=reg(h,9)+offset;
    write_word(h,address,h->simd.d[first]);
    write_word(h,address+8,h->simd.d[first+1]);
}
static U action(Context *h,unsigned kind,U word,U operand,U modifier) {
    U value=modifier;h->r->actions++;
    if(!h->bus->action||!h->bus->action(h->bus->opaque,kind,h->pc,operand,&value))
        halt(h,3,word,0);
    return value;
}
static void compare(Context *h,U a,U b) {
    U value=a-b;
    h->s.nzcv=((value>>63)<<3)|(!value?4:0)|(a>=b?2:0)|
        (((a^b)&(a^value))>>63);
    h->s.nzcv_known=1;
}
static unsigned equal(Context *h) {
    if(!h->s.nzcv_known)halt(h,5,32,0);
    return !!(h->s.nzcv&4);
}
static unsigned greater(Context *h) {
    if(!h->s.nzcv_known)halt(h,5,32,0);
    U f=h->s.nzcv;return !(f&4)&&((f>>3)&1)==(f&1);
}
static void pending_call(Context *h,U target) {
    U ret=h->pc+4;
    h->r->pending=(service_table_call){.pc=h->pc,.target=target,.return_pc=ret,
        .defined_argument_mask=h->s.known_mask&255};
    memcpy(h->r->pending.arguments,h->s.x,sizeof(h->r->pending.arguments));
    set(h,30,ret);h->steps++;h->pc=target;halt(h,4,target,0);
}
static void execute(Context *h) {
    if(setjmp(h->fault))return;
    for(;;){
        if(h->steps>=h->step_limit)halt(h,6,0,0);
        U next=h->pc+4;
        switch(h->pc-h->base){
        case 0x603f8: /* D500409F MSR PAN,#0 */ (void)action(h,13,UINT64_C(0xd500409f),0,0);break;
        case 0x603fc: /* D53EFAA8 MRS X8,ESR_GL1 */ set(h,8,action(h,12,UINT64_C(0xd53efaa8),UINT64_C(0xd53efaa8),0));break;
        case 0x60400: /* 92401108 AND X8,X8,#1F */ set(h,8,reg(h,8)&31);break;
        case 0x60404: /* 900001E9 ADRP X9,#9C000 */ set(h,9,S(9c000));break;
        case 0x60408: /* 79402929 LDRH W9,[X9,#14] */ set(h,9,read_word(h,reg(h,9)+0x14,2));break;
        case 0x6040c: /* 367801C9 TBZ W9,#15,60444 */ if(!(reg(h,9)&BIT(15)))next=S(60444);break;
        case 0x60410: /* F100011F CMP X8,#0 */ compare(h,reg(h,8),0);break;
        case 0x60414: /* 540023C0 B.EQ 6088C */ if(equal(h))next=S(6088c);break;
        case 0x60418: /* F100051F CMP X8,#1 */ compare(h,reg(h,8),1);break;
        case 0x6041c: /* 54001200 B.EQ 6065C */ if(equal(h))next=S(6065c);break;
        case 0x60420: /* F100091F CMP X8,#2 */ compare(h,reg(h,8),2);break;
        case 0x60424: /* 54000520 B.EQ 604C8 */ if(equal(h))next=S(604c8);break;
        case 0x60428: /* F1000D1F CMP X8,#3 */ compare(h,reg(h,8),3);break;
        case 0x6042c: /* 54000B80 B.EQ 6059C */ if(equal(h))next=S(6059c);break;
        case 0x60430: /* F100111F CMP X8,#4 */ compare(h,reg(h,8),4);break;
        case 0x60434: /* 54001C40 B.EQ 607BC */ if(equal(h))next=S(607bc);break;
        case 0x60438: /* D29BD5A0 MOV X0,#DEAD */ set(h,0,0xdead);break;
        case 0x60444: /* D53EFB2A MRS X10,TPIDR_GL2 */ set(h,10,action(h,12,UINT64_C(0xd53efb2a),UINT64_C(0xd53efb2a),0));break;
        case 0x60448: /* B94DC94A LDR W10,[X10,#DC8] */ set(h,10,read_word(h,reg(h,10)+0xdc8,4));break;
        case 0x6044c: /* EB0A013F CMP X9,X10 */ compare(h,reg(h,9),reg(h,10));break;
        case 0x60450: /* 540001C0 B.EQ 60488 */ if(equal(h))next=S(60488);break;
        case 0x60488: /* F100011F CMP X8,#0 */ compare(h,reg(h,8),0);break;
        case 0x6048c: /* 54002000 B.EQ 6088C */ if(equal(h))next=S(6088c);break;
        case 0x60490: /* F100051F CMP X8,#1 */ compare(h,reg(h,8),1);break;
        case 0x60494: /* 540013C0 B.EQ 6070C */ if(equal(h))next=S(6070c);break;
        case 0x6088c: /* D53EFB28 MRS X8,TPIDR_GL2 */ set(h,8,action(h,12,UINT64_C(0xd53efb28),UINT64_C(0xd53efb28),0));break;
        case 0x60890: /* 91104108 ADD X8,X8,#410 */ set(h,8,reg(h,8)+0x410);break;
        case 0x60894: /* F9401909 LDR X9,[X8,#30] */ set(h,9,read_word(h,reg(h,8)+0x30,8));break;
        case 0x60898: /* F100013F CMP X9,#0 */ compare(h,reg(h,9),0);break;
        case 0x6089c: /* 54000001 B.NE . */ if(!equal(h))next=h->pc;break;
        case 0x608a0: /* 9100E109 ADD X9,X8,#38 */ set(h,9,reg(h,8)+0x38);break;
        case 0x608a4: /* A9000520 STP X0,X1,[X9] */ pair(h,reg(h,9),0,1);break;
        case 0x608a8: /* A9010D22 STP X2,X3,[X9,#10] */ pair(h,reg(h,9)+0x10,2,3);break;
        case 0x608ac: /* A9021524 STP X4,X5,[X9,#20] */ pair(h,reg(h,9)+0x20,4,5);break;
        case 0x608b0: /* A9031D26 STP X6,X7,[X9,#30] */ pair(h,reg(h,9)+0x30,6,7);break;
        case 0x608b4: /* F940190A LDR X10,[X8,#30] */ set(h,10,read_word(h,reg(h,8)+0x30,8));break;
        case 0x608b8: /* F100055F CMP X10,#1 */ compare(h,reg(h,10),1);break;
        case 0x608bc: /* 5400000C B.GT . */ if(greater(h))next=h->pc;break;
        case 0x608c0: /* F100055F CMP X10,#1 */ compare(h,reg(h,10),1);break;
        case 0x608c4: /* 5400000C B.GT . */ if(greater(h))next=h->pc;break;
        case 0x608c8: /* 54000060 B.EQ 608D4 */ if(equal(h))next=S(608d4);break;
        case 0x608cc: /* 9101E109 ADD X9,X8,#78 */ set(h,9,reg(h,8)+0x78);break;
        case 0x608d0: /* 14000002 B 608D8 */ next=S(608d8);break;
        case 0x608d4: /* 9104C109 ADD X9,X8,#130 */ set(h,9,reg(h,8)+0x130);break;
        case 0x608d8: /* A9005133 STP X19,X20,[X9] */ pair(h,reg(h,9),19,20);break;
        case 0x608dc: /* A9015935 STP X21,X22,[X9,#10] */ pair(h,reg(h,9)+0x10,21,22);break;
        case 0x608e0: /* A9026137 STP X23,X24,[X9,#20] */ pair(h,reg(h,9)+0x20,23,24);break;
        case 0x608e4: /* A9036939 STP X25,X26,[X9,#30] */ pair(h,reg(h,9)+0x30,25,26);break;
        case 0x608e8: /* A904713B STP X27,X28,[X9,#40] */ pair(h,reg(h,9)+0x40,27,28);break;
        case 0x608ec: /* A909793D STP X29,X30,[X9,#90] */ pair(h,reg(h,9)+0x90,29,30);break;
        /* The additive API supplies actual own low64 SIMD lanes. */
        case 0x608f0: /* 6D052528 STP D8,D9,[X9,#50] */ simd_pair(h,0x50,0);break;
        case 0x608f4: /* 6D062D2A STP D10,D11,[X9,#60] */ simd_pair(h,0x60,2);break;
        case 0x608f8: /* 6D07352C STP D12,D13,[X9,#70] */ simd_pair(h,0x70,4);break;
        case 0x608fc: /* 6D083D2E STP D14,D15,[X9,#80] */ simd_pair(h,0x80,6);break;
        case 0x60900: /* 9100054A ADD X10,X10,#1 */ set(h,10,reg(h,10)+1);break;
        case 0x60904: /* F900190A STR X10,[X8,#30] */ write_word(h,reg(h,8)+0x30,reg(h,10));break;
        case 0x60908: /* D53EFA6A MRS X10,SPSR_GL1 */ set(h,10,action(h,12,UINT64_C(0xd53efa6a),UINT64_C(0xd53efa6a),0));break;
        case 0x6090c: /* F900592A STR X10,[X9,#B0] */ write_word(h,reg(h,9)+0xb0,reg(h,10));break;
        case 0x60910: /* D538410A MRS X10,SP_EL0 */ set(h,10,action(h,12,UINT64_C(0xd538410a),UINT64_C(0xd538410a),0));break;
        case 0x60914: /* F900512A STR X10,[X9,#A0] */ write_word(h,reg(h,9)+0xa0,reg(h,10));break;
        case 0x60918: /* D53EFACA MRS X10,ELR_GL1 */ set(h,10,action(h,12,UINT64_C(0xd53efaca),UINT64_C(0xd53efaca),0));break;
        case 0x6091c: /* F900552A STR X10,[X9,#A8] */ write_word(h,reg(h,9)+0xa8,reg(h,10));break;
        case 0x60920: /* F9400D09 LDR X9,[X8,#18] */ set(h,9,read_word(h,reg(h,8)+0x18,8));break;
        case 0x60924: /* 9100013F MOV SP,X9 */ set(h,31,reg(h,9));break;
        case 0x60928: { /* A9BF7BFD STP X29,X30,[SP,#-10]! */
            U address=reg(h,31)-0x10;pair(h,address,29,30);set(h,31,address);break;
        }
        case 0x6092c: /* 910003FD MOV X29,SP */ set(h,29,reg(h,31));break;
        case 0x60930: /* AA1003E0 MOV X0,X16 */ set(h,0,reg(h,16));break;
        case 0x60934: /* 1000005E ADR X30,6093C */ set(h,30,S(6093c));break;
        case 0x60938: /* 1400B94E B 8EE70 */ next=S(8ee70);break;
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
int vm_sptm_fixups_complete_bounded_reference(const mapper_bus *bus,U base,U entry,
    const sptm_boot_allocate_state *input,U limit,sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out,U *steps) {
    if(!bus||!input||!result||!out||!steps)return 1;
    memset(result,0,sizeof(*result));*steps=0;
    Context h={.bus=bus,.s=*input,.r=result,.base=base,.pc=entry,.step_limit=limit};
    execute(&h);*out=h.s;*steps=h.steps;result->value=h.s.x[0];
    return(int)result->status;
}
int vm_sptm_fixups_complete_with_simd_reference(const mapper_bus *bus,U base,U entry,
    const sptm_boot_allocate_state *input,const sptm_fixups_simd_state *simd,
    U limit,sptm_io_ranges_result *result,sptm_boot_allocate_state *out,U *steps) {
    if(!bus||!input||!result||!out||!steps)return 1;
    memset(result,0,sizeof(*result));*steps=0;
    Context h={.bus=bus,.s=*input,.r=result,.base=base,.pc=entry,.step_limit=limit,
        .simd_enabled=1};
    if(simd)h.simd=*simd;
    execute(&h);*out=h.s;*steps=h.steps;result->value=h.s.x[0];
    return(int)result->status;
}
