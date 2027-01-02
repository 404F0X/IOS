/* Fixed T8132 instructions: physical I/O record lookup, binary DT range
 * lookup and owner publication. Input tables and control values are live
 * Bus reads. No hardware access, mapping or callback success is inferred. */
#include "sptm_sart_map.h"
#include "sptm_qsort.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
typedef struct { U sp, lr, known; } Frame;
typedef struct {
    const mapper_bus *bus;
    U base, pc;
    sptm_boot_allocate_state *s;
    sptm_io_ranges_result *r;
    Frame frames[2];
    unsigned depth;
    U comparator_entry;
    sptm_bsearch_comparator_fn comparator_fn;
    jmp_buf fault;
} H;
#define S(x) (h->base + UINT64_C(0x##x))
#define BIT(n) (UINT64_C(1) << (n))
_Static_assert(sizeof(sptm_qsort_state) == sizeof(sptm_boot_allocate_state), "state ABI");

static void halt(H *h, unsigned status, U pc, U missing, U width) {
    h->r->status=status; h->r->stop=pc; h->r->missing=missing;
    h->r->width=width; h->r->value=h->s->x[0];
    longjmp(h->fault,1);
}
static U reg(H *h, unsigned n) {
    if(n==31){if(!h->s->sp_known)halt(h,5,h->pc,31,8);return h->s->sp;}
    if(!(h->s->known_mask&BIT(n)))halt(h,5,h->pc,n,8);
    return h->s->x[n];
}
static void set(H *h, unsigned n, U value) {
    h->s->x[n]=value; h->s->known_mask|=BIT(n);
}
static void move(H *h, unsigned to, unsigned from) {
    h->s->x[to]=h->s->x[from];
    h->s->known_mask=(h->s->known_mask&~BIT(to))|(((h->s->known_mask>>from)&1)<<to);
}
static void sp_set(H *h, U value) { h->s->sp=value;h->s->sp_known=1; }
static U read_value(H *h,U address,unsigned width) {
    U value=0;
    if(!h->bus||!h->bus->read||!h->bus->read(h->bus->opaque,h->pc,address,width,&value))
        halt(h,1,h->pc,address,width);
    h->r->reads++;
    return width==8?value:value&((BIT(width*8))-1);
}
static void write_value(H *h,U address,unsigned width,U value) {
    if(width<8)value&=BIT(width*8)-1;
    if(!h->bus||!h->bus->write||!h->bus->write(h->bus->opaque,h->pc,address,width,value))
        halt(h,2,h->pc,address,width);
    h->r->writes++;
}
static void spill(H *h,U address,unsigned first,unsigned second) {
    /* Saving opaque carriers does not consume their interpretation. */
    write_value(h,address,8,h->s->x[first]);
    write_value(h,address+8,8,h->s->x[second]);
}
static void load_pair(H *h,U address,unsigned first,unsigned second,unsigned restore) {
    U a=read_value(h,address,8),b=read_value(h,address+8,8);
    set(h,first,a);set(h,second,b);
    if(restore){
        if(!h->depth)halt(h,4,h->pc,h->pc,0);
        U mask=BIT(first)|BIT(second);
        h->s->known_mask=(h->s->known_mask&~mask)|(h->frames[h->depth-1].known&mask);
    }
}
static U sub(H *h,U a,U b,unsigned bits) {
    U mask=bits==32?UINT64_C(0xffffffff):UINT64_MAX;
    unsigned shift=bits-1;a&=mask;b&=mask;U value=(a-b)&mask;
    h->s->nzcv=((value>>shift)<<3)|(!value?4:0)|(a>=b?2:0)|
        ((((a^b)&(a^value))>>shift)&1);
    h->s->nzcv_known=1;return value;
}
enum { EQ,NE,HS,LO,HI,LS,GT };
static unsigned cond(H *h,unsigned c) {
    if(!h->s->nzcv_known)halt(h,5,h->pc,32,4);
    U f=h->s->nzcv;
    switch(c){
    case EQ:return(f&4)!=0;case NE:return(f&4)==0;
    case HS:return(f&2)!=0;case LO:return(f&2)==0;
    case HI:return(f&6)==2;case LS:return(f&6)!=2;
    default:return !(f&4)&&((f>>3&1)==(f&1));
    }
}
static void flags(H *h,U value){h->s->nzcv=value;h->s->nzcv_known=1;}
static U action(H *h,unsigned kind,U word,U operand,U modifier) {
    U value=modifier;h->r->actions++;
    if(!h->bus||!h->bus->action||!h->bus->action(h->bus->opaque,kind,h->pc,operand,&value))
        halt(h,3,h->pc,word,0);
    return value;
}
static void pac(H *h) {
    U lr=reg(h,30),sp=reg(h,31);
    if(h->depth==2)halt(h,4,h->pc,h->pc,0);
    U value=action(h,17,UINT64_C(0xd503237f),lr,sp);
    h->frames[h->depth++]=(Frame){sp,lr,h->s->known_mask};
    set(h,30,value);
}
static U retab(H *h) {
    if(!h->depth)halt(h,4,h->pc,h->pc,0);
    U next=action(h,18,UINT64_C(0xd65f0fff),reg(h,30),reg(h,31));
    Frame frame=h->frames[h->depth-1];
    if(next!=frame.lr||h->s->sp!=frame.sp)halt(h,4,next,next,0);
    h->depth--;return next;
}
static void pending(H *h,U target,unsigned mask,unsigned call) {
    h->r->pending=(service_table_call){.pc=h->pc,.target=target,
        .return_pc=call?h->pc+4:0,.defined_argument_mask=mask};
    memcpy(h->r->pending.arguments,h->s->x,sizeof(h->r->pending.arguments));
    if(call)set(h,30,h->pc+4);
    halt(h,4,target,target,0);
}
static void comparator(H *h,U target) {
    /* BLRAA has already authenticated this actor's original signed pointer. */
    if(target!=S(86660)){
        if(h->comparator_fn&&target==h->comparator_entry){
            U expected=reg(h,30),sp=reg(h,31);
            sptm_boot_allocate_state state;
            sptm_io_ranges_result result={0};
            int status=h->comparator_fn(h->bus,h->base,h->s,&result,&state);
            *h->s=state;
            h->r->reads+=result.reads;h->r->writes+=result.writes;h->r->actions+=result.actions;
            if(status||result.status){
                h->r->pending=result.pending;
                halt(h,result.status?result.status:(unsigned)status,
                    result.stop,result.missing,result.width);
            }
            if(!result.returned||result.stop!=expected||!h->s->sp_known||h->s->sp!=sp)
                halt(h,4,result.stop,result.stop,0);
            return;
        }
        h->r->pending=(service_table_call){.pc=h->pc,.target=target,
            .return_pc=h->pc+4,.defined_argument_mask=h->s->known_mask&3};
        memcpy(h->r->pending.arguments,h->s->x,sizeof(h->r->pending.arguments));
        halt(h,4,target,target,0);
    }
    (void)reg(h,0);(void)reg(h,1);
    sptm_qsort_state state;
    memcpy(&state,h->s,sizeof(state));
    sptm_qsort_result result={0};
    int status=vm_sptm_qsort_comparator_state_at_reference(h->bus,h->base,
        target,0,&state,&result);
    memcpy(h->s,&state,sizeof(state));
    h->r->reads+=result.reads;h->r->writes+=result.writes;h->r->actions+=result.actions;
    if(status){h->r->pending=result.pending;halt(h,(unsigned)status,result.stop,result.missing,result.width);}
}

/* H/result/state live in the caller; no modified automatic setjmp object
 * is read after longjmp. Both actual stack frames are retained on errors. */
static void execute(H *h) {
    if(setjmp(h->fault))return;
    for(;;){
        U next=h->pc+4;
        switch(h->pc-h->base){
        case 0x8d8f8: /* D503237F pacibsp */ pac(h);break;
        case 0x8d8fc: /* D10243FF sub sp,sp,#90 */ sp_set(h,reg(h,31)-0x90);break;
        case 0x8d900: /* A90467FA stp x26,x25,[sp,#40] */ spill(h,reg(h,31)+0x40,26,25);break;
        case 0x8d904: /* A9055FF8 stp x24,x23,[sp,#50] */ spill(h,reg(h,31)+0x50,24,23);break;
        case 0x8d908: /* A90657F6 stp x22,x21,[sp,#60] */ spill(h,reg(h,31)+0x60,22,21);break;
        case 0x8d90c: /* A9074FF4 stp x20,x19,[sp,#70] */ spill(h,reg(h,31)+0x70,20,19);break;
        case 0x8d910: /* A9087BFD stp x29,x30,[sp,#80] */ spill(h,reg(h,31)+0x80,29,30);break;
        case 0x8d914: /* 910203FD add x29,sp,#80 */ set(h,29,reg(h,31)+0x80);break;
        case 0x8d918: /* 100BD708 adr x8,#a53f8 */ set(h,8,S(a53f8));break;
        case 0x8d91c: /* D503201F nop */ break;
        case 0x8d920: /* F8BFC109 ldapr x9,[x8] */ set(h,9,read_value(h,reg(h,8),8));break;
        case 0x8d924: /* 37380D49 tbnz w9,#7,#8dacc */ if(reg(h,9)&0x80)next=S(8dacc);break;
        case 0x8d928: /* AA0103F5 mov x21,x1 */ move(h,21,1);break;
        case 0x8d92c: /* AA0003F3 mov x19,x0 */ move(h,19,0);break;
        case 0x8d930: /* D503201F nop */ break;
        case 0x8d934: /* 58E71069 ldr x9,#5bb40 */ set(h,9,read_value(h,S(5bb40),8));break;
        case 0x8d938: /* D503201F nop */ break;
        case 0x8d93c: /* 58E7106A ldr x10,#5bb48 */ set(h,10,read_value(h,S(5bb48),8));break;
        case 0x8d940: /* EB00013F cmp x9,x0 */ (void)sub(h,reg(h,9),reg(h,0),64);break;
        case 0x8d944: /* FA409140 ccmp x10,x0,#0,ls */
            if(cond(h,LS))(void)sub(h,reg(h,10),reg(h,0),64);else flags(h,0);break;
        case 0x8d948: /* 54000D08 b.hi #8dae8 */ if(cond(h,HI))next=S(8dae8);break;
        case 0x8d94c: /* B4000DD5 cbz x21,#8db04 */ if(!reg(h,21))next=S(8db04);break;
        case 0x8d950: { /* F240367F tst x19,#3fff */
            U v=reg(h,19)&0x3fff;flags(h,!v?4:0);break;
        }
        case 0x8d954: /* 54000E61 b.ne #8db20 */ if(cond(h,NE))next=S(8db20);break;
        case 0x8d958: /* F14042BF cmp x21,#10000 */ (void)sub(h,reg(h,21),0x10000,64);break;
        case 0x8d95c: /* 54000F02 b.hs #8db3c */ if(cond(h,HS))next=S(8db3c);break;
        case 0x8d960: /* AA0203F4 mov x20,x2 */ move(h,20,2);break;
        case 0x8d964: /* 90FFFE77 adrp x23,#59000 */ set(h,23,(h->pc&~UINT64_C(0xfff))-0x34000);break;
        case 0x8d968: /* B944CAE9 ldr w9,[x23,#4c8] */ set(h,9,read_value(h,reg(h,23)+0x4c8,4));break;
        case 0x8d96c: /* D36EFE6A lsr x10,x19,#2e */ set(h,10,reg(h,19)>>46);break;
        case 0x8d970: /* D34EFE78 lsr x24,x19,#e */ set(h,24,reg(h,19)>>14);break;
        case 0x8d974: /* 90FFFE79 adrp x25,#59000 */ set(h,25,(h->pc&~UINT64_C(0xfff))-0x34000);break;
        case 0x8d978: /* B50010EA cbnz x10,#8db94 */ if(reg(h,10))next=S(8db94);break;
        case 0x8d97c: /* 340010C9 cbz w9,#8db94 */ if(!(uint32_t)reg(h,9))next=S(8db94);break;
        case 0x8d980: /* F90017FF str xzr,[sp,#28] */ write_value(h,reg(h,31)+0x28,8,0);break;
        case 0x8d984: /* 52800029 mov w9,#1 */ set(h,9,1);break;
        case 0x8d988: /* 290627F8 stp w24,w9,[sp,#30] */
            write_value(h,reg(h,31)+0x30,4,reg(h,24));write_value(h,reg(h,31)+0x34,4,reg(h,9));break;
        case 0x8d98c: /* F8BFC108 ldapr x8,[x8] */ set(h,8,read_value(h,reg(h,8),8));break;
        case 0x8d990: /* 36580E48 tbz w8,#b,#8db58 */
            if(!(reg(h,8)&0x800))next=S(8db58);else pending(h,S(8d994),0,0);break;
        case 0x8d9bc: /* AA0003F6 mov x22,x0 */ move(h,22,0);break;
        case 0x8d9c0: /* B4000E96 cbz x22,#8db90 */ if(!reg(h,22))next=S(8db90);break;
        case 0x8d9c4: /* 39400AC8 ldrb w8,[x22,#2] */ set(h,8,read_value(h,reg(h,22)+2,1));break;
        case 0x8d9c8: /* 7100691F cmp w8,#1a */ (void)sub(h,reg(h,8),0x1a,32);break;
        case 0x8d9cc: /* 54001421 b.ne #8dc50 */ if(cond(h,NE))next=S(8dc50);break;
        case 0x8d9d0: /* B9400AC8 ldr w8,[x22,#8] */ set(h,8,read_value(h,reg(h,22)+8,4));break;
        case 0x8d9d4: /* EB08031F cmp x24,x8 */ (void)sub(h,reg(h,24),reg(h,8),64);break;
        case 0x8d9d8: /* 540014C1 b.ne #8dc70 */ if(cond(h,NE))next=S(8dc70);break;
        case 0x8d9dc: /* 79401AC8 ldrh w8,[x22,#c] */ set(h,8,read_value(h,reg(h,22)+0xc,2));break;
        case 0x8d9e0: /* 12003EB7 and w23,w21,#ffff */ set(h,23,reg(h,21)&0xffff);break;
        case 0x8d9e4: /* 6B35211F cmp w8,w21,uxth */ (void)sub(h,reg(h,8),reg(h,21)&0xffff,32);break;
        case 0x8d9e8: /* 54001521 b.ne #8dc8c */ if(cond(h,NE))next=S(8dc8c);break;
        case 0x8d9ec: /* D503201F nop */ break;
        case 0x8d9f0: /* 18E5BA42 ldr w2,#59138 */ set(h,2,read_value(h,S(59138),4));break;
        case 0x8d9f4: /* 340015A2 cbz w2,#8dca8 */ if(!(uint32_t)reg(h,2))next=S(8dca8);break;
        case 0x8d9f8: /* D503201F nop */ break;
        case 0x8d9fc: /* 58E5B9A1 ldr x1,#59130 */ set(h,1,read_value(h,S(59130),8));break;
        case 0x8da00: /* F9400028 ldr x8,[x1] */ set(h,8,read_value(h,reg(h,1),8));break;
        case 0x8da04: /* EB13011F cmp x8,x19 */ (void)sub(h,reg(h,8),reg(h,19),64);break;
        case 0x8da08: /* 54001508 b.hi #8dca8 */ if(cond(h,HI))next=S(8dca8);break;
        case 0x8da0c: /* 51000448 sub w8,w2,#1 */ set(h,8,(uint32_t)(reg(h,2)-1));break;
        case 0x8da10: /* 52800309 mov w9,#18 */ set(h,9,0x18);break;
        case 0x8da14: /* 9BA90508 umaddl x8,w8,w9,x1 */ set(h,8,(U)(uint32_t)reg(h,8)*(uint32_t)reg(h,9)+reg(h,1));break;
        case 0x8da18: /* A9402109 ldp x9,x8,[x8] */ load_pair(h,reg(h,8),9,8,0);break;
        case 0x8da1c: /* 8B090108 add x8,x8,x9 */ set(h,8,reg(h,8)+reg(h,9));break;
        case 0x8da20: /* EB13011F cmp x8,x19 */ (void)sub(h,reg(h,8),reg(h,19),64);break;
        case 0x8da24: /* 54001429 b.ls #8dca8 */ if(cond(h,LS))next=S(8dca8);break;
        case 0x8da28: /* 9272C668 and x8,x19,#ffffffffffffc000 */ set(h,8,reg(h,19)&~UINT64_C(0x3fff));break;
        case 0x8da2c: /* 52880009 mov w9,#4000 */ set(h,9,0x4000);break;
        case 0x8da30: /* A902A7E8 stp x8,x9,[sp,#28] */ spill(h,reg(h,31)+0x28,8,9);break;
        case 0x8da34: /* 29077FFF stp wzr,wzr,[sp,#38] */
            write_value(h,reg(h,31)+0x38,4,0);write_value(h,reg(h,31)+0x3c,4,0);break;
        case 0x8da38: /* 10FC6150 adr x16,#86660 */ set(h,16,S(86660));break;
        case 0x8da3c: /* D503201F nop */ break;
        case 0x8da40: /* D29C9FD1 mov x17,#e4fe */ set(h,17,0xe4fe);break;
        case 0x8da44: /* DAC10230 pacia x16,x17 */ set(h,16,action(h,21,UINT64_C(0xdac10230),reg(h,16),reg(h,17)));break;
        case 0x8da48: /* AA1003E4 mov x4,x16 */ move(h,4,16);break;
        case 0x8da4c: /* 9100A3E0 add x0,sp,#28 */ set(h,0,reg(h,31)+0x28);break;
        case 0x8da50: /* 52800303 mov w3,#18 */ set(h,3,0x18);break;
        case 0x8da54: /* 97FF7D40 bl #6cf54 */ set(h,30,next);next=S(6cf54);break;
        case 0x8da58: /* B4001280 cbz x0,#8dca8 */ if(!reg(h,0))next=S(8dca8);break;
        case 0x8da5c: /* 39404008 ldrb w8,[x0,#10] */ set(h,8,read_value(h,reg(h,0)+0x10,1));break;
        case 0x8da60: /* 7100091F cmp w8,#2 */ (void)sub(h,reg(h,8),2,32);break;
        case 0x8da64: /* 540000C0 b.eq #8da7c */ if(cond(h,EQ))next=S(8da7c);break;
        case 0x8da68: /* 7100591F cmp w8,#16 */ (void)sub(h,reg(h,8),0x16,32);break;
        case 0x8da6c: /* 540000C0 b.eq #8da84 */ if(cond(h,EQ))next=S(8da84);break;
        case 0x8da70: /* 71001D1F cmp w8,#7 */ (void)sub(h,reg(h,8),7,32);break;
        case 0x8da74: /* 52800008 mov w8,#0 */ set(h,8,0);break;
        case 0x8da78: /* 14000004 b #8da88 */ next=S(8da88);break;
        case 0x8da7c: /* 52800028 mov w8,#1 */ set(h,8,1);break;
        case 0x8da80: /* 14000002 b #8da88 */ next=S(8da88);break;
        case 0x8da84: /* 52800048 mov w8,#2 */ set(h,8,2);break;
        case 0x8da88: /* 6B14011F cmp w8,w20 */ (void)sub(h,reg(h,8),reg(h,20),32);break;
        case 0x8da8c: /* 540011C1 b.ne #8dcc4 */ if(cond(h,NE))next=S(8dcc4);break;
        case 0x8da90: /* D53EF808 mrs x8,s3_6_c15_c8_0 */ set(h,8,action(h,12,UINT64_C(0xd53ef808),UINT64_C(0xd53ef808),0));break;
        case 0x8da94: /* B40012C8 cbz x8,#8dcec */ if(!reg(h,8))next=S(8dcec);break;
        case 0x8da98: /* D53EFB28 mrs x8,s3_6_c15_c11_1 */ set(h,8,action(h,12,UINT64_C(0xd53efb28),UINT64_C(0xd53efb28),0));break;
        case 0x8da9c: /* F9420D08 ldr x8,[x8,#418] */ set(h,8,read_value(h,reg(h,8)+0x418,8));break;
        case 0x8daa0: /* D1000509 sub x9,x8,#1 */ set(h,9,reg(h,8)-1);break;
        case 0x8daa4: /* F1001D3F cmp x9,#7 */ (void)sub(h,reg(h,9),7,64);break;
        case 0x8daa8: /* 54001262 b.hs #8dcf4 */ if(cond(h,HS))next=S(8dcf4);break;
        case 0x8daac: /* 51000508 sub w8,w8,#1 */ set(h,8,(uint32_t)(reg(h,8)-1));break;
        case 0x8dab0: /* 39003AC8 strb w8,[x22,#e] */ write_value(h,reg(h,22)+0xe,1,reg(h,8));break;
        case 0x8dab4: /* D503201F nop */ break;
        case 0x8dab8: /* 58E5D108 ldr x8,#594d8 */ set(h,8,read_value(h,S(594d8),8));break;
        case 0x8dabc: /* B94006C9 ldr w9,[x22,#4] */ set(h,9,read_value(h,reg(h,22)+4,4));break;
        case 0x8dac0: /* 53124529 lsl w9,w9,#e */ set(h,9,(uint32_t)(reg(h,9)<<14));break;
        case 0x8dac4: /* 8B090100 add x0,x8,x9 */ set(h,0,reg(h,8)+reg(h,9));break;
        case 0x8dac8: /* 1400004F b #8dc04 */ next=S(8dc04);break;
        case 0x8db58: /* D503201F nop */ break;
        case 0x8db5c: /* 180D16E8 ldr w8,#a7e38 */ set(h,8,read_value(h,S(a7e38),4));break;
        case 0x8db60: /* 34000188 cbz w8,#8db90 */ if(!(uint32_t)reg(h,8))next=S(8db90);break;
        case 0x8db64: /* F9426B36 ldr x22,[x25,#4d0] */ set(h,22,read_value(h,reg(h,25)+0x4d0,8));break;
        case 0x8db68: /* 11000709 add w9,w24,#1 */ set(h,9,(uint32_t)(reg(h,24)+1));break;
        case 0x8db6c: /* B9400ACA ldr w10,[x22,#8] */ set(h,10,read_value(h,reg(h,22)+8,4));break;
        case 0x8db70: /* 79401ACB ldrh w11,[x22,#c] */ set(h,11,read_value(h,reg(h,22)+0xc,2));break;
        case 0x8db74: /* 0B0B014B add w11,w10,w11 */ set(h,11,(uint32_t)(reg(h,10)+reg(h,11)));break;
        case 0x8db78: /* 6B0A013F cmp w9,w10 */ (void)sub(h,reg(h,9),reg(h,10),32);break;
        case 0x8db7c: /* 7A588160 ccmp w11,w24,#0,hi */
            if(cond(h,HI))(void)sub(h,reg(h,11),reg(h,24),32);else flags(h,0);break;
        case 0x8db80: /* 54FFF208 b.hi #8d9c0 */ if(cond(h,HI))next=S(8d9c0);break;
        case 0x8db84: /* 910042D6 add x22,x22,#10 */ set(h,22,reg(h,22)+0x10);break;
        case 0x8db88: /* F1000508 subs x8,x8,#1 */ set(h,8,sub(h,reg(h,8),1,64));break;
        case 0x8db8c: /* 54FFFF01 b.ne #8db6c */ if(cond(h,NE))next=S(8db6c);break;
        case 0x8db90: /* B944CAE9 ldr w9,[x23,#4c8] */ set(h,9,read_value(h,reg(h,23)+0x4c8,4));break;
        case 0x8db94: /* 7110013F cmp w9,#400 */ (void)sub(h,reg(h,9),0x400,32);break;
        case 0x8db98: /* 54000442 b.hs #8dc20 */ if(cond(h,HS))next=S(8dc20);break;
        case 0x8db9c: /* F9426B28 ldr x8,[x25,#4d0] */ set(h,8,read_value(h,reg(h,25)+0x4d0,8));break;
        case 0x8dba0: /* 8B295108 add x8,x8,w9,uxtw #4 */ set(h,8,reg(h,8)+((U)(uint32_t)reg(h,9)<<4));break;
        case 0x8dba4: /* 52800349 mov w9,#1a */ set(h,9,0x1a);break;
        case 0x8dba8: /* 39000909 strb w9,[x8,#2] */ write_value(h,reg(h,8)+2,1,reg(h,9));break;
        case 0x8dbac: /* B9000918 str w24,[x8,#8] */ write_value(h,reg(h,8)+8,4,reg(h,24));break;
        case 0x8dbb0: /* 79001915 strh w21,[x8,#c] */ write_value(h,reg(h,8)+0xc,2,reg(h,21));break;
        case 0x8dbb4: /* D53EF809 mrs x9,s3_6_c15_c8_0 */ set(h,9,action(h,12,UINT64_C(0xd53ef809),UINT64_C(0xd53ef809),0));break;
        case 0x8dbb8: /* B4000409 cbz x9,#8dc38 */ if(!reg(h,9))next=S(8dc38);break;
        case 0x8dbbc: /* D53EFB29 mrs x9,s3_6_c15_c11_1 */ set(h,9,action(h,12,UINT64_C(0xd53efb29),UINT64_C(0xd53efb29),0));break;
        case 0x8dbc0: /* F9420D29 ldr x9,[x9,#418] */ set(h,9,read_value(h,reg(h,9)+0x418,8));break;
        case 0x8dbc4: /* D100052A sub x10,x9,#1 */ set(h,10,reg(h,9)-1);break;
        case 0x8dbc8: /* F1001D5F cmp x10,#7 */ (void)sub(h,reg(h,10),7,64);break;
        case 0x8dbcc: /* 540003A2 b.hs #8dc40 */ if(cond(h,HS))next=S(8dc40);break;
        case 0x8dbd0: /* 91001108 add x8,x8,#4 */ set(h,8,reg(h,8)+4);break;
        case 0x8dbd4: /* 51000529 sub w9,w9,#1 */ set(h,9,(uint32_t)(reg(h,9)-1));break;
        case 0x8dbd8: /* 39002909 strb w9,[x8,#a] */ write_value(h,reg(h,8)+0xa,1,reg(h,9));break;
        case 0x8dbdc: /* D503201F nop */ break;
        case 0x8dbe0: /* 180D12C9 ldr w9,#a7e38 */ set(h,9,read_value(h,S(a7e38),4));break;
        case 0x8dbe4: /* B9000109 str w9,[x8] */ write_value(h,reg(h,8),4,reg(h,9));break;
        case 0x8dbe8: /* 12003EA1 and w1,w21,#ffff */ set(h,1,reg(h,21)&0xffff);break;
        case 0x8dbec: /* AA1303E0 mov x0,x19 */ move(h,0,19);break;
        case 0x8dbf0: /* AA1403E2 mov x2,x20 */ move(h,2,20);break;
        case 0x8dbf4: /* 97FFE9AA bl #8829c */ pending(h,S(8829c),7,1);break;
        case 0x8dc04: /* A9487BFD ldp x29,x30,[sp,#80] */ load_pair(h,reg(h,31)+0x80,29,30,1);break;
        case 0x8dc08: /* A9474FF4 ldp x20,x19,[sp,#70] */ load_pair(h,reg(h,31)+0x70,20,19,1);break;
        case 0x8dc0c: /* A94657F6 ldp x22,x21,[sp,#60] */ load_pair(h,reg(h,31)+0x60,22,21,1);break;
        case 0x8dc10: /* A9455FF8 ldp x24,x23,[sp,#50] */ load_pair(h,reg(h,31)+0x50,24,23,1);break;
        case 0x8dc14: /* A94467FA ldp x26,x25,[sp,#40] */ load_pair(h,reg(h,31)+0x40,26,25,1);break;
        case 0x8dc18: /* 910243FF add sp,sp,#90 */ sp_set(h,reg(h,31)+0x90);break;
        case 0x8dc1c: /* D65F0FFF retab */
            next=retab(h);h->r->value=h->s->x[0];h->r->stop=next;h->r->returned=1;return;
        case 0x8dc38: /* D53CD049 mrs x9,tpidr_el2 */ set(h,9,action(h,12,UINT64_C(0xd53cd049),UINT64_C(0xd53cd049),0));break;
        case 0x8dc3c: /* 17FFFFE1 b #8dbc0 */ next=S(8dbc0);break;
        /* Actual WIMG/mode mismatch: preserve the live map frame and
         * publish requested/observed mode, PA and page count to panic. */
        case 0x8dcc4: /* A901DFF3 stp x19,x23,[sp,#18] */ spill(h,reg(h,31)+0x18,19,23);break;
        case 0x8dcc8: /* 30C00369 adr x9,#dd35 */ set(h,9,S(dd35));break;
        case 0x8dccc:case 0x8dce4:break;
        case 0x8dcd0: /* 2A0803EA mov w10,w8 */ set(h,10,(uint32_t)reg(h,8));break;
        case 0x8dcd4: /* 2A1403E8 mov w8,w20 */ set(h,8,(uint32_t)reg(h,20));break;
        case 0x8dcd8: /* F90003E9 str x9,[sp] */ write_value(h,reg(h,31),8,reg(h,9));break;
        case 0x8dcdc: /* A900ABE8 stp x8,x10,[sp,#8] */ spill(h,reg(h,31)+8,8,10);break;
        case 0x8dce0: /* 10C010E0 adr x0,#defc */ set(h,0,S(defc));break;
        case 0x8dce8: /* 94001B67 bl #94a84 */ pending(h,S(94a84),1,1);break;
        case 0x8dcec: /* D53CD048 mrs x8,tpidr_el2 */ set(h,8,action(h,12,UINT64_C(0xd53cd048),UINT64_C(0xd53cd048),0));break;
        case 0x8dcf0: /* 17FFFF6B b #8da9c */ next=S(8da9c);break;

        case 0x6cf54: /* D503237F pacibsp */ pac(h);break;
        case 0x6cf58: /* A9BB67FA stp x26,x25,[sp,#-50]! */
            spill(h,reg(h,31)-0x50,26,25);sp_set(h,reg(h,31)-0x50);break;
        case 0x6cf5c: /* A9015FF8 stp x24,x23,[sp,#10] */ spill(h,reg(h,31)+0x10,24,23);break;
        case 0x6cf60: /* A90257F6 stp x22,x21,[sp,#20] */ spill(h,reg(h,31)+0x20,22,21);break;
        case 0x6cf64: /* A9034FF4 stp x20,x19,[sp,#30] */ spill(h,reg(h,31)+0x30,20,19);break;
        case 0x6cf68: /* A9047BFD stp x29,x30,[sp,#40] */ spill(h,reg(h,31)+0x40,29,30);break;
        case 0x6cf6c: /* 910103FD add x29,sp,#40 */ set(h,29,reg(h,31)+0x40);break;
        case 0x6cf70: /* B4000363 cbz x3,#6cfdc */ if(!reg(h,3))next=S(6cfdc);break;
        case 0x6cf74: /* AA0403F4 mov x20,x4 */ move(h,20,4);break;
        case 0x6cf78: /* AA0303F5 mov x21,x3 */ move(h,21,3);break;
        case 0x6cf7c: /* AA0203F6 mov x22,x2 */ move(h,22,2);break;
        case 0x6cf80: /* AA0103F3 mov x19,x1 */ move(h,19,1);break;
        case 0x6cf84: /* AA0003F7 mov x23,x0 */ move(h,23,0);break;
        case 0x6cf88: /* 9B020479 madd x25,x3,x2,x1 */ set(h,25,reg(h,3)*reg(h,2)+reg(h,1));break;
        case 0x6cf8c: /* AA0103FA mov x26,x1 */ move(h,26,1);break;
        case 0x6cf90: /* B4000276 cbz x22,#6cfdc */ if(!reg(h,22))next=S(6cfdc);break;
        case 0x6cf94: /* D341FEC8 lsr x8,x22,#1 */ set(h,8,reg(h,22)>>1);break;
        case 0x6cf98: /* 9B156918 madd x24,x8,x21,x26 */ set(h,24,reg(h,8)*reg(h,21)+reg(h,26));break;
        case 0x6cf9c: /* B4000098 cbz x24,#6cfac */ if(!reg(h,24))next=S(6cfac);break;
        case 0x6cfa0: /* EB19031F cmp x24,x25 */ (void)sub(h,reg(h,24),reg(h,25),64);break;
        case 0x6cfa4: /* FA533300 ccmp x24,x19,#0,lo */
            if(cond(h,LO))(void)sub(h,reg(h,24),reg(h,19),64);else flags(h,0);break;
        case 0x6cfa8: /* 54000343 b.lo #6d010 */ if(cond(h,LO))next=S(6d010);break;
        case 0x6cfac: /* AA1703E0 mov x0,x23 */ move(h,0,23);break;
        case 0x6cfb0: /* AA1803E1 mov x1,x24 */ move(h,1,24);break;
        case 0x6cfb4: /* D29C9FD1 mov x17,#e4fe */ set(h,17,0xe4fe);break;
        case 0x6cfb8: { /* D73F0A91 blraa x20,x17 */
            U target=action(h,23,UINT64_C(0xd73f0a91),reg(h,20),reg(h,17));
            set(h,30,next);comparator(h,target);break;
        }
        case 0x6cfbc: /* 34000140 cbz w0,#6cfe4 */ if(!(uint32_t)reg(h,0))next=S(6cfe4);break;
        case 0x6cfc0: /* 7100001F cmp w0,#0 */ (void)sub(h,reg(h,0),0,32);break;
        case 0x6cfc4: /* 1A9FD7E8 cset w8,gt */ set(h,8,cond(h,GT));break;
        case 0x6cfc8: /* 8B150309 add x9,x24,x21 */ set(h,9,reg(h,24)+reg(h,21));break;
        case 0x6cfcc: /* 9A9AC13A csel x26,x9,x26,gt */ if(cond(h,GT))move(h,26,9);break;
        case 0x6cfd0: /* CB0802C8 sub x8,x22,x8 */ set(h,8,reg(h,22)-reg(h,8));break;
        case 0x6cfd4: /* D341FD16 lsr x22,x8,#1 */ set(h,22,reg(h,8)>>1);break;
        case 0x6cfd8: /* B5FFFDF6 cbnz x22,#6cf94 */ if(reg(h,22))next=S(6cf94);break;
        case 0x6cfdc: /* D2800018 mov x24,#0 */ set(h,24,0);break;
        case 0x6cfe0: /* 14000005 b #6cff4 */ next=S(6cff4);break;
        case 0x6cfe4: /* B4000098 cbz x24,#6cff4 */ if(!reg(h,24))next=S(6cff4);break;
        case 0x6cfe8: /* EB19031F cmp x24,x25 */ (void)sub(h,reg(h,24),reg(h,25),64);break;
        case 0x6cfec: /* FA533300 ccmp x24,x19,#0,lo */
            if(cond(h,LO))(void)sub(h,reg(h,24),reg(h,19),64);else flags(h,0);break;
        case 0x6cff0: /* 54000103 b.lo #6d010 */ if(cond(h,LO))next=S(6d010);break;
        case 0x6cff4: /* AA1803E0 mov x0,x24 */ move(h,0,24);break;
        case 0x6cff8: /* A9447BFD ldp x29,x30,[sp,#40] */ load_pair(h,reg(h,31)+0x40,29,30,1);break;
        case 0x6cffc: /* A9434FF4 ldp x20,x19,[sp,#30] */ load_pair(h,reg(h,31)+0x30,20,19,1);break;
        case 0x6d000: /* A94257F6 ldp x22,x21,[sp,#20] */ load_pair(h,reg(h,31)+0x20,22,21,1);break;
        case 0x6d004: /* A9415FF8 ldp x24,x23,[sp,#10] */ load_pair(h,reg(h,31)+0x10,24,23,1);break;
        case 0x6d008: /* A8C567FA ldp x26,x25,[sp],#50 */
            load_pair(h,reg(h,31),26,25,1);sp_set(h,reg(h,31)+0x50);break;
        case 0x6d00c: /* D65F0FFF retab */
            next=retab(h);
            if(!h->depth){h->r->value=h->s->x[0];h->r->stop=next;h->r->returned=1;return;}
            break;
        default:halt(h,4,h->pc,h->pc,0);
        }
        h->pc=next;
    }
}

int vm_sptm_sart_map_reference(const mapper_bus *bus,U base,
    const sptm_boot_allocate_state *input,sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out) {
    if(!result||!out)return 4;
    memset(result,0,sizeof(*result));
    if(!input){memset(out,0,sizeof(*out));result->status=4;
        result->stop=result->missing=base+UINT64_C(0x8d8f8);return 4;}
    *out=*input;
    H h={.bus=bus,.base=base,.pc=base+UINT64_C(0x8d8f8),.s=out,.r=result};
    execute(&h);
    return(int)result->status;
}

int vm_sptm_bsearch_with_comparator_state_reference(const mapper_bus *bus,U base,
    const sptm_boot_allocate_state *input,U comparator_entry,
    sptm_bsearch_comparator_fn comparator_fn,sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out) {
    if(!result||!out)return 4;
    memset(result,0,sizeof(*result));
    if(!input){memset(out,0,sizeof(*out));result->status=4;
        result->stop=result->missing=base+UINT64_C(0x6cf54);return 4;}
    *out=*input;
    H h={.bus=bus,.base=base,.pc=base+UINT64_C(0x6cf54),.s=out,.r=result,
        .comparator_entry=comparator_entry,.comparator_fn=comparator_fn};
    execute(&h);return(int)result->status;
}

int vm_sptm_bsearch_state_reference(const mapper_bus *bus,U base,
    const sptm_boot_allocate_state *input,sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out) {
    return vm_sptm_bsearch_with_comparator_state_reference(bus,base,input,0,NULL,result,out);
}
