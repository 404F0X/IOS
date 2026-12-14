/* Fixed BootKC entry producer and its original872B0 PA-to-VA wrapper. */
#include "sptm_boot_entry_targets.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    sptm_boot_allocate_state s;
    sptm_io_ranges_result *r;
    sptm_boot_entry_lookup_fn lookup;
    sptm_boot_entry_physical_fn physical;
    U base,pc;
    jmp_buf fault;
} Context;
#define S(off) (h->base+UINT64_C(0x##off))
#define BIT(n) (UINT64_C(1)<<(n))
static void halt(Context*h,unsigned status,U pc,U missing,U width) {
    h->r->status=status;h->r->stop=pc;h->r->missing=missing;h->r->width=width;
    longjmp(h->fault,1);
}
static U reg(Context*h,unsigned n) {
    if(n==31){if(!h->s.sp_known)halt(h,5,h->pc,31,8);return h->s.sp;}
    if(!(h->s.known_mask&BIT(n)))halt(h,5,h->pc,n,8);
    return h->s.x[n];
}
static void set(Context*h,unsigned n,U v) {
    if(n==31){h->s.sp=v;h->s.sp_known=1;}
    else{h->s.x[n]=v;h->s.known_mask|=BIT(n);}
}
static U get(Context*h,U at,unsigned width) {
    U v=0;
    if(!h->bus->read||!h->bus->read(h->bus->opaque,h->pc,at,width,&v))
        halt(h,1,h->pc,at,width);
    h->r->reads++;return width==4?(uint32_t)v:v;
}
static void put(Context*h,U at,U v) {
    if(!h->bus->write||!h->bus->write(h->bus->opaque,h->pc,at,8,v))
        halt(h,2,h->pc,at,8);
    h->r->writes++;
}
static U sub_flags(Context*h,U a,U b) {
    U v=a-b;h->s.nzcv=((v>>63)<<3)|(!v?4:0)|(a>=b?2:0)|(((a^b)&(a^v))>>63);
    h->s.nzcv_known=1;return v;
}
static unsigned cond(Context*h,unsigned n) {
    if(!h->s.nzcv_known)halt(h,5,h->pc,32,0);
    if(n==0)return!!(h->s.nzcv&4);
    if(n==8)return(h->s.nzcv&6)==2;
    if(n==9)return(h->s.nzcv&6)!=2;
    halt(h,4,h->pc,n,0);return 0;
}
static void pending(Context*h,U target,U return_pc) {
    h->r->pending=(service_table_call){.pc=h->pc,.target=target,
        .return_pc=return_pc,.defined_argument_mask=h->s.known_mask&255};
    memcpy(h->r->pending.arguments,h->s.x,sizeof(h->r->pending.arguments));
    halt(h,4,target,target,0);
}
static void merge(Context*h,const sptm_io_ranges_result*r,
                  const sptm_boot_allocate_state*s,U expected,unsigned need_return) {
    h->s=*s;h->r->reads+=r->reads;h->r->writes+=r->writes;h->r->actions+=r->actions;
    if(r->status||r->stop!=expected||(need_return&&!r->returned)){
        h->r->pending=r->pending;
        halt(h,r->status?r->status:4,r->stop,r->missing,r->width);
    }
}
static void lookup(Context*h) {
    U ret=h->pc+4;set(h,30,ret);
    if(!h->lookup)pending(h,S(72858),ret);
    sptm_boot_allocate_state state;sptm_io_ranges_result result;
    h->lookup(h->bus,h->base,S(72858),&h->s,ret,&result,&state);
    merge(h,&result,&state,ret,0);
}
static U physical(Context*h) {
    U ret=reg(h,30);
    if(!h->physical)pending(h,S(8d558),ret);
    sptm_boot_allocate_state state;sptm_io_ranges_result result;
    h->physical(h->bus,h->base,&h->s,&result,&state);
    merge(h,&result,&state,ret,1);return ret;
}
static void execute(Context*h) {
    if(setjmp(h->fault))return;
    for(;;){
        if(h->pc==S(750dc)){h->r->stop=h->pc;return;}
        U next=h->pc+4;
        switch(h->pc-h->base){
/* BEGIN FIXED WORDS */
        case 0x75088: /* 70C8D080 adr x0, #0x6a9b */ set(h,0,S(6a9b)); break;
        case 0x7508c: /* D503201F nop  */  break;
        case 0x75090: /* 52800021 mov w1, #1 */ set(h,1,(uint32_t)(UINT64_C(0x1))); break;
        case 0x75094: /* 97FFF5F1 bl #0x72858 */ lookup(h); break;
        case 0x75098: /* F9400015 ldr x21, [x0] */ set(h,21,get(h,reg(h,0)+0,8)); break;
        case 0x7509c: /* 10C8B2C0 adr x0, #0x66f4 */ set(h,0,S(66f4)); break;
        case 0x750a0: /* D503201F nop  */  break;
        case 0x750a4: /* 52800021 mov w1, #1 */ set(h,1,(uint32_t)(UINT64_C(0x1))); break;
        case 0x750a8: /* 97FFF5EC bl #0x72858 */ lookup(h); break;
        case 0x750ac: /* F9400000 ldr x0, [x0] */ set(h,0,get(h,reg(h,0)+0,8)); break;
        case 0x750b0: /* 94004880 bl #0x872b0 */ set(h,30,next);next=S(872b0); break;
        case 0x750b4: /* AA0003F3 mov x19, x0 */ set(h,19,reg(h,0)); break;
        case 0x750b8: /* 10C8CF80 adr x0, #0x6aa8 */ set(h,0,S(6aa8)); break;
        case 0x750bc: /* D503201F nop  */  break;
        case 0x750c0: /* 52800021 mov w1, #1 */ set(h,1,(uint32_t)(UINT64_C(0x1))); break;
        case 0x750c4: /* 97FFF5E5 bl #0x72858 */ lookup(h); break;
        case 0x750c8: /* F9400008 ldr x8, [x0] */ set(h,8,get(h,reg(h,0)+0,8)); break;
        case 0x750cc: /* 8B150269 add x9, x19, x21 */ set(h,9,reg(h,19)+reg(h,21)); break;
        case 0x750d0: /* CB080128 sub x8, x9, x8 */ set(h,8,reg(h,9)-reg(h,8)); break;
        case 0x750d4: /* F0FFFF09 adrp x9, #0x58000 */ set(h,9,S(58000)); break;
        case 0x750d8: /* F9037928 str x8, [x9, #0x6f0] */ put(h,reg(h,9)+1776,reg(h,8)); break;
        case 0x872b0: /* D503245F bti c */  break;
        case 0x872b4: /* 100F0A28 adr x8, #0xa53f8 */ set(h,8,S(a53f8)); break;
        case 0x872b8: /* D503201F nop  */  break;
        case 0x872bc: /* F8BFC108 ldapr x8, [x8] */ set(h,8,get(h,reg(h,8)+0,8)); break;
        case 0x872c0: /* 364002C8 tbz w8, #8, #0x87318 */ if(!((uint32_t)reg(h,8)&BIT(8)))next=S(87318); break;
        case 0x872c4: /* D503201F nop  */  break;
        case 0x872c8: /* 180F3C88 ldr w8, #0xa5a58 */ set(h,8,(uint32_t)(get(h,S(a5a58),4))); break;
        case 0x872cc: /* 34000248 cbz w8, #0x87314 */ if((uint32_t)reg(h,8)==0)next=S(87314); break;
        case 0x872d0: /* 100F3CC9 adr x9, #0xa5a68 */ set(h,9,S(a5a68)); break;
        case 0x872d4: /* D503201F nop  */  break;
        case 0x872d8: /* 14000004 b #0x872e8 */ next=S(872e8); break;
        case 0x872dc: /* 91006129 add x9, x9, #0x18 */ set(h,9,reg(h,9)+UINT64_C(0x18)); break;
        case 0x872e0: /* F1000508 subs x8, x8, #1 */ set(h,8,sub_flags(h,reg(h,8),UINT64_C(0x1))); break;
        case 0x872e4: /* 54000180 b.eq #0x87314 */ if(cond(h,0))next=S(87314); break;
        case 0x872e8: /* F85F812A ldur x10, [x9, #-8] */ set(h,10,get(h,reg(h,9)-8,8)); break;
        case 0x872ec: /* EB00015F cmp x10, x0 */ (void)sub_flags(h,reg(h,10),reg(h,0)); break;
        case 0x872f0: /* 54FFFF68 b.hi #0x872dc */ if(cond(h,8))next=S(872dc); break;
        case 0x872f4: /* B940092B ldr w11, [x9, #8] */ set(h,11,(uint32_t)(get(h,reg(h,9)+8,4))); break;
        case 0x872f8: /* 8B0B394B add x11, x10, x11, lsl #14 */ set(h,11,reg(h,10)+(reg(h,11)<<14)); break;
        case 0x872fc: /* EB00017F cmp x11, x0 */ (void)sub_flags(h,reg(h,11),reg(h,0)); break;
        case 0x87300: /* 54FFFEE9 b.ls #0x872dc */ if(cond(h,9))next=S(872dc); break;
        case 0x87304: /* F9400128 ldr x8, [x9] */ set(h,8,get(h,reg(h,9)+0,8)); break;
        case 0x87308: /* CB0A0009 sub x9, x0, x10 */ set(h,9,reg(h,0)-reg(h,10)); break;
        case 0x8730c: /* 8B080120 add x0, x9, x8 */ set(h,0,reg(h,9)+reg(h,8)); break;
        case 0x87310: /* D65F03C0 ret  */ next=reg(h,30); break;
        case 0x87314: /* 14001891 b #0x8d558 */ next=physical(h); break;
        case 0x87318: /* D503201F nop  */  break;
        case 0x8731c: /* 58EA4128 ldr x8, #0x5bb40 */ set(h,8,get(h,S(5bb40),8)); break;
        case 0x87320: /* D503201F nop  */  break;
        case 0x87324: /* 58E8F7E9 ldr x9, #0x59220 */ set(h,9,get(h,S(59220),8)); break;
        case 0x87328: /* CB080008 sub x8, x0, x8 */ set(h,8,reg(h,0)-reg(h,8)); break;
        case 0x8732c: /* 8B090100 add x0, x8, x9 */ set(h,0,reg(h,8)+reg(h,9)); break;
        case 0x87330: /* D65F03C0 ret  */ next=reg(h,30); break;
/* END FIXED WORDS */
        default:halt(h,4,h->pc,h->pc,0);
        }
        h->pc=next;
    }
}
int vm_sptm_boot_entry_targets_reference(const mapper_bus*bus,U base,
    const sptm_boot_allocate_state*input,sptm_boot_entry_lookup_fn required_lookup,
    sptm_boot_entry_physical_fn physical_resolver,sptm_io_ranges_result*r,
    sptm_boot_allocate_state*out) {
    if(!r||!out)return 4;
    memset(r,0,sizeof(*r));Context h={.bus=bus,.base=base,.pc=base+UINT64_C(0x75088),
        .r=r,.lookup=required_lookup,.physical=physical_resolver};
    if(input)h.s=*input;
    if(!bus||!input){r->status=4;r->stop=r->missing=h.pc;}
    else execute(&h);
    r->value=h.s.x[0];*out=h.s;return(int)r->status;
}
