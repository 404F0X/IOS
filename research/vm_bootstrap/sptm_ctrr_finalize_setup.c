/* Fixed T8132 payload: fileoff=PC offset-4000. Bounded788B4 entry slice. */
#include "sptm_ctrr_finalize_setup.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    sptm_boot_allocate_state s;
    sptm_io_ranges_result *r;
    sptm_boot_region_service_fn lookup;
    U base,pc,saved_mask,return_pc;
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
static U read_word(Context *h,U address,unsigned width) {
    U value=0;
    if(!h->bus->read||!h->bus->read(h->bus->opaque,h->pc,address,width,&value))
        halt(h,1,h->pc,address,width);
    h->r->reads++;return width==1?(uint8_t)value:value;
}
static void write_word(Context *h,U address,U value) {
    if(!h->bus->write||!h->bus->write(h->bus->opaque,h->pc,address,8,value))
        halt(h,2,h->pc,address,8);
    h->r->writes++;
}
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
static U lookup(Context *h,U ret) {
    set(h,30,ret);
    if(!h->lookup)pending(h,S(72440),ret);
    U caller_sp=reg(h,31);
    sptm_boot_allocate_state out=h->s;sptm_io_ranges_result child={0};
    int status=h->lookup(h->bus,h->base,&h->s,&child,&out);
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
static void execute(Context *h) {
    if(setjmp(h->fault))return;
    for(;;){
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
