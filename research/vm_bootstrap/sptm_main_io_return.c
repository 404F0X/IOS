/* Fixed sptm.t8132.release; main's actual post-I/O continuation only.
 * All literals, property payloads and destinations use the own live Bus. */
#include "sptm_main_io_return.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    sptm_boot_allocate_state s;
    sptm_io_ranges_result *r;
    sptm_boot_region_service_fn required_dt,physical_to_virtual;
    U base,pc;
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
    h->s.x[n]=value;h->s.known_mask|=BIT(n);
}
static void move(Context *h,unsigned dest,unsigned source) {
    h->s.x[dest]=h->s.x[source];
    h->s.known_mask=(h->s.known_mask&~BIT(dest))|
        (h->s.known_mask&BIT(source)?BIT(dest):0);
}
static U read_word(Context *h,U address,unsigned width) {
    U value=0;
    if(!h->bus->read||!h->bus->read(h->bus->opaque,h->pc,address,width,&value))
        halt(h,1,h->pc,address,width);
    h->r->reads++;return width==4?(uint32_t)value:value;
}
static void write_word(Context *h,U address,U value) {
    if(!h->bus->write||!h->bus->write(h->bus->opaque,h->pc,address,8,value))
        halt(h,2,h->pc,address,8);
    h->r->writes++;
}
static void pending(Context *h,U target,U ret) {
    h->r->pending=(service_table_call){.pc=h->pc,.target=target,.return_pc=ret,
        .defined_argument_mask=h->s.known_mask&255};
    memcpy(h->r->pending.arguments,h->s.x,sizeof(h->r->pending.arguments));
    halt(h,4,target,target,0);
}
static U service(Context *h,sptm_boot_region_service_fn fn,U target,U ret) {
    set(h,30,ret);
    if(!fn)pending(h,target,ret);
    U sp=reg(h,31);
    sptm_boot_allocate_state out=h->s;
    sptm_io_ranges_result child={0};
    int status=fn(h->bus,h->base,&h->s,&child,&out);
    h->s=out;h->r->reads+=child.reads;h->r->writes+=child.writes;
    h->r->actions+=child.actions;
    if(child.status||status||child.stop!=ret||!child.returned){
        h->r->pending=child.pending;
        halt(h,child.status?child.status:status?(unsigned)status:4,
            child.stop,child.missing,child.width);
    }
    if(!h->s.sp_known)halt(h,5,ret,31,8);
    if(h->s.sp!=sp)halt(h,4,ret,h->s.sp,8);
    return ret;
}
/* Context is in the outer API frame, never an automatic setjmp local. */
static void execute(Context *h) {
    if(setjmp(h->fault))return;
    for(;;){
        if(h->pc==S(75088)){h->r->stop=h->pc;return;}
        U next=h->pc+4;
        switch(h->pc-h->base){
        case 0x74fc4: /* D503201F NOP */ break;
        case 0x74fc8: /* 18F211C8 LDR W8,59200 */ set(h,8,read_word(h,S(59200),4));break;
        case 0x74fcc: /* D503201F NOP */ break;
        case 0x74fd0: /* 18F211A9 LDR W9,59204 */ set(h,9,read_word(h,S(59204),4));break;
        case 0x74fd4: /* 0B080128 ADD W8,W9,W8 */ set(h,8,(uint32_t)(reg(h,9)+reg(h,8)));break;
        case 0x74fd8: /* D503201F NOP */ break;
        case 0x74fdc: /* 58F35B29 LDR X9,5BB40 */ set(h,9,read_word(h,S(5bb40),8));break;
        case 0x74fe0: /* 8B083928 ADD X8,X9,X8,LSL14 */ set(h,8,reg(h,9)+(reg(h,8)<<14));break;
        case 0x74fe4: /* F900D6C8 STR X8,[X22,1A8] */ write_word(h,reg(h,22)+0x1a8,reg(h,8));break;
        case 0x74fe8: /* 30C8D460 ADR X0,6A75 */ set(h,0,S(6a75));break;
        case 0x74fec: /* D503201F NOP */ break;
        case 0x74ff0: /* 52800021 MOV W1,1 */ set(h,1,1);break;
        case 0x74ff4: /* 97FFF619 BL 72858 */ next=service(h,h->required_dt,S(72858),next);break;
        case 0x74ff8: /* F9400013 LDR X19,[X0] */ set(h,19,read_word(h,reg(h,0),8));break;
        case 0x74ffc: /* 10C8CE20 ADR X0,69C0 */ set(h,0,S(69c0));break;
        case 0x75000: /* D503201F NOP */ break;
        case 0x75004: /* 52800021 MOV W1,1 */ set(h,1,1);break;
        case 0x75008: /* 97FFF614 BL 72858 */ next=service(h,h->required_dt,S(72858),next);break;
        case 0x7500c: /* F9400014 LDR X20,[X0] */ set(h,20,read_word(h,reg(h,0),8));break;
        case 0x75010: /* 70C8D360 ADR X0,6A7F */ set(h,0,S(6a7f));break;
        case 0x75014: /* D503201F NOP */ break;
        case 0x75018: /* 52800021 MOV W1,1 */ set(h,1,1);break;
        case 0x7501c: /* 97FFF60F BL 72858 */ next=service(h,h->required_dt,S(72858),next);break;
        case 0x75020: /* F9400008 LDR X8,[X0] */ set(h,8,read_word(h,reg(h,0),8));break;
        case 0x75024: /* 8B130289 ADD X9,X20,X19 */ set(h,9,reg(h,20)+reg(h,19));break;
        case 0x75028: /* CB080128 SUB X8,X9,X8 */ set(h,8,reg(h,9)-reg(h,8));break;
        case 0x7502c: /* F0FFFF14 ADRP X20,58000 */ set(h,20,S(58000));break;
        case 0x75030: /* F9037288 STR X8,[X20,6E0] */ write_word(h,reg(h,20)+0x6e0,reg(h,8));break;
        case 0x75034: /* 10C8D2A0 ADR X0,6A88 */ set(h,0,S(6a88));break;
        case 0x75038: /* D503201F NOP */ break;
        case 0x7503c: /* 52800021 MOV W1,1 */ set(h,1,1);break;
        case 0x75040: /* 97FFF606 BL 72858 */ next=service(h,h->required_dt,S(72858),next);break;
        case 0x75044: /* F9400015 LDR X21,[X0] */ set(h,21,read_word(h,reg(h,0),8));break;
        case 0x75048: /* 50C8B5A0 ADR X0,66FE */ set(h,0,S(66fe));break;
        case 0x7504c: /* D503201F NOP */ break;
        case 0x75050: /* 52800021 MOV W1,1 */ set(h,1,1);break;
        case 0x75054: /* 97FFF601 BL 72858 */ next=service(h,h->required_dt,S(72858),next);break;
        case 0x75058: /* F9400000 LDR X0,[X0] */ set(h,0,read_word(h,reg(h,0),8));break;
        case 0x7505c: /* 94004895 BL 872B0 */ next=service(h,h->physical_to_virtual,S(872b0),next);break;
        case 0x75060: /* AA0003F3 MOV X19,X0 */ move(h,19,0);break;
        case 0x75064: /* 50C8D160 ADR X0,6A92 */ set(h,0,S(6a92));break;
        case 0x75068: /* D503201F NOP */ break;
        case 0x7506c: /* 52800021 MOV W1,1 */ set(h,1,1);break;
        case 0x75070: /* 97FFF5FA BL 72858 */ next=service(h,h->required_dt,S(72858),next);break;
        case 0x75074: /* F9400008 LDR X8,[X0] */ set(h,8,read_word(h,reg(h,0),8));break;
        case 0x75078: /* 8B150269 ADD X9,X19,X21 */ set(h,9,reg(h,19)+reg(h,21));break;
        case 0x7507c: /* CB080128 SUB X8,X9,X8 */ set(h,8,reg(h,9)-reg(h,8));break;
        case 0x75080: /* F0FFFF09 ADRP X9,58000 */ set(h,9,S(58000));break;
        case 0x75084: /* F9037528 STR X8,[X9,6E8] */ write_word(h,reg(h,9)+0x6e8,reg(h,8));break;
        default:halt(h,4,h->pc,h->pc,0);
        }
        h->pc=next;
    }
}
int vm_sptm_main_io_return_reference(const mapper_bus *bus,U base,U entry,
    const sptm_boot_allocate_state *input,sptm_boot_region_service_fn required_dt,
    sptm_boot_region_service_fn physical_to_virtual,sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out) {
    if(!result||!out)return 4;
    memset(result,0,sizeof(*result));
    Context h={.bus=bus,.r=result,.base=base,.pc=entry,
        .required_dt=required_dt,.physical_to_virtual=physical_to_virtual};
    if(input)h.s=*input;
    if(!bus||!input){result->status=4;result->stop=result->missing=entry;}
    else execute(&h);
    result->value=h.s.x[0];*out=h.s;return(int)result->status;
}
