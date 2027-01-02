/* Fixed sptm.t8132.release; fileoff=instruction offset-4000.
 * Name/region/phase state is read exclusively through the caller's Bus. */
#include "sptm_boot_region_transition.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    sptm_boot_allocate_state s;
    sptm_io_ranges_result *r;
    sptm_boot_region_service_fn compare_service,retype_service;
    U base,pc,entry,wrapper_tags,wrapper_sp,wrapper_return;
    unsigned wrapper_saved;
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
    else {h->s.x[n]=value;h->s.known_mask|=BIT(n);}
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
    h->r->reads++;return width==4?(uint32_t)value:value;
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
    U tags=h->wrapper_tags;
    if(!h->wrapper_saved)halt(h,5,h->pc,a,8);
    h->s.x[a]=read_word(h,address,8);
    h->s.known_mask=(h->s.known_mask&~BIT(a))|(tags&BIT(a));
    h->s.x[b]=read_word(h,address+8,8);
    h->s.known_mask=(h->s.known_mask&~BIT(b))|(tags&BIT(b));
}
static U action(Context *h,unsigned kind,U word,U operand,U carrier) {
    U value=carrier;h->r->actions++;
    if(!h->bus->action||!h->bus->action(h->bus->opaque,kind,h->pc,operand,&value))
        halt(h,3,h->pc,word,0);
    return value;
}
static void compare(Context *h,U a,U b,unsigned bits) {
    U mask=bits==32?UINT64_C(0xffffffff):UINT64_MAX;
    a&=mask;b&=mask;U value=(a-b)&mask;
    h->s.nzcv=(((value>>(bits-1))&1)<<3)|(!value?4:0)|
        (a>=b?2:0)|((((a^b)&(a^value))>>(bits-1))&1);
    h->s.nzcv_known=1;
}
static unsigned condition(Context *h,unsigned code) {
    if(!h->s.nzcv_known)halt(h,5,h->pc,32,4);
    if(code==0)return !!(h->s.nzcv&4);
    if(code==3)return !(h->s.nzcv&2);
    if(code==8)return (h->s.nzcv&6)==2;
    halt(h,4,h->pc,h->pc,0);return 0;
}
static void pending(Context *h,U target,U return_pc) {
    h->r->pending=(service_table_call){.pc=h->pc,.target=target,
        .return_pc=return_pc,.defined_argument_mask=h->s.known_mask&255};
    memcpy(h->r->pending.arguments,h->s.x,sizeof(h->r->pending.arguments));
    halt(h,4,target,target,0);
}
static U service(Context *h,sptm_boot_region_service_fn fn,U target,U ret) {
    if(!fn)pending(h,target,ret);
    U caller_sp=reg(h,31);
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
    if(h->s.sp!=caller_sp)halt(h,4,ret,h->s.sp,8);
    return child.stop;
}
static void execute(Context *h) {
    if(setjmp(h->fault))return;
    for(;;){
        U next=h->pc+4;
        switch(h->pc-h->base){
        case 0x729f8: /* D503237F PACIBSP */ set(h,30,action(h,17,UINT64_C(0xd503237f),reg(h,30),reg(h,31)));break;
        case 0x729fc: /* D100C3FF SUB SP,SP,30 */ set(h,31,reg(h,31)-0x30);break;
        case 0x72a00: /* A9027BFD STP X29,X30,[SP,20] */ spill(h,reg(h,31)+0x20,29,30);break;
        case 0x72a04: /* 910083FD ADD X29,SP,20 */ set(h,29,reg(h,31)+0x20);break;
        case 0x72a08: /* 10C9E720 ADR X0,66EC */ set(h,0,S(66ec));break;
        case 0x72a0c: /* D503201F NOP */ break;
        case 0x72a10: /* 52800041 MOV W1,2 */ set(h,1,2);break;
        case 0x72a14: /* 52800062 MOV W2,3 */ set(h,2,3);break;
        case 0x72a18: /* 940056AC BL 884C8 */ set(h,30,next);next=S(884c8);break;
        case 0x884c8: /* D503237F PACIBSP */ {
            U lr=reg(h,30),sp=reg(h,31);
            set(h,30,action(h,17,UINT64_C(0xd503237f),lr,sp));
            h->wrapper_tags=h->s.known_mask;h->wrapper_sp=sp;
            h->wrapper_return=lr;h->wrapper_saved=1;break;
        }
        case 0x884cc: /* D10183FF SUB SP,SP,60 */ set(h,31,reg(h,31)-0x60);break;
        case 0x884d0: /* A90167FA STP X26,X25,[SP,10] */ spill(h,reg(h,31)+0x10,26,25);break;
        case 0x884d4: /* A9025FF8 STP X24,X23,[SP,20] */ spill(h,reg(h,31)+0x20,24,23);break;
        case 0x884d8: /* A90357F6 STP X22,X21,[SP,30] */ spill(h,reg(h,31)+0x30,22,21);break;
        case 0x884dc: /* A9044FF4 STP X20,X19,[SP,40] */ spill(h,reg(h,31)+0x40,20,19);break;
        case 0x884e0: /* A9057BFD STP X29,X30,[SP,50] */ spill(h,reg(h,31)+0x50,29,30);break;
        case 0x884e4: /* 910143FD ADD X29,SP,50 */ set(h,29,reg(h,31)+0x50);break;
        case 0x884e8: /* 100E7888 ADR X8,A53F8 */ set(h,8,S(a53f8));break;
        case 0x884ec: /* D503201F NOP */ break;
        case 0x884f0: /* F8BFC109 LDAPR X9,[X8] */ set(h,9,read_word(h,reg(h,8),8));break;
        case 0x884f4: /* 36400509 TBZ W9,8,88594 */ if(!(reg(h,9)&BIT(8)))next=S(88594);break;
        case 0x884f8: /* F8BFC108 LDAPR X8,[X8] */ set(h,8,read_word(h,reg(h,8),8));break;
        case 0x884fc: /* 378805A8 TBNZ W8,17,885B0 */ if(reg(h,8)&BIT(17))next=S(885b0);break;
        case 0x88500: /* AA0003F5 MOV X21,X0 */ move(h,21,0,64);break;
        case 0x88504: /* B4000640 CBZ X0,885CC */ if(!reg(h,0))next=S(885cc);break;
        case 0x88508: /* AA0203F3 MOV X19,X2 */ move(h,19,2,64);break;
        case 0x8850c: /* 7100D85F CMP W2,36 */ compare(h,reg(h,2),0x36,32);break;
        case 0x88510: /* 540006A8 B.HI 885E4 */ if(condition(h,8))next=S(885e4);break;
        case 0x88514: /* B00000F7 ADRP X23,A5000 */ set(h,23,S(a5000));break;
        case 0x88518: /* B94412E8 LDR W8,[X23,410] */ set(h,8,read_word(h,reg(h,23)+0x410,4));break;
        case 0x8851c: /* 34000728 CBZ W8,88600 */ if(!(uint32_t)reg(h,8))next=S(88600);break;
        case 0x88520: /* AA0103F4 MOV X20,X1 */ move(h,20,1,64);break;
        case 0x88524: /* D2800018 MOV X24,0 */ set(h,24,0);break;
        case 0x88528: /* D2800016 MOV X22,0 */ set(h,22,0);break;
        case 0x8852c: /* 100E777A ADR X26,A5418 */ set(h,26,S(a5418));break;
        case 0x88530: /* D503201F NOP */ break;
        case 0x88534: /* AA1A03F9 MOV X25,X26 */ move(h,25,26,64);break;
        case 0x88538: /* F8428721 LDR X1,[X25],28 */ {
            U address=reg(h,25);set(h,1,read_word(h,address,8));set(h,25,address+0x28);break;
        }
        case 0x8853c: /* AA1503E0 MOV X0,X21 */ move(h,0,21,64);break;
        case 0x88540: /* 97FF95D5 BL 6DC94 */ {
            set(h,30,next);next=service(h,h->compare_service,S(6dc94),next);break;
        }
        case 0x88544: /* 7100001F CMP W0,0 */ compare(h,reg(h,0),0,32);break;
        case 0x88548: /* 9A960356 CSEL X22,X26,X22,EQ */ if(condition(h,0))move(h,22,26,64);break;
        case 0x8854c: /* 91000718 ADD X24,X24,1 */ set(h,24,reg(h,24)+1);break;
        case 0x88550: /* B94412E8 LDR W8,[X23,410] */ set(h,8,read_word(h,reg(h,23)+0x410,4));break;
        case 0x88554: /* AA1903FA MOV X26,X25 */ move(h,26,25,64);break;
        case 0x88558: /* EB08031F CMP X24,X8 */ compare(h,reg(h,24),reg(h,8),64);break;
        case 0x8855c: /* 54FFFEE3 B.LO 88538 */ if(condition(h,3))next=S(88538);break;
        case 0x88560: /* B4000516 CBZ X22,88600 */ if(!reg(h,22))next=S(88600);break;
        case 0x88564: /* F9400AC0 LDR X0,[X22,10] */ set(h,0,read_word(h,reg(h,22)+0x10,8));break;
        case 0x88568: /* B94022C1 LDR W1,[X22,20] */ set(h,1,read_word(h,reg(h,22)+0x20,4));break;
        case 0x8856c: /* AA1403E2 MOV X2,X20 */ move(h,2,20,64);break;
        case 0x88570: /* AA1303E3 MOV X3,X19 */ move(h,3,19,64);break;
        case 0x88574: /* A9457BFD LDP X29,X30,[SP,50] */ restore(h,reg(h,31)+0x50,29,30);break;
        case 0x88578: /* A9444FF4 LDP X20,X19,[SP,40] */ restore(h,reg(h,31)+0x40,20,19);break;
        case 0x8857c: /* A94357F6 LDP X22,X21,[SP,30] */ restore(h,reg(h,31)+0x30,22,21);break;
        case 0x88580: /* A9425FF8 LDP X24,X23,[SP,20] */ restore(h,reg(h,31)+0x20,24,23);break;
        case 0x88584: /* A94167FA LDP X26,X25,[SP,10] */ restore(h,reg(h,31)+0x10,26,25);break;
        case 0x88588: /* 910183FF ADD SP,SP,60 */ set(h,31,reg(h,31)+0x60);break;
        case 0x8858c: /* D50323FF AUTIBSP */ {
            U lr=reg(h,30),sp=reg(h,31);
            set(h,30,action(h,22,UINT64_C(0xd50323ff),lr,sp));
            if(!h->wrapper_saved||sp!=h->wrapper_sp||reg(h,30)!=h->wrapper_return)
                halt(h,4,h->pc,reg(h,30),0);
            break;
        }
        case 0x88590: /* 17FFFD76 B 87B68 */ {
            U ret=reg(h,30);next=service(h,h->retype_service,S(87b68),ret);
            if(h->s.sp_known&&h->s.sp!=h->wrapper_sp)halt(h,4,next,h->s.sp,8);
            if(h->entry==S(884c8)){
                h->r->returned=1;h->r->stop=next;return;
            }
            break;
        }
        case 0x88594: /* 70C23208 ADR X8,CBD7 */ set(h,8,S(cbd7));break;
        case 0x88598: /* D503201F NOP */ break;
        case 0x8859c: /* 52802009 MOV W9,100 */ set(h,9,0x100);break;
        case 0x885a0: /* A90027E8 STP X8,X9,[SP] */ spill(h,reg(h,31),8,9);break;
        case 0x885a4: /* 50C23020 ADR X0,CBAA */ set(h,0,S(cbaa));break;
        case 0x885a8: /* D503201F NOP */ break;
        case 0x885ac: /* 94003126 BL 94A44 */ set(h,30,next);pending(h,S(94a44),next);break;
        case 0x885b0: /* 10C23388 ADR X8,CC20 */ set(h,8,S(cc20));break;
        case 0x885b4: /* D503201F NOP */ break;
        case 0x885b8: /* 52A00049 MOV W9,20000 */ set(h,9,0x20000);break;
        case 0x885bc: /* A90027E8 STP X8,X9,[SP] */ spill(h,reg(h,31),8,9);break;
        case 0x885c0: /* 30C231A0 ADR X0,CBF5 */ set(h,0,S(cbf5));break;
        case 0x885c4: /* D503201F NOP */ break;
        case 0x885c8: /* 9400311F BL 94A44 */ set(h,30,next);pending(h,S(94a44),next);break;
        case 0x885cc: /* 30C25408 ADR X8,D04D */ set(h,8,S(d04d));break;
        case 0x885d0: /* D503201F NOP */ break;
        case 0x885d4: /* F90003E8 STR X8,[SP] */ write_word(h,reg(h,31),reg(h,8));break;
        case 0x885d8: /* 30C24F60 ADR X0,CFC5 */ set(h,0,S(cfc5));break;
        case 0x885dc: /* D503201F NOP */ break;
        case 0x885e0: /* 94003129 BL 94A84 */ set(h,30,next);pending(h,S(94a84),next);break;
        case 0x885e4: /* 30C25348 ADR X8,D04D */ set(h,8,S(d04d));break;
        case 0x885e8: /* D503201F NOP */ break;
        case 0x885ec: /* 2A1303E9 MOV W9,W19 */ move(h,9,19,32);break;
        case 0x885f0: /* A90027E8 STP X8,X9,[SP] */ spill(h,reg(h,31),8,9);break;
        case 0x885f4: /* 30C23EA0 ADR X0,CDC9 */ set(h,0,S(cdc9));break;
        case 0x885f8: /* D503201F NOP */ break;
        case 0x885fc: /* 94003122 BL 94A84 */ set(h,30,next);pending(h,S(94a84),next);break;
        case 0x88600: /* 30C25268 ADR X8,D04D */ set(h,8,S(d04d));break;
        case 0x88604: /* D503201F NOP */ break;
        case 0x88608: /* A90057E8 STP X8,X21,[SP] */ spill(h,reg(h,31),8,21);break;
        case 0x8860c: /* 30C252E0 ADR X0,D069 */ set(h,0,S(d069));break;
        case 0x88610: /* D503201F NOP */ break;
        case 0x88614: /* 9400311C BL 94A84 */ set(h,30,next);pending(h,S(94a84),next);break;
        default:halt(h,4,h->pc,h->pc,0);
        }
        h->pc=next;
    }
}
int vm_sptm_boot_region_transition_reference(const mapper_bus *bus,U base,U entry,
    const sptm_boot_allocate_state *input,sptm_boot_region_service_fn strcmp_service,
    sptm_boot_region_service_fn retype_service,sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out) {
    if(!result||!out)return 4;
    memset(result,0,sizeof(*result));
    Context h={.bus=bus,.r=result,.base=base,.entry=entry,.pc=entry,
        .compare_service=strcmp_service,.retype_service=retype_service};
    if(input)h.s=*input;
    if(!bus||!input||(entry!=base+UINT64_C(0x729f8)&&entry!=base+UINT64_C(0x884c8))){
        result->status=4;result->stop=result->missing=entry;
    }else execute(&h);
    result->value=h.s.x[0];*out=h.s;return(int)result->status;
}
