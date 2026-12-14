/* Same-KC __TEXT_BOOT_EXEC entry, bound against each actor's own mapping.
 * Public source: xnu-10063.141.1/osfmk/arm64/sptm/start_sptm.s:69..122. */
#include "sptm_xnu_entry.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
typedef struct {const mapper_bus *bus;sptm_boot_allocate_state s;
 sptm_io_ranges_result *r;U base,pc;jmp_buf stop;} Context;
#define K(off) (h->base+UINT64_C(0x##off))
#define BIT(n) (UINT64_C(1)<<(n))
static void halt(Context*h,unsigned status,U missing,U width){
 h->r->status=status;h->r->stop=h->pc;h->r->missing=missing;h->r->width=width;
 longjmp(h->stop,1);
}
static U reg(Context*h,unsigned n){
 if(n==31)return 0;
 if(!(h->s.known_mask&BIT(n)))halt(h,5,n,8);
 return h->s.x[n];
}
static void set(Context*h,unsigned n,U v){h->s.x[n]=v;h->s.known_mask|=BIT(n);}
static void compare(Context*h,U a,U b){U v=a-b;
 h->s.nzcv=((v>>63)<<3)|(!v?4:0)|(a>=b?2:0)|(((a^b)&(a^v))>>63);
 h->s.nzcv_known=1;
}
static unsigned equal(Context*h){if(!h->s.nzcv_known)halt(h,5,32,0);return!!(h->s.nzcv&4);}
static void msr(Context*h,U word,U operand){U value=0;h->r->actions++;
 if(!h->bus->action||!h->bus->action(h->bus->opaque,13,h->pc,operand,&value))halt(h,3,word,0);
}
static void put8(Context*h,U at,U value){
 if(!h->bus->write||!h->bus->write(h->bus->opaque,h->pc,at,1,value&255))halt(h,2,at,1);
 h->r->writes++;
}
static void execute(Context*h){if(setjmp(h->stop))return;
 for(;;){U next=h->pc+4;
  switch(h->pc-h->base){
   case 0xa8c4000: /* D2800068 mov x8,#3 */ set(h,8,3);break;
   case 0xa8c4004: /* EB08001F cmp x0,x8 */ compare(h,reg(h,0),reg(h,8));break;
   case 0xa8c4008: /* 540000C1 b.ne start_boot_path */ if(!equal(h))next=K(a8c4020);break;
   case 0xa8c400c: /* F0001348 adrp x8,sptm_supports_local_coredump */ set(h,8,K(ab2f000));break;
   case 0xa8c4010: /* 3926A102 strb w2,[x8,#0x9a8] */ put8(h,reg(h,8)+0x9a8,reg(h,2));break;
   case 0xa8c4014: /* AA0103E0 mov x0,x1 */ set(h,0,reg(h,1));break;
   case 0xa8c4018: /* 14000FFA b panic_from_sptm */ next=K(a8c8000);break;
   case 0xa8c401c: /* 14000000 b . */ halt(h,4,h->pc,0);break;
   case 0xa8c4020: /* D518D09F msr TPIDR_EL1,xzr */ msr(h,UINT64_C(0xd518d09f),0);break;
   case 0xa8c4024: /* D51BD07F msr TPIDRRO_EL0,xzr */ msr(h,UINT64_C(0xd51bd07f),0);break;
   case 0xa8c4028: /* D2800014 mov x20,#0 */ set(h,20,0);break;
   case 0xa8c402c: /* EB14001F cmp x0,x20 */ compare(h,reg(h,0),reg(h,20));break;
   case 0xa8c4030: /* 54000040 b.eq start_cold */ if(equal(h))next=K(a8c4038);break;
   case 0xa8c4034: /* 14000018 b start_warm */ next=K(a8c4094);break;
   case 0xa8c4038: /* F0FEB7E9 adrp x9,ExceptionVectorsBase */ set(h,9,K(7fc3000));break;
   case 0xa8c403c: /* 91000129 add x9,x9,#0 */ set(h,9,reg(h,9));break;
   case 0xa8c4040: /* D518C009 msr VBAR_EL1,x9 */ msr(h,UINT64_C(0xd518c009),reg(h,9));break;
   case 0xa8c4044: /* D5033FDF isb */ {U v=0;h->r->actions++;
    if(!h->bus->action||!h->bus->action(h->bus->opaque,11,h->pc,UINT64_C(0xd5033fdf),&v))halt(h,3,UINT64_C(0xd5033fdf),0);}break;
   case 0xa8c4048: /* D50041BF msr SPSel,#1 */ msr(h,UINT64_C(0xd50041bf),1);break;
   default:halt(h,4,h->pc,0);
  }
  h->pc=next;
 }
}
int vm_sptm_xnu_entry_reference(const mapper_bus*bus,U base,U entry,
 const sptm_boot_allocate_state*input,sptm_io_ranges_result*result,sptm_boot_allocate_state*out){
 if(!bus||!input||!result||!out)return 1;
 memset(result,0,sizeof(*result));Context h={.bus=bus,.s=*input,.r=result,.base=base,.pc=entry};
 execute(&h);*out=h.s;result->value=h.s.x[0];return(int)result->status;
}
static void cold_select(Context*h,sptm_xnu_entry_sp_banks*b,unsigned selected,U word){
 unsigned old=(unsigned)(b->pstate&1);
 b->sp[old]=h->s.sp;
 b->known_mask=(b->known_mask&~(1u<<old))|(h->s.sp_known<<old);
 msr(h,word,selected);
 b->pstate=(b->pstate&~UINT64_C(1))|selected;
 h->s.sp=b->sp[selected];h->s.sp_known=(b->known_mask>>selected)&1;
}
static void cold_set_sp(Context*h,sptm_xnu_entry_sp_banks*b,U value){
 unsigned selected=(unsigned)(b->pstate&1);
 msr(h,UINT64_C(0x9100015f),value);
 h->s.sp=value;h->s.sp_known=1;b->sp[selected]=value;b->known_mask|=1u<<selected;
}
static void cold_execute(Context*h,sptm_xnu_entry_sp_banks*b){
 if(setjmp(h->stop))return;
 for(;;){U next=h->pc+4;
  switch(h->pc-h->base){
   case 0xa8c4048: /* D50041BF msr SPSel,#1 */ cold_select(h,b,1,UINT64_C(0xd50041bf));break;
   case 0xa8c404c: /* 90001A4A adrp x10,excepstack_top */ set(h,10,K(ac0c000));break;
   case 0xa8c4050: /* 9100014A add x10,x10,#0 */ set(h,10,reg(h,10));break;
   case 0xa8c4054: /* 9100015F mov sp,x10 */ cold_set_sp(h,b,reg(h,10));break;
   case 0xa8c4058: /* D50040BF msr SPSel,#0 */ cold_select(h,b,0,UINT64_C(0xd50040bf));break;
   case 0xa8c405c: /* 90001A0A adrp x10,intstack_top */ set(h,10,K(ac04000));break;
   case 0xa8c4060: /* 9100014A add x10,x10,#0 */ set(h,10,reg(h,10));break;
   case 0xa8c4064: /* 9100015F mov sp,x10 */ cold_set_sp(h,b,reg(h,10));break;
   case 0xa8c4068: /* AA0103FA mov x26,x1 */ set(h,26,reg(h,1));break;
   case 0xa8c406c: /* AA0203FB mov x27,x2 */ set(h,27,reg(h,2));break;
   case 0xa8c4070: /* 94000FE8 bl arm_slide_rebase_and_sign_image */ {
    set(h,30,next);h->r->pending=(service_table_call){.pc=h->pc,.target=K(a8c8010),
     .return_pc=next,.defined_argument_mask=h->s.known_mask&255};
    memcpy(h->r->pending.arguments,h->s.x,sizeof(h->r->pending.arguments));
    h->pc=K(a8c8010);halt(h,4,h->pc,0);break;}
   default:halt(h,4,h->pc,0);
  }
  h->pc=next;
 }
}
int vm_sptm_xnu_entry_cold_reference(const mapper_bus*bus,U base,U entry,
 const sptm_boot_allocate_state*input,const sptm_xnu_entry_sp_banks*banks,
 sptm_io_ranges_result*result,sptm_boot_allocate_state*out,sptm_xnu_entry_sp_banks*out_banks){
 if(!bus||!input||!banks||!result||!out||!out_banks)return 1;
 memset(result,0,sizeof(*result));Context h={.bus=bus,.s=*input,.r=result,.base=base,.pc=entry};
 *out_banks=*banks;cold_execute(&h,out_banks);*out=h.s;
 result->value=h.s.x[0];return(int)result->status;
}
